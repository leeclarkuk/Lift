// Package graph indexes a model.Snapshot and resolves the effective access
// of every subject, including access gained by escalating through other
// identities (impersonation, pod creation, token requests, ...).
package graph

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/leeclarkuk/Lift/internal/model"
)

// Well-known built-in subjects.
const (
	GroupMasters         = "system:masters"
	GroupAuthenticated   = "system:authenticated"
	GroupUnauthenticated = "system:unauthenticated"
	GroupServiceAccounts = "system:serviceaccounts"
	UserAnonymous        = "system:anonymous"
)

// sourcedRule is a policy rule plus the role it was defined in, which
// differs from the bound role when it arrived through aggregation.
type sourcedRule struct {
	rule model.PolicyRule
	from string // role key; empty when defined on the bound role itself
}

// BindingIssue describes a binding Lift could not fully resolve.
type BindingIssue struct {
	Binding string `json:"binding"`
	Problem string `json:"problem"`
}

// Graph is an indexed snapshot. It is safe for concurrent reads.
type Graph struct {
	Snap *model.Snapshot

	roles      map[string]*model.Role
	rules      map[string][]sourcedRule // role key → effective rules
	bySubject  map[string][]*model.Binding
	bindings   map[string]*model.Binding   // binding key → binding
	workloads  map[string][]model.Workload // SA key → workloads
	sas        map[string]*model.ServiceAccount
	users      []model.SubjectRef
	groups     []model.SubjectRef
	saRefs     []model.SubjectRef
	saByNS     map[string][]model.SubjectRef
	mounted    map[model.SubjectRef]bool // SAs with a token-mounting workload
	known      map[string]bool           // keys of Identities(): only these are cached
	namespaces []string
	issues     []BindingIssue
	boundBy    map[string][]*model.Binding // role key → bindings referencing it
	aggregated map[string]bool             // role keys aggregated into another role

	mu        sync.Mutex
	identity  map[string]*identity
	effective map[string]*Effective
}

// Build indexes the snapshot.
func Build(snap *model.Snapshot) *Graph {
	g := &Graph{
		Snap:       snap,
		roles:      map[string]*model.Role{},
		rules:      map[string][]sourcedRule{},
		bySubject:  map[string][]*model.Binding{},
		bindings:   map[string]*model.Binding{},
		workloads:  map[string][]model.Workload{},
		sas:        map[string]*model.ServiceAccount{},
		saByNS:     map[string][]model.SubjectRef{},
		boundBy:    map[string][]*model.Binding{},
		aggregated: map[string]bool{},
		mounted:    map[model.SubjectRef]bool{},
		identity:   map[string]*identity{},
		effective:  map[string]*Effective{},
	}
	for i := range snap.Roles {
		r := &snap.Roles[i]
		g.roles[r.Key()] = r
	}
	for key := range g.roles {
		g.rules[key] = g.resolveRules(key, map[string]bool{})
	}

	nsSet := map[string]bool{}
	users := map[string]model.SubjectRef{}
	masters := model.SubjectRef{Kind: model.SubjectGroup, Name: GroupMasters}
	// Keyed like binding subjects (SubjectRef.String) so a binding that
	// names system:masters does not add it twice.
	groups := map[string]model.SubjectRef{masters.String(): masters}
	saSet := map[string]model.SubjectRef{}
	addSA := func(ns, name string) {
		ref := model.SubjectRef{Kind: model.SubjectServiceAccount, Name: name, Namespace: ns}
		saSet[ref.String()] = ref
		nsSet[ns] = true
	}

	for _, n := range snap.Namespaces {
		nsSet[n.Name] = true
	}
	for i := range snap.ServiceAccounts {
		sa := &snap.ServiceAccounts[i]
		g.sas[saRef(sa.Namespace, sa.Name).String()] = sa
		addSA(sa.Namespace, sa.Name)
	}
	for _, w := range snap.Workloads {
		addSA(w.Namespace, w.ServiceAccount)
		k := saRef(w.Namespace, w.ServiceAccount).String()
		g.workloads[k] = append(g.workloads[k], w)
	}
	for i := range snap.Bindings {
		b := &snap.Bindings[i]
		g.bindings[b.Key()] = b
		if b.Namespace != "" {
			nsSet[b.Namespace] = true
		}
		g.boundBy[g.roleRefKey(b)] = append(g.boundBy[g.roleRefKey(b)], b)
		if _, ok := g.roles[g.roleRefKey(b)]; !ok {
			g.issues = append(g.issues, BindingIssue{Binding: b.Key(),
				Problem: fmt.Sprintf("references %s %q, which does not exist", b.RoleRef.Kind, b.RoleRef.Name)})
		}
		if b.Kind == model.KindClusterRoleBinding && b.RoleRef.Kind != model.KindClusterRole {
			g.issues = append(g.issues, BindingIssue{Binding: b.Key(),
				Problem: "ClusterRoleBinding must reference a ClusterRole"})
		}
		for _, s := range b.Subjects {
			k := s.String()
			g.bySubject[k] = append(g.bySubject[k], b)
			switch s.Kind {
			case model.SubjectUser:
				users[k] = s
			case model.SubjectGroup:
				groups[k] = s
			case model.SubjectServiceAccount:
				addSA(s.Namespace, s.Name)
			}
		}
	}
	for _, r := range snap.Roles {
		if r.Namespace != "" {
			nsSet[r.Namespace] = true
		}
	}

	g.users = sortedRefs(users)
	g.groups = sortedRefs(groups)
	g.saRefs = sortedRefs(saSet)
	g.known = map[string]bool{}
	for _, id := range g.Identities() {
		g.known[id.String()] = true
	}
	for _, sa := range g.saRefs {
		g.saByNS[sa.Namespace] = append(g.saByNS[sa.Namespace], sa)
	}
	for _, w := range snap.Workloads {
		if g.tokenMounted(w) {
			g.mounted[saRef(w.Namespace, w.ServiceAccount)] = true
		}
	}
	for ns := range nsSet {
		g.namespaces = append(g.namespaces, ns)
	}
	sort.Strings(g.namespaces)
	return g
}

func saRef(ns, name string) model.SubjectRef {
	return model.SubjectRef{Kind: model.SubjectServiceAccount, Name: name, Namespace: ns}
}

func sortedRefs(m map[string]model.SubjectRef) []model.SubjectRef {
	out := make([]model.SubjectRef, 0, len(m))
	for _, r := range m {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// roleRefKey returns the key of the role a binding points at.
func (g *Graph) roleRefKey(b *model.Binding) string {
	if b.RoleRef.Kind == model.KindRole {
		return model.KindRole + "/" + b.Namespace + "/" + b.RoleRef.Name
	}
	return model.KindClusterRole + "/" + b.RoleRef.Name
}

// resolveRules returns a role's rules plus, for aggregated ClusterRoles, the
// rules of every ClusterRole its selectors match. Aggregation is followed
// transitively, as the aggregation controller's fixed point would be.
func (g *Graph) resolveRules(key string, visiting map[string]bool) []sourcedRule {
	r := g.roles[key]
	if r == nil || visiting[key] {
		return nil
	}
	visiting[key] = true
	defer delete(visiting, key)

	var out []sourcedRule
	for _, pr := range r.Rules {
		out = append(out, sourcedRule{rule: pr})
	}
	if len(r.AggregationSelectors) == 0 {
		return out
	}
	selectors := make([]labels.Selector, 0, len(r.AggregationSelectors))
	for i := range r.AggregationSelectors {
		sel, err := metav1.LabelSelectorAsSelector(&r.AggregationSelectors[i])
		if err == nil && !sel.Empty() {
			selectors = append(selectors, sel)
		}
	}
	var keys []string
	for k, other := range g.roles {
		if k == key || other.Kind != model.KindClusterRole {
			continue
		}
		for _, sel := range selectors {
			if sel.Matches(labels.Set(other.Labels)) {
				keys = append(keys, k)
				break
			}
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		// Marked here, not from the rules returned, so a piece with no
		// rules of its own still counts as aggregated.
		g.aggregated[k] = true
		for _, sr := range g.resolveRules(k, visiting) {
			if sr.from == "" {
				sr.from = k
			}
			out = append(out, sr)
		}
	}
	return out
}

// Role returns the role with the given key, or nil.
func (g *Graph) Role(key string) *model.Role { return g.roles[key] }

// Binding returns the binding with the given key, or nil.
func (g *Graph) Binding(key string) *model.Binding { return g.bindings[key] }

// RoleRules returns a role's effective rules, including aggregated ones.
func (g *Graph) RoleRules(key string) []model.PolicyRule {
	srs := g.rules[key]
	out := make([]model.PolicyRule, len(srs))
	for i, sr := range srs {
		out[i] = sr.rule
	}
	return out
}

// BindingIssues returns bindings that could not be fully resolved.
func (g *Graph) BindingIssues() []BindingIssue { return g.issues }

// Namespaces returns every namespace seen in the snapshot.
func (g *Graph) Namespaces() []string { return g.namespaces }

// Identities returns every subject Lift knows about: users and groups named
// in bindings (plus system:masters), and every service account seen.
func (g *Graph) Identities() []model.SubjectRef {
	out := make([]model.SubjectRef, 0, len(g.users)+len(g.groups)+len(g.saRefs))
	out = append(out, g.users...)
	out = append(out, g.groups...)
	return append(out, g.saRefs...)
}

// WorkloadsFor returns the workloads running as the given service account.
func (g *Graph) WorkloadsFor(sa model.SubjectRef) []model.Workload {
	return g.workloads[sa.String()]
}

// tokenMounted reports whether w's pods get sa's token mounted.
func (g *Graph) tokenMounted(w model.Workload) bool {
	if w.AutomountToken != nil {
		return *w.AutomountToken
	}
	if sa := g.sas[saRef(w.Namespace, w.ServiceAccount).String()]; sa != nil && sa.AutomountToken != nil {
		return *sa.AutomountToken
	}
	return true
}

// ParseSubject parses "User/alice", "Group/devs", "ServiceAccount/ns/name"
// or the short forms "user/alice", "group/devs", "sa/ns/name". User and
// group names may themselves contain "/" (common for OIDC subjects such as
// "https://issuer#123"); service-account namespaces and names cannot.
func ParseSubject(s string) (model.SubjectRef, error) {
	kind, rest, _ := strings.Cut(s, "/")
	switch strings.ToLower(kind) {
	case "user", "u":
		if rest != "" {
			return model.SubjectRef{Kind: model.SubjectUser, Name: rest}, nil
		}
	case "group", "g":
		if rest != "" {
			return model.SubjectRef{Kind: model.SubjectGroup, Name: rest}, nil
		}
	case "serviceaccount", "sa":
		ns, name, ok := strings.Cut(rest, "/")
		if ok && ns != "" && name != "" && !strings.Contains(name, "/") {
			return saRef(ns, name), nil
		}
	}
	return model.SubjectRef{}, fmt.Errorf("invalid subject %q: want user/NAME, group/NAME or sa/NAMESPACE/NAME", s)
}

// RoleRefKey returns the key of the role a binding references.
func (g *Graph) RoleRefKey(b *model.Binding) string { return g.roleRefKey(b) }

// BindingsTo returns the bindings that reference a role.
func (g *Graph) BindingsTo(roleKey string) []*model.Binding { return g.boundBy[roleKey] }

// AggregatedInto reports whether a ClusterRole's rules are aggregated into
// another ClusterRole.
func (g *Graph) AggregatedInto(roleKey string) bool { return g.aggregated[roleKey] }

// BindingsFor returns the bindings that name a subject explicitly (not via
// implicit groups).
func (g *Graph) BindingsFor(s model.SubjectRef) []*model.Binding { return g.bySubject[s.String()] }
