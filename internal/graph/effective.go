package graph

import (
	"fmt"
	"sort"
	"strings"

	"github.com/leeclarkuk/Lift/internal/model"
)

// StepKind classifies one hop in an access path.
type StepKind string

// Step kinds.
const (
	StepMemberOf   StepKind = "member-of"       // implicit group membership
	StepBinding    StepKind = "binding"         // a RoleBinding/ClusterRoleBinding
	StepRole       StepKind = "role"            // the role a binding references
	StepAggregated StepKind = "aggregated-from" // rule came from an aggregated ClusterRole
	StepBuiltin    StepKind = "built-in"        // hard-coded API server behaviour
	StepDerived    StepKind = "derived"         // access gained by an RBAC escalation technique
	StepActAs      StepKind = "act-as"          // became another identity
)

// Technique names how one identity gains another's access (or new access).
type Technique string

// Escalation techniques.
const (
	TechImpersonate    Technique = "impersonate"
	TechTokenRequest   Technique = "token-request"
	TechCreateWorkload Technique = "create-workload"
	TechExec           Technique = "exec-into-pod"
	TechNodeProxy      Technique = "node-proxy"
	TechReadSecrets    Technique = "read-secrets"
	TechCSRApprove     Technique = "csr-approve"
	TechBindEscalate   Technique = "bind-escalate"
)

// Step is one hop in a Path.
type Step struct {
	Kind StepKind `json:"kind"`
	// Ref is the object or subject this step reaches.
	Ref string `json:"ref"`
	// Technique and Namespace describe act-as and derived steps.
	Technique Technique `json:"technique,omitempty"`
	Namespace string    `json:"namespace,omitempty"`
	// Via is the path to the permission that enabled the technique.
	Via Path `json:"via,omitempty"`
}

// Path explains how a subject obtains a grant or reaches an identity. It
// does not include the starting subject itself.
type Path []Step

// Escalated reports whether the path relies on an escalation technique
// rather than plain RBAC bindings.
func (p Path) Escalated() bool {
	for _, s := range p {
		if s.Kind == StepActAs || s.Kind == StepDerived {
			return true
		}
	}
	return false
}

// String renders the path on one line, e.g.
// "RoleBinding/dev/edit → ClusterRole/edit ⇒[create-workload in dev] ServiceAccount/dev/ci → ...".
func (p Path) String() string {
	var b strings.Builder
	for i, s := range p {
		switch s.Kind {
		case StepActAs, StepDerived:
			if i > 0 {
				b.WriteString(" ")
			}
			b.WriteString("⇒[" + string(s.Technique))
			if s.Namespace != "" {
				b.WriteString(" in " + s.Namespace)
			}
			b.WriteString("] ")
		case StepMemberOf:
			if i > 0 {
				b.WriteString(" → ")
			}
			b.WriteString("member of ")
		case StepAggregated:
			b.WriteString(" (aggregated from ")
			b.WriteString(s.Ref)
			b.WriteString(")")
			continue
		default:
			if i > 0 {
				b.WriteString(" → ")
			}
		}
		b.WriteString(s.Ref)
	}
	return b.String()
}

func concat(a, b Path) Path {
	out := make(Path, 0, len(a)+len(b))
	return append(append(out, a...), b...)
}

// Grant is one policy rule a subject holds, in a scope, with the path that
// explains why.
type Grant struct {
	Rule model.PolicyRule `json:"rule"`
	// Namespace is the scope; empty means cluster-wide.
	Namespace string `json:"namespace,omitempty"`
	Path      Path   `json:"path"`
}

// Reach is an identity a subject can act as.
type Reach struct {
	Subject model.SubjectRef `json:"subject"`
	Path    Path             `json:"path"`
}

// Effective is everything a subject can do, directly or by escalation.
type Effective struct {
	Subject model.SubjectRef `json:"subject"`
	Grants  []Grant          `json:"grants"`
	// Reaches lists other identities the subject can act as, nearest first.
	Reaches []Reach `json:"reaches,omitempty"`
}

// Covering returns the grants that allow req: plain RBAC grants first,
// then escalations, each shortest path first.
func (e *Effective) Covering(req Request) []Grant {
	var out []Grant
	for _, gr := range e.Grants {
		if gr.Covers(req) {
			out = append(out, gr)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		ei, ej := out[i].Path.Escalated(), out[j].Path.Escalated()
		if ei != ej {
			return !ei
		}
		return len(out[i].Path) < len(out[j].Path)
	})
	return out
}

// Can reports whether the subject is allowed req.
func (e *Effective) Can(req Request) bool {
	for _, gr := range e.Grants {
		if gr.Covers(req) {
			return true
		}
	}
	return false
}

var (
	allResources = model.PolicyRule{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}
	allURLs      = model.PolicyRule{NonResourceURLs: []string{"*"}, Verbs: []string{"*"}}
)

// identity is the access one subject holds as itself, plus the identities
// it can switch to.
type identity struct {
	grants []Grant
	edges  []edge
}

type edge struct {
	to   model.SubjectRef
	step Step
}

// implicitGroups returns the groups the API server adds to every request
// from this subject.
func implicitGroups(ref model.SubjectRef) []string {
	switch ref.Kind {
	case model.SubjectServiceAccount:
		return []string{GroupServiceAccounts, GroupServiceAccounts + ":" + ref.Namespace, GroupAuthenticated}
	case model.SubjectUser:
		if ref.Name == UserAnonymous {
			return []string{GroupUnauthenticated}
		}
		return []string{GroupAuthenticated}
	case model.SubjectGroup:
		switch {
		case ref.Name == GroupUnauthenticated || ref.Name == GroupAuthenticated:
			return nil
		case strings.HasPrefix(ref.Name, GroupServiceAccounts+":"):
			return []string{GroupServiceAccounts, GroupAuthenticated}
		default:
			// Members of any other group are authenticated users.
			return []string{GroupAuthenticated}
		}
	}
	return nil
}

func (g *Graph) bindingGrants(subjectKey string, prefix Path) []Grant {
	var out []Grant
	for _, b := range g.bySubject[subjectKey] {
		roleKey := g.roleRefKey(b)
		scope := b.Namespace // "" for ClusterRoleBindings
		base := concat(prefix, Path{{Kind: StepBinding, Ref: b.Key()}, {Kind: StepRole, Ref: roleKey}})
		for _, sr := range g.rules[roleKey] {
			if scope != "" && len(sr.rule.Resources) == 0 {
				continue // non-resource rules have no effect in a RoleBinding
			}
			p := base
			if sr.from != "" {
				p = concat(base, Path{{Kind: StepAggregated, Ref: sr.from}})
			}
			out = append(out, Grant{Rule: sr.rule, Namespace: scope, Path: p})
		}
	}
	return out
}

func (g *Graph) baseGrants(ref model.SubjectRef) []Grant {
	out := g.bindingGrants(ref.String(), nil)
	for _, grp := range implicitGroups(ref) {
		gref := model.SubjectRef{Kind: model.SubjectGroup, Name: grp}
		out = append(out, g.bindingGrants(gref.String(), Path{{Kind: StepMemberOf, Ref: gref.String()}})...)
	}
	if ref.Kind == model.SubjectGroup && ref.Name == GroupMasters {
		p := Path{{Kind: StepBuiltin, Ref: "system:masters is unconditionally authorized"}}
		out = append(out, Grant{Rule: allResources, Path: p}, Grant{Rule: allURLs, Path: p})
	}
	return out
}

// capScope summarises where a capability holds within one scope: for all
// object names, or only some, with the path that enables each.
type capScope struct {
	all    Path // non-nil path when every name is allowed
	hasAll bool
	names  map[string]Path
}

// capability returns, keyed by scope ("" = cluster-wide), where the grants
// allow any of verbs on group/resource, and for which object names.
func capability(grants []Grant, verbs []string, group, resource string) capSet {
	out := capSet{}
	for _, gr := range grants {
		r := gr.Rule
		if len(r.Resources) == 0 || !groupMatches(r.APIGroups, group) || !resourceMatches(r.Resources, resource) {
			continue
		}
		ok := false
		for _, v := range verbs {
			if verbMatches(r.Verbs, v) {
				ok = true
				break
			}
		}
		if !ok {
			continue
		}
		cs := out[gr.Namespace]
		if cs == nil {
			cs = &capScope{names: map[string]Path{}}
			out[gr.Namespace] = cs
		}
		if len(r.ResourceNames) == 0 && !cs.hasAll {
			cs.hasAll, cs.all = true, gr.Path
		}
		for _, n := range r.ResourceNames {
			if _, dup := cs.names[n]; !dup {
				cs.names[n] = gr.Path
			}
		}
	}
	return out
}

func (cs *capScope) allows(name string) (Path, bool) {
	if cs == nil {
		return nil, false
	}
	if cs.hasAll {
		return cs.all, true
	}
	if name != "" {
		p, ok := cs.names[name]
		return p, ok
	}
	return nil, false
}

// allows reports whether caps permit the named object (name "" = any object)
// in namespace ns ("" = a cluster-scoped object), returning the enabling path.
func (caps capSet) allows(ns, name string) (Path, bool) {
	if p, ok := caps[""].allows(name); ok {
		return p, true
	}
	if ns != "" {
		return caps[ns].allows(name)
	}
	return nil, false
}

type capSet map[string]*capScope

// mergeCaps unions capability sets without modifying them.
func mergeCaps(ms ...capSet) capSet {
	out := capSet{}
	for _, m := range ms {
		for k, v := range m {
			cur := out[k]
			if cur == nil {
				cur = &capScope{names: map[string]Path{}}
				out[k] = cur
			}
			if v.hasAll && !cur.hasAll {
				cur.hasAll, cur.all = true, v.all
			}
			for n, p := range v.names {
				if _, dup := cur.names[n]; !dup {
					cur.names[n] = p
				}
			}
		}
	}
	return out
}

var writeVerbs = []string{"create", "update", "patch"}

// namedIn returns the object names caps allow in namespace ns, including
// cluster-wide grants, sorted, with the path that allows each.
func (caps capSet) namedIn(ns string) ([]string, map[string]Path) {
	paths := map[string]Path{}
	for _, key := range []string{"", ns} {
		if cs := caps[key]; cs != nil {
			for n, p := range cs.names {
				if _, dup := paths[n]; !dup {
					paths[n] = p
				}
			}
		}
		if ns == "" {
			break
		}
	}
	names := make([]string, 0, len(paths))
	for n := range paths {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, paths
}

// canRewriteRole reports whether esc and write together let the subject put
// arbitrary rules into some role in ns ("" = a ClusterRole): escalate on all
// roles plus write access, or escalate on a named role it may also write.
func canRewriteRole(esc, write capSet, ns string) (Path, bool) {
	if via, ok := esc.allows(ns, ""); ok {
		if _, ok := write.allows(ns, ""); ok {
			return via, true
		}
	}
	names, paths := esc.namedIn(ns)
	for _, n := range names {
		if _, ok := write.allows(ns, n); ok {
			return paths[n], true
		}
	}
	return nil, false
}

// derivedGrants applies the bind/escalate rules. A subject that can write
// bindings in a scope, and can either bind any role or rewrite a role
// (escalate + write), can grant itself anything in that scope. One that can
// bind only named roles gains exactly those roles' rules.
func (g *Graph) derivedGrants(base []Grant) []Grant {
	const rbac = "rbac.authorization.k8s.io"
	verbs := func(v ...string) []string { return v }
	bindCR := capability(base, verbs("bind"), rbac, "clusterroles")
	bindR := capability(base, verbs("bind"), rbac, "roles")
	escCR := capability(base, verbs("escalate"), rbac, "clusterroles")
	escR := capability(base, verbs("escalate"), rbac, "roles")
	writeCR := capability(base, writeVerbs, rbac, "clusterroles")
	writeR := capability(base, writeVerbs, rbac, "roles")
	writeCRB := capability(base, writeVerbs, rbac, "clusterrolebindings")
	writeRB := capability(base, writeVerbs, rbac, "rolebindings")

	full := func(ns string, via Path, how string) []Grant {
		step := Step{Kind: StepDerived, Ref: how, Technique: TechBindEscalate, Namespace: ns, Via: via}
		out := []Grant{{Rule: allResources, Namespace: ns, Path: Path{step}}}
		if ns == "" {
			// Binding cluster-admin cluster-wide grants URLs too.
			out = append(out, Grant{Rule: allURLs, Path: Path{step}})
		}
		return out
	}
	// bound returns the rules gained by binding one existing role in ns.
	bound := func(roleKey, ns string, via Path) []Grant {
		step := Step{Kind: StepDerived, Ref: roleKey, Technique: TechBindEscalate, Namespace: ns, Via: via}
		var out []Grant
		for _, sr := range g.rules[roleKey] {
			if ns != "" && len(sr.rule.Resources) == 0 {
				continue // non-resource rules have no effect in a RoleBinding
			}
			out = append(out, Grant{Rule: sr.rule, Namespace: ns, Path: Path{step}})
		}
		return out
	}

	// Cluster-wide, through ClusterRoleBindings. ClusterRoles are
	// cluster-scoped, so only cluster-wide bind/escalate grants count.
	var out []Grant
	if _, ok := writeCRB.allows("", ""); ok {
		if via, ok := bindCR.allows("", ""); ok {
			return full("", via, "bind any ClusterRole") // subsumes every namespace
		}
		if via, ok := canRewriteRole(escCR, writeCR, ""); ok {
			return full("", via, "rewrite a ClusterRole and bind it")
		}
		names, paths := bindCR.namedIn("")
		for _, n := range names {
			out = append(out, bound(model.KindClusterRole+"/"+n, "", paths[n])...)
		}
	}

	// Per namespace, through RoleBindings. Binding a ClusterRole in a
	// RoleBinding is authorized in the binding's namespace.
	bindAny := mergeCaps(bindCR, bindR)
	for _, ns := range g.namespaces {
		if _, ok := writeRB.allows(ns, ""); !ok {
			continue
		}
		if via, ok := bindAny.allows(ns, ""); ok {
			out = append(out, full(ns, via, "bind any role")...)
			continue
		}
		if via, ok := canRewriteRole(escCR, writeCR, ""); ok {
			out = append(out, full(ns, via, "rewrite a ClusterRole and bind it")...)
			continue
		}
		if via, ok := canRewriteRole(escR, writeR, ns); ok {
			out = append(out, full(ns, via, "rewrite a Role and bind it")...)
			continue
		}
		names, paths := bindCR.namedIn(ns)
		for _, n := range names {
			out = append(out, bound(model.KindClusterRole+"/"+n, ns, paths[n])...)
		}
		names, paths = bindR.namedIn(ns)
		for _, n := range names {
			out = append(out, bound(model.KindRole+"/"+ns+"/"+n, ns, paths[n])...)
		}
	}
	return out
}

type workloadKind struct{ group, resource string }

// workloadKinds can all create pods running as an arbitrary service account
// in their namespace.
var workloadKinds = []workloadKind{
	{"", "pods"}, {"", "replicationcontrollers"},
	{"apps", "deployments"}, {"apps", "replicasets"}, {"apps", "statefulsets"}, {"apps", "daemonsets"},
	{"batch", "jobs"}, {"batch", "cronjobs"},
}

// saCandidates returns, in deterministic order, the service accounts that
// caps could possibly apply to, so callers avoid scanning every SA for
// identities whose permissions are confined to a few namespaces.
func (g *Graph) saCandidates(caps capSet) []model.SubjectRef {
	if len(caps) == 0 {
		return nil
	}
	if _, cluster := caps[""]; cluster {
		return g.saRefs
	}
	nss := make([]string, 0, len(caps))
	for ns := range caps {
		nss = append(nss, ns)
	}
	sort.Strings(nss)
	var out []model.SubjectRef
	for _, ns := range nss {
		out = append(out, g.saByNS[ns]...)
	}
	return out
}

func (g *Graph) edges(self model.SubjectRef, grants []Grant) []edge {
	seen := map[model.SubjectRef]bool{self: true}
	var out []edge
	add := func(to model.SubjectRef, tech Technique, ns string, via Path) {
		if seen[to] {
			return
		}
		seen[to] = true
		out = append(out, edge{to: to, step: Step{Kind: StepActAs, Ref: to.String(), Technique: tech, Namespace: ns, Via: via}})
	}
	forSAs := func(caps capSet, tech Technique, name func(model.SubjectRef) string, filter func(model.SubjectRef) bool) {
		for _, sa := range g.saCandidates(caps) {
			if filter != nil && !filter(sa) {
				continue
			}
			if via, ok := caps.allows(sa.Namespace, name(sa)); ok {
				add(sa, tech, sa.Namespace, via)
			}
		}
	}
	byName := func(sa model.SubjectRef) string { return sa.Name }
	anyName := func(model.SubjectRef) string { return "" }

	// Impersonation. Impersonating a group also needs user impersonation.
	// A service account's username (system:serviceaccount:NS:NAME) is
	// authorized against the serviceaccounts resource, not users, so
	// impersonating users never reaches service accounts.
	impUsers := capability(grants, []string{"impersonate"}, "", "users")
	impSAs := capability(grants, []string{"impersonate"}, "", "serviceaccounts")
	if len(impUsers) > 0 {
		for _, u := range g.users {
			if via, ok := impUsers.allows("", u.Name); ok {
				add(u, TechImpersonate, "", via)
			}
		}
	}
	if len(impUsers) > 0 || len(impSAs) > 0 {
		if impGroups := capability(grants, []string{"impersonate"}, "", "groups"); len(impGroups) > 0 {
			for _, grp := range g.groups {
				if via, ok := impGroups.allows("", grp.Name); ok {
					add(grp, TechImpersonate, "", via)
				}
			}
		}
	}
	forSAs(impSAs, TechImpersonate, byName, nil)

	// Certificate signing: approve a client certificate for system:masters.
	// Signer permissions accept the exact signer name or "<domain>/*".
	const certs = "certificates.k8s.io"
	if _, ok := capability(grants, []string{"create"}, certs, "certificatesigningrequests").allows("", ""); ok {
		if _, ok := capability(grants, []string{"update", "patch"}, certs, "certificatesigningrequests/approval").allows("", ""); ok {
			signers := capability(grants, []string{"approve"}, certs, "signers")
			via, ok := signers.allows("", "kubernetes.io/kube-apiserver-client")
			if !ok {
				via, ok = signers.allows("", "kubernetes.io/*")
			}
			if ok {
				add(model.SubjectRef{Kind: model.SubjectGroup, Name: GroupMasters}, TechCSRApprove, "", via)
			}
		}
	}

	// Service-account token requests.
	forSAs(capability(grants, []string{"create"}, "", "serviceaccounts/token"), TechTokenRequest, byName, nil)

	// Creating a pod (directly or via a controller) that runs as any
	// service account in the namespace; updating a controller works too.
	for _, wk := range workloadKinds {
		verbs := []string{"create"}
		if wk.resource != "pods" {
			verbs = append(verbs, "update", "patch")
		}
		forSAs(capability(grants, verbs, wk.group, wk.resource), TechCreateWorkload, anyName, nil)
	}

	// Exec/attach into running pods steals their mounted token; so does the
	// kubelet API via nodes/proxy, on any node. Exec and attach need create
	// from Kubernetes 1.31; before that, websocket connections were
	// authorized with get, so either verb counts.
	mounted := func(sa model.SubjectRef) bool { return g.mounted[sa] }
	forSAs(mergeCaps(
		capability(grants, []string{"create", "get"}, "", "pods/exec"),
		capability(grants, []string{"create", "get"}, "", "pods/attach"),
		capability(grants, []string{"update", "patch"}, "", "pods/ephemeralcontainers"),
	), TechExec, anyName, mounted)
	if via, ok := capability(grants, []string{"get", "create"}, "", "nodes/proxy").allows("", ""); ok {
		for _, sa := range g.saRefs {
			if mounted(sa) {
				add(sa, TechNodeProxy, "", via)
			}
		}
	}

	// Reading secrets may expose long-lived service-account token secrets.
	forSAs(capability(grants, []string{"get", "list", "watch"}, "", "secrets"), TechReadSecrets, anyName, nil)
	return out
}

func (g *Graph) identityFor(ref model.SubjectRef) *identity {
	key := ref.String()
	g.mu.Lock()
	id, ok := g.identity[key]
	g.mu.Unlock()
	if ok {
		return id
	}
	grants := g.baseGrants(ref)
	grants = append(grants, g.derivedGrants(grants)...)
	id = &identity{grants: grants, edges: g.edges(ref, grants)}
	if g.known[key] { // others come from callers' input: caching them would grow without bound
		g.mu.Lock()
		g.identity[key] = id
		g.mu.Unlock()
	}
	return id
}

func grantKey(gr Grant) string {
	r := gr.Rule
	return fmt.Sprintf("%s|%v|%v|%v|%v|%v", gr.Namespace, r.Verbs, r.APIGroups, r.Resources, r.ResourceNames, r.NonResourceURLs)
}

// Effective resolves everything ref can do: its own grants, those of its
// implicit groups, and those of every identity it can reach through
// escalation techniques (followed transitively, shortest path first).
func (g *Graph) Effective(ref model.SubjectRef) *Effective {
	key := ref.String()
	g.mu.Lock()
	if e, ok := g.effective[key]; ok {
		g.mu.Unlock()
		return e
	}
	g.mu.Unlock()

	e := &Effective{Subject: ref}
	paths := map[string]Path{key: nil}
	queue := []model.SubjectRef{ref}
	seenGrant := map[string]bool{}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		prefix := paths[cur.String()]
		id := g.identityFor(cur)
		for _, gr := range id.grants {
			gr.Path = concat(prefix, gr.Path)
			// BFS visits nearer identities first, so a rule already held
			// directly is never repeated as an escalation.
			k := grantKey(gr)
			if seenGrant[k] {
				continue
			}
			seenGrant[k] = true
			e.Grants = append(e.Grants, gr)
		}
		for _, ed := range id.edges {
			k := ed.to.String()
			if _, ok := paths[k]; ok {
				continue
			}
			p := concat(prefix, Path{ed.step})
			paths[k] = p
			e.Reaches = append(e.Reaches, Reach{Subject: ed.to, Path: p})
			queue = append(queue, ed.to)
		}
	}

	if g.known[key] {
		g.mu.Lock()
		g.effective[key] = e
		g.mu.Unlock()
	}
	return e
}

// Answer is one subject that is allowed a request.
type Answer struct {
	Subject model.SubjectRef `json:"subject"`
	// Direct is true when plain RBAC bindings allow the request, false
	// when it needs an escalation technique.
	Direct bool `json:"direct"`
	// Grants that allow the request, shortest path first.
	Grants []Grant `json:"grants"`
}

// WhoCan returns every known identity allowed req, directly or by
// escalation, sorted with direct answers first.
func (g *Graph) WhoCan(req Request) []Answer {
	var out []Answer
	for _, id := range g.Identities() {
		grants := g.Effective(id).Covering(req)
		if len(grants) == 0 {
			continue
		}
		out = append(out, Answer{Subject: id, Direct: !grants[0].Path.Escalated(), Grants: grants})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Direct != out[j].Direct {
			return out[i].Direct
		}
		return out[i].Subject.String() < out[j].Subject.String()
	})
	return out
}
