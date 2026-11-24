package rules

import (
	"fmt"
	"sort"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"

	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/graph"
	"github.com/leeclarkuk/Lift/internal/model"
)

// maxPaths is how many explanation paths a finding carries.
const maxPaths = 3

// celVars are the variables every When expression may read. Variables that
// do not apply to a rule's target are empty maps or lists.
var celVars = []string{"subject", "scope", "grants", "escalated", "reaches", "workloads", "role", "rule", "binding", "params"}

func newEnv() (*cel.Env, error) {
	// Numbers in YAML params decode as doubles; let them compare with
	// the engine's integer values (hops, bindings).
	opts := []cel.EnvOption{cel.CrossTypeNumericComparisons(true)}
	for _, v := range celVars {
		opts = append(opts, cel.Variable(v, cel.DynType))
	}
	opts = append(opts,
		// can(verb, resource) asks about cluster-wide access;
		// can(verb, resource, namespace) about one namespace. resource
		// is written as on the command line: "secrets", "pods/exec",
		// "deployments.apps".
		cel.Function("can",
			cel.Overload("can_verb_resource", []*cel.Type{cel.StringType, cel.StringType}, cel.BoolType, cel.LateFunctionBinding()),
			cel.Overload("can_verb_resource_ns", []*cel.Type{cel.StringType, cel.StringType, cel.StringType}, cel.BoolType, cel.LateFunctionBinding()),
		),
		// canReach("ServiceAccount/ns/name") reports whether the subject
		// can act as another identity.
		cel.Function("canReach",
			cel.Overload("canReach_subject", []*cel.Type{cel.StringType}, cel.BoolType, cel.LateFunctionBinding()),
		),
	)
	return cel.NewEnv(opts...)
}

type compiled struct {
	Rule
	prog cel.Program // nil when the rule has no When
}

// Engine evaluates a set of rules.
type Engine struct {
	rules []compiled
}

// Compile validates and compiles rules.
func Compile(rs []Rule) (*Engine, error) {
	env, err := newEnv()
	if err != nil {
		return nil, err
	}
	e := &Engine{}
	for _, r := range rs {
		r.normalize()
		if err := r.Validate(); err != nil {
			return nil, err
		}
		c := compiled{Rule: r}
		if r.When != "" {
			ast, iss := env.Compile(r.When)
			if iss.Err() != nil {
				return nil, fmt.Errorf("rule %s (%s): when: %w", r.ID, r.Source, iss.Err())
			}
			if ast.OutputType() != cel.BoolType && ast.OutputType() != cel.DynType {
				return nil, fmt.Errorf("rule %s (%s): when must be a boolean expression, not %s", r.ID, r.Source, ast.OutputType())
			}
			prog, err := env.Program(ast, cel.CostLimit(10_000_000))
			if err != nil {
				return nil, fmt.Errorf("rule %s (%s): %w", r.ID, r.Source, err)
			}
			c.prog = prog
		}
		e.rules = append(e.rules, c)
	}
	return e, nil
}

// Rules returns the compiled rules, in order.
func (e *Engine) Rules() []Rule {
	out := make([]Rule, len(e.rules))
	for i, c := range e.rules {
		out[i] = c.Rule
	}
	return out
}

// evalCtx carries what one evaluation's late-bound functions need.
type evalCtx struct {
	eff *graph.Effective
}

func (c *evalCtx) functions() map[string]cel.LateBoundFunction {
	return map[string]cel.LateBoundFunction{
		"can": func(_ string, args ...ref.Val) ref.Val {
			if c.eff == nil {
				return types.NewErr("can() is only available in effective and direct rules")
			}
			verb, _ := args[0].Value().(string)
			res, _ := args[1].Value().(string)
			ns := ""
			if len(args) == 3 {
				ns, _ = args[2].Value().(string)
			}
			group, resource, _ := graph.ParseResource(res, "", false)
			return types.Bool(c.eff.Can(graph.Request{Verb: verb, APIGroup: group, Resource: resource, Namespace: ns}))
		},
		"canReach": func(_ string, args ...ref.Val) ref.Val {
			if c.eff == nil {
				return types.NewErr("canReach() is only available in effective and direct rules")
			}
			want, _ := args[0].Value().(string)
			for _, r := range c.eff.Reaches {
				if r.Subject.String() == want {
					return types.True
				}
			}
			return types.False
		},
	}
}

func (r *compiled) when(vars map[string]any, ctx *evalCtx) (bool, error) {
	if r.prog == nil {
		return true, nil
	}
	full := map[string]any{
		"subject": map[string]any{}, "scope": "", "grants": []any{}, "escalated": false,
		"reaches": []any{}, "workloads": []any{}, "role": map[string]any{}, "rule": map[string]any{},
		"binding": map[string]any{}, "params": r.Params,
	}
	if r.Params == nil {
		full["params"] = map[string]any{}
	}
	for k, v := range vars {
		full[k] = v
	}
	act, err := cel.FunctionVars(full, ctx.functions())
	if err != nil {
		return false, err
	}
	out, _, err := r.prog.Eval(act)
	if err != nil {
		return false, fmt.Errorf("rule %s: when: %w", r.ID, err)
	}
	b, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("rule %s: when returned %v, not a boolean", r.ID, out.Value())
	}
	return b, nil
}

// Evaluate runs every rule against the graph. Findings are sorted.
func (e *Engine) Evaluate(g *graph.Graph) ([]findings.Finding, error) {
	var out []findings.Finding
	for i := range e.rules {
		r := &e.rules[i]
		var fs []findings.Finding
		var err error
		switch r.Target {
		case TargetEffective, TargetDirect:
			fs, err = evalSubjects(r, g)
		case TargetRole:
			fs, err = evalRoles(r, g)
		case TargetBinding:
			fs, err = evalBindings(r, g)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, fs...)
	}
	findings.Sort(out)
	return out, nil
}

func (r *compiled) finding(target, namespace string) findings.Finding {
	return findings.Finding{
		RuleID: r.ID, Title: r.Title, Severity: r.Severity, Category: r.Category,
		Description: r.Description, Remediation: r.Remediation,
		Target: target, Namespace: namespace,
		Fingerprint: findings.Fingerprint(r.ID, target, namespace),
	}
}

// ---- subjects -------------------------------------------------------------

// systemNamespaces hold Kubernetes' own service accounts.
var systemNamespaces = map[string]bool{"kube-system": true, "kube-public": true, "kube-node-lease": true}

// IsSystemSubject reports whether a subject belongs to Kubernetes itself:
// any "system:" user or group, or a service account in a system namespace.
func IsSystemSubject(s model.SubjectRef) bool {
	if s.Kind == model.SubjectServiceAccount {
		return systemNamespaces[s.Namespace]
	}
	return strings.HasPrefix(s.Name, "system:")
}

func grantMatches(gr graph.Grant, specs []MatchSpec) bool {
	for _, m := range specs {
		for _, v := range m.Verbs {
			for _, u := range m.NonResourceURLs {
				if gr.Namespace == "" && graph.RuleAllowsURL(gr.Rule, v, u) {
					return true
				}
			}
			for _, grp := range m.APIGroups {
				for _, res := range m.Resources {
					if graph.RuleAllows(gr.Rule, v, grp, res, m.AnyName) {
						return true
					}
				}
			}
		}
	}
	return false
}

func techniques(p graph.Path) []any {
	out := []any{}
	for _, s := range p {
		if s.Technique != "" {
			out = append(out, string(s.Technique))
		}
	}
	return out
}

func ruleValue(r model.PolicyRule) map[string]any {
	return map[string]any{
		"verbs": strs(r.Verbs), "apiGroups": strs(r.APIGroups), "resources": strs(r.Resources),
		"resourceNames": strs(r.ResourceNames), "nonResourceURLs": strs(r.NonResourceURLs),
	}
}

func strs(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func grantValues(gs []graph.Grant) []any {
	out := make([]any, len(gs))
	for i, gr := range gs {
		out[i] = map[string]any{
			"namespace": gr.Namespace, "escalated": gr.Path.Escalated(), "path": gr.Path.String(),
			"techniques": techniques(gr.Path), "rule": ruleValue(gr.Rule),
		}
	}
	return out
}

// maxLocations caps the manifests listed per finding.
const maxLocations = 5

// sourceLocation converts an object's source, if it has one.
func sourceLocation(object string, s *model.Source) []findings.Location {
	if s == nil {
		return nil
	}
	return []findings.Location{{Object: object, File: s.File, Line: s.Line}}
}

// bindingLocations lists the bindings on the paths, including the paths
// of permissions that enabled an escalation, nearest first.
func bindingLocations(g *graph.Graph, paths []graph.Path) []findings.Location {
	var out []findings.Location
	seen := map[string]bool{}
	var walk func(p graph.Path)
	walk = func(p graph.Path) {
		for _, s := range p {
			walk(s.Via)
			if s.Kind != graph.StepBinding || seen[s.Ref] || len(out) >= maxLocations {
				continue
			}
			seen[s.Ref] = true
			if b := g.Binding(s.Ref); b != nil {
				out = append(out, sourceLocation(s.Ref, b.Source)...)
			}
		}
	}
	for _, p := range paths {
		walk(p)
	}
	return out
}

// explain orders grants direct-first, shortest-first, and renders a few.
// shown are the paths rendered.
func explain(gs []graph.Grant) (paths []string, shown []graph.Path, escalated bool) {
	sorted := append([]graph.Grant(nil), gs...)
	sort.SliceStable(sorted, func(i, j int) bool {
		ei, ej := sorted[i].Path.Escalated(), sorted[j].Path.Escalated()
		if ei != ej {
			return !ei
		}
		return len(sorted[i].Path) < len(sorted[j].Path)
	})
	escalated = len(sorted) > 0
	seen := map[string]bool{}
	for _, gr := range sorted {
		if !gr.Path.Escalated() {
			escalated = false
		}
		s := gr.Path.String()
		if len(paths) < maxPaths && !seen[s] {
			seen[s] = true
			paths = append(paths, s)
			shown = append(shown, gr.Path)
		}
	}
	return paths, shown, escalated
}

func evalSubjects(r *compiled, g *graph.Graph) ([]findings.Finding, error) {
	var out []findings.Finding
	for _, id := range g.Identities() {
		if !r.IncludeSystem && IsSystemSubject(id) {
			continue
		}
		eff := g.Effective(id)
		if r.Target == TargetDirect {
			// can(), canReach() and reaches see plain RBAC grants only.
			direct := &graph.Effective{Subject: eff.Subject}
			for _, gr := range eff.Grants {
				if !gr.Path.Escalated() {
					direct.Grants = append(direct.Grants, gr)
				}
			}
			eff = direct
		}
		grants := eff.Grants

		// Group the matching grants by scope.
		type candidate struct {
			ns     string
			grants []graph.Grant
		}
		var cands []candidate
		if len(r.Match) == 0 {
			cands = []candidate{{grants: grants}}
		} else {
			var cluster []graph.Grant
			byNS := map[string][]graph.Grant{}
			for _, gr := range grants {
				if !grantMatches(gr, r.Match) {
					continue
				}
				if gr.Namespace == "" {
					cluster = append(cluster, gr)
				} else {
					byNS[gr.Namespace] = append(byNS[gr.Namespace], gr)
				}
			}
			if len(cluster) > 0 && r.Scope != ScopeNamespace {
				cands = append(cands, candidate{grants: cluster})
			}
			if len(cluster) == 0 && r.Scope != ScopeCluster {
				nss := make([]string, 0, len(byNS))
				for ns := range byNS {
					nss = append(nss, ns)
				}
				sort.Strings(nss)
				for _, ns := range nss {
					cands = append(cands, candidate{ns: ns, grants: byNS[ns]})
				}
			}
		}
		if len(cands) == 0 {
			continue
		}

		var bindings, workloads, reaches []any
		for _, b := range g.BindingsFor(id) {
			bindings = append(bindings, b.Key())
		}
		for _, w := range g.WorkloadsFor(id) {
			workloads = append(workloads, w.Key())
		}
		for _, re := range eff.Reaches {
			last := re.Path[len(re.Path)-1]
			reaches = append(reaches, map[string]any{
				"subject": re.Subject.String(), "technique": string(last.Technique),
				"hops": int64(len(techniques(re.Path))), "path": re.Path.String(),
			})
		}
		subject := map[string]any{
			"kind": id.Kind, "name": id.Name, "namespace": id.Namespace, "id": id.String(),
			"isSystem": IsSystemSubject(id), "bindings": nonNil(bindings),
		}
		ctx := &evalCtx{eff: eff}
		for _, c := range cands {
			paths, shown, escalated := explain(c.grants)
			ok, err := r.when(map[string]any{
				"subject": subject, "scope": c.ns, "grants": grantValues(c.grants), "escalated": escalated,
				"reaches": nonNil(reaches), "workloads": nonNil(workloads),
			}, ctx)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			f := r.finding(id.String(), c.ns)
			f.Paths, f.Escalated = paths, escalated
			f.Locations = bindingLocations(g, shown)
			for _, w := range workloads {
				f.Workloads = append(f.Workloads, w.(string))
			}
			out = append(out, f)
		}
	}
	return out, nil
}

func nonNil(v []any) []any {
	if v == nil {
		return []any{}
	}
	return v
}

// ---- roles ----------------------------------------------------------------

// IsDefaultRole reports whether a role is one of Kubernetes' bootstrap roles.
func IsDefaultRole(r *model.Role) bool {
	if r.Labels["kubernetes.io/bootstrapping"] == "rbac-defaults" {
		return true
	}
	if r.Kind != model.KindClusterRole {
		return strings.HasPrefix(r.Name, "system:")
	}
	switch r.Name {
	case "cluster-admin", "admin", "edit", "view":
		return true
	}
	return strings.HasPrefix(r.Name, "system:")
}

// vendorLabels mark objects managed by a cloud provider or distribution.
var vendorLabels = []string{
	"eks.amazonaws.com/component",
	"addonmanager.kubernetes.io/mode", // GKE and AKS add-on manager
	"kubernetes.azure.com/managedby",
}

// vendorPrefixes are name prefixes reserved by managed platforms.
var vendorPrefixes = []string{"eks:", "gce:", "gke-", "aks-", "aks:", "openshift-", "openshift:", "system:openshift:"}

// IsVendorManaged reports whether an RBAC object is managed by a cloud
// provider or distribution rather than the cluster's owners.
func IsVendorManaged(name string, labels map[string]string) bool {
	for _, l := range vendorLabels {
		if _, ok := labels[l]; ok {
			return true
		}
	}
	for _, p := range vendorPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func labelValues(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func formatRule(pr model.PolicyRule) string {
	if len(pr.NonResourceURLs) > 0 {
		return fmt.Sprintf("%s on %s", strings.Join(pr.Verbs, ","), strings.Join(pr.NonResourceURLs, ","))
	}
	groups := make([]string, len(pr.APIGroups))
	for i, grp := range pr.APIGroups {
		if grp == "" {
			grp = "core"
		}
		groups[i] = grp
	}
	s := fmt.Sprintf("%s on %s [%s]", strings.Join(pr.Verbs, ","), strings.Join(pr.Resources, ","), strings.Join(groups, ","))
	if len(pr.ResourceNames) > 0 {
		s += " names=" + strings.Join(pr.ResourceNames, ",")
	}
	return s
}

func evalRoles(r *compiled, g *graph.Graph) ([]findings.Finding, error) {
	var out []findings.Finding
	ctx := &evalCtx{}
	for i := range g.Snap.Roles {
		role := &g.Snap.Roles[i]
		isDefault, isVendor := IsDefaultRole(role), IsVendorManaged(role.Name, role.Labels)
		if !r.IncludeSystem && (isDefault || isVendor) {
			continue
		}
		key := role.Key()
		roleVal := map[string]any{
			"kind": role.Kind, "name": role.Name, "namespace": role.Namespace, "key": key,
			"labels": labelValues(role.Labels), "isDefault": isDefault, "isVendor": isVendor,
			"bindings": int64(len(g.BindingsTo(key))), "aggregatedInto": g.AggregatedInto(key),
			"aggregates": len(role.AggregationSelectors) > 0,
		}
		policyRules := g.RoleRules(key)
		empty := len(policyRules) == 0
		if empty && len(r.Match) == 0 {
			// Let rules about the role itself (e.g. unused roles) see
			// roles with no rules, with an empty rule.
			policyRules = []model.PolicyRule{{}}
		}
		hit := false
		var paths []string
		for _, pr := range policyRules {
			if len(r.Match) > 0 && !grantMatches(graph.Grant{Rule: pr}, r.Match) {
				continue
			}
			ok, err := r.when(map[string]any{"role": roleVal, "rule": ruleValue(pr)}, ctx)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			hit = true
			if !empty && len(paths) < maxPaths {
				paths = append(paths, formatRule(pr))
			}
		}
		if !hit {
			continue
		}
		f := r.finding(key, role.Namespace)
		f.Paths = paths
		f.Locations = sourceLocation(key, role.Source)
		out = append(out, f)
	}
	return out, nil
}

// ---- bindings -------------------------------------------------------------

// IsDefaultBinding reports whether a binding is one of Kubernetes' own.
func IsDefaultBinding(b *model.Binding) bool {
	return b.Labels["kubernetes.io/bootstrapping"] == "rbac-defaults" || strings.HasPrefix(b.Name, "system:")
}

func evalBindings(r *compiled, g *graph.Graph) ([]findings.Finding, error) {
	var out []findings.Finding
	ctx := &evalCtx{}
	for i := range g.Snap.Bindings {
		b := &g.Snap.Bindings[i]
		isDefault, isVendor := IsDefaultBinding(b), IsVendorManaged(b.Name, b.Labels)
		if !r.IncludeSystem && (isDefault || isVendor) {
			continue
		}
		roleKey := g.RoleRefKey(b)
		subjects := make([]any, len(b.Subjects))
		for j, s := range b.Subjects {
			subjects[j] = map[string]any{"kind": s.Kind, "name": s.Name, "namespace": s.Namespace, "id": s.String()}
		}
		ok, err := r.when(map[string]any{"binding": map[string]any{
			"kind": b.Kind, "name": b.Name, "namespace": b.Namespace, "key": b.Key(),
			"labels": labelValues(b.Labels), "isDefault": isDefault, "isVendor": isVendor,
			"roleRef":    map[string]any{"kind": b.RoleRef.Kind, "name": b.RoleRef.Name, "key": roleKey},
			"roleExists": g.Role(roleKey) != nil, "subjects": subjects,
		}}, ctx)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		f := r.finding(b.Key(), b.Namespace)
		f.Paths = []string{b.Key() + " → " + roleKey}
		f.Locations = sourceLocation(b.Key(), b.Source)
		out = append(out, f)
	}
	return out, nil
}
