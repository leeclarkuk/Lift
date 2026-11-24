package rules

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/graph"
	"github.com/leeclarkuk/Lift/internal/ingest"
)

func TestParseRejectsBadRules(t *testing.T) {
	cases := map[string]string{
		"unknown field":  `{id: A, title: t, severity: high, match: [{verbs: [get], resources: [pods]}], colour: red}`,
		"bad id":         `{id: "1x", title: t, severity: high, when: "true"}`,
		"no title":       `{id: A, severity: high, when: "true"}`,
		"no severity":    `{id: A, title: t, when: "true"}`,
		"bad severity":   `{id: A, title: t, severity: urgent, when: "true"}`,
		"nothing":        `{id: A, title: t, severity: high}`,
		"bad target":     `{id: A, title: t, severity: high, target: nodes, when: "true"}`,
		"binding match":  `{id: A, title: t, severity: high, target: binding, when: "true", match: [{verbs: [get], resources: [pods]}]}`,
		"role scope":     `{id: A, title: t, severity: high, target: role, scope: cluster, when: "true"}`,
		"bad scope":      `{id: A, title: t, severity: high, scope: galaxy, when: "true"}`,
		"no verbs":       `{id: A, title: t, severity: high, match: [{resources: [pods]}]}`,
		"both kinds":     `{id: A, title: t, severity: high, match: [{verbs: [get], resources: [pods], nonResourceURLs: ["/x"]}]}`,
		"test manifests": `{id: A, title: t, severity: high, when: "true", tests: [{name: x, expect: []}]}`,
	}
	for name, rule := range cases {
		if _, err := Parse([]byte("rules: ["+rule+"]"), name); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	dup := `rules: [{id: A, title: t, severity: high, when: "true"}, {id: A, title: u, severity: low, when: "true"}]`
	if _, err := Parse([]byte(dup), "dup"); err == nil || !strings.Contains(err.Error(), "defined twice") {
		t.Errorf("duplicate: %v", err)
	}
}

func TestParseDefaults(t *testing.T) {
	rs, err := Parse([]byte(`rules: [{id: A, title: t, severity: high, match: [{verbs: [get], resources: [pods]}]}]`), "f")
	if err != nil {
		t.Fatal(err)
	}
	r := rs[0]
	if r.Target != TargetEffective || r.Scope != ScopeAny || r.Match[0].APIGroups[0] != "" || r.Source != "f" {
		t.Errorf("defaults not applied: %+v", r)
	}
}

func TestCompileRejectsBadCEL(t *testing.T) {
	for _, when := range []string{"subject.name ==", "1 + 1", "nosuchvar"} {
		_, err := Compile([]Rule{{ID: "A", Title: "t", Severity: findings.High, Target: TargetEffective, Scope: ScopeAny, When: when}})
		if err == nil {
			t.Errorf("%q: expected compile error", when)
		}
	}
}

func TestMerge(t *testing.T) {
	base := []Rule{{ID: "A", Title: "a"}, {ID: "B", Title: "b"}, {ID: "C", Title: "c"}}
	over := []Rule{{ID: "B", Title: "b2"}, {ID: "C", Disabled: true}, {ID: "D", Title: "d"}}
	var got []string
	for _, r := range Merge(base, over) {
		got = append(got, r.ID+":"+r.Title)
	}
	if s := strings.Join(got, ","); s != "A:a,B:b2,D:d" {
		t.Errorf("merge = %s", s)
	}
	if base[2].Disabled {
		t.Error("merge must not modify base")
	}
}

func TestLoadPathsDirectory(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("b.yaml", `rules: [{id: B, title: t, severity: low, when: "true"}]`)
	write("a.yml", `rules: [{id: A, title: t, severity: low, when: "true"}]`)
	write("notes.txt", "ignored")
	if err := os.Mkdir(filepath.Join(dir, "sub.yaml"), 0o700); err != nil {
		t.Fatal(err)
	}
	rs, err := LoadPaths([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 || rs[0].ID != "A" || rs[1].ID != "B" {
		t.Errorf("loaded %+v", rs)
	}
	if _, err := LoadPaths([]string{filepath.Join(dir, "missing.yaml")}); err == nil {
		t.Error("expected error for missing path")
	}
}

// engineFixture: builder reads secrets cluster-wide, alice reads them in
// dev, and bob can impersonate service accounts, so bob reaches builder.
const engineFixture = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: secret-reader}
rules: [{apiGroups: [""], resources: [secrets], verbs: [get, list]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: builder-secrets}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: secret-reader}
subjects: [{kind: ServiceAccount, name: builder, namespace: ci}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: alice-secrets, namespace: dev}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: secret-reader}
subjects: [{kind: User, name: alice}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: sa-impersonator}
rules: [{apiGroups: [""], resources: [serviceaccounts], verbs: [impersonate]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: bob-imp}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: sa-impersonator}
subjects: [{kind: User, name: bob}]
`

func fixtureGraph(t *testing.T) *graph.Graph {
	t.Helper()
	b := ingest.NewBuilder(ingest.Options{})
	if err := b.AddReader(strings.NewReader(engineFixture), "fixture"); err != nil {
		t.Fatal(err)
	}
	return graph.Build(b.Snapshot())
}

func evaluate(t *testing.T, r Rule) []string {
	t.Helper()
	r.normalize()
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	e, err := Compile([]Rule{r})
	if err != nil {
		t.Fatal(err)
	}
	fs, err := e.Evaluate(fixtureGraph(t))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range fs {
		k := findingKey(f.Target, f.Namespace)
		if f.Escalated {
			k += "(escalated)"
		}
		if f.Fingerprint == "" || f.RuleID != r.ID {
			t.Errorf("finding missing metadata: %+v", f)
		}
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func readSecrets(target string) Rule {
	return Rule{ID: "T", Title: "reads secrets", Severity: findings.High, Target: target,
		Match: []MatchSpec{{Verbs: []string{"get"}, Resources: []string{"secrets"}}}}
}

func TestEngineEffectiveAndDirect(t *testing.T) {
	if got := strings.Join(evaluate(t, readSecrets(TargetEffective)), ","); got != "ServiceAccount/ci/builder,User/alice@dev,User/bob(escalated)" {
		t.Errorf("effective = %s", got)
	}
	if got := strings.Join(evaluate(t, readSecrets(TargetDirect)), ","); got != "ServiceAccount/ci/builder,User/alice@dev" {
		t.Errorf("direct = %s", got)
	}
}

func TestEngineCELHelpers(t *testing.T) {
	r := Rule{ID: "T", Title: "t", Severity: findings.High,
		When: `canReach('ServiceAccount/ci/builder') && can('list', 'secrets', 'prod') && !can('delete', 'secrets') && reaches.exists(x, x.technique != '')`}
	if got := strings.Join(evaluate(t, r), ","); got != "User/bob" {
		t.Errorf("got %s", got)
	}
}

func TestDirectHelpersIgnoreEscalation(t *testing.T) {
	r := Rule{ID: "T", Title: "t", Severity: findings.High, Target: TargetDirect,
		When: `can('list', 'secrets', 'prod') || canReach('ServiceAccount/ci/builder') || reaches.size() > 0`}
	if got := strings.Join(evaluate(t, r), ","); got != "ServiceAccount/ci/builder" {
		t.Errorf("direct = %s (bob only gets there by impersonation)", got)
	}
	r.Target = TargetEffective
	if got := strings.Join(evaluate(t, r), ","); got != "ServiceAccount/ci/builder,User/bob" {
		t.Errorf("effective = %s", got)
	}
}

func TestNumericParams(t *testing.T) {
	// YAML numbers are doubles; hops is an int.
	rs, err := Parse([]byte(`rules: [{id: T, title: t, severity: low, when: "reaches.exists(x, x.hops <= params.maxHops)", params: {maxHops: 2}}]`), "f")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(evaluate(t, rs[0]), ","); got != "User/bob" {
		t.Errorf("got %s", got)
	}
}

func TestEmptyAggregatedRoleIsUsed(t *testing.T) {
	r := Rule{ID: "T", Title: "t", Severity: findings.Info, Target: TargetRole, When: `role.aggregatedInto`,
		Tests: []Test{{Manifests: `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: piece, labels: {agg: "true"}}
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: whole}
aggregationRule: {clusterRoleSelectors: [{matchLabels: {agg: "true"}}]}
`, Expect: []string{"ClusterRole/piece"}}}}
	r.normalize()
	results, err := RunTests([]Rule{r})
	if err != nil {
		t.Fatal(err)
	}
	if !results[0].Passed {
		t.Errorf("got %v", results[0].Got)
	}
}

func TestEngineParamsAndGrants(t *testing.T) {
	r := readSecrets(TargetDirect)
	r.Scope = ScopeNamespace
	r.When = `scope in params.namespaces && grants.size() > 0`
	r.Params = map[string]any{"namespaces": []any{"dev", "prod"}}
	if got := strings.Join(evaluate(t, r), ","); got != "User/alice@dev" {
		t.Errorf("got %s", got)
	}
}

func TestEngineBindingAndRoleTargets(t *testing.T) {
	b := Rule{ID: "T", Title: "t", Severity: findings.Low, Target: TargetBinding,
		When: `binding.roleRef.name == 'secret-reader' && binding.roleExists`}
	if got := strings.Join(evaluate(t, b), ","); !strings.Contains(got, "alice-secrets") || !strings.Contains(got, "builder-secrets") || strings.Contains(got, "bob-imp") {
		t.Errorf("binding rule = %s", got)
	}
	role := Rule{ID: "T", Title: "t", Severity: findings.Low, Target: TargetRole,
		Match: []MatchSpec{{Verbs: []string{"impersonate"}, Resources: []string{"serviceaccounts"}}}}
	if got := strings.Join(evaluate(t, role), ","); !strings.Contains(got, "sa-impersonator") || strings.Contains(got, "secret-reader") {
		t.Errorf("role rule = %s", got)
	}
}

func TestEngineRuntimeError(t *testing.T) {
	r := Rule{ID: "T", Title: "t", Severity: findings.Low, Target: TargetBinding, When: `can('get', 'pods')`}
	r.normalize()
	e, err := Compile([]Rule{r})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Evaluate(fixtureGraph(t)); err == nil || !strings.Contains(err.Error(), "only available") {
		t.Errorf("expected runtime error, got %v", err)
	}
}

func TestRunTestsReportsFailures(t *testing.T) {
	r := readSecrets(TargetEffective)
	r.Tests = []Test{
		{Name: "right", Manifests: engineFixture, Expect: []string{"ServiceAccount/ci/builder", "User/alice@dev", "User/bob"}},
		{Name: "wrong", Manifests: engineFixture, Expect: []string{"User/alice@dev"}},
		{Name: "broken", Manifests: "{not: [yaml", Expect: nil},
	}
	r.normalize()
	results, err := RunTests([]Rule{r})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 3 || !results[0].Passed || results[1].Passed || results[2].Error == "" {
		t.Errorf("results = %+v", results)
	}
}

func TestVendorAndDefaultDetection(t *testing.T) {
	for _, name := range []string{"eks:node-manager", "gke-system", "system:openshift:scc"} {
		if !IsVendorManaged(name, nil) {
			t.Errorf("%s should be vendor-managed", name)
		}
	}
	if !IsVendorManaged("thing", map[string]string{"addonmanager.kubernetes.io/mode": "Reconcile"}) {
		t.Error("addon-manager label is vendor-managed")
	}
	if IsVendorManaged("platform-admin", nil) {
		t.Error("platform-admin is not vendor-managed")
	}
}
