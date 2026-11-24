package ingest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leeclarkuk/Lift/internal/model"
)

const fixtures = "../../testdata/ingest/"

func load(t *testing.T, opts Options, paths ...string) *model.Snapshot {
	t.Helper()
	for i := range paths {
		paths[i] = fixtures + paths[i]
	}
	s, err := LoadFiles(paths, opts)
	if err != nil {
		t.Fatalf("LoadFiles: %v", err)
	}
	return s
}

func TestMultiDocAndList(t *testing.T) {
	s := load(t, Options{}, "multi.yaml", "list.json")

	var keys []string
	for _, r := range s.Roles {
		keys = append(keys, r.Key())
	}
	want := "ClusterRole/monitoring,ClusterRole/secret-reader,Role/default/pod-creator"
	if got := strings.Join(keys, ","); got != want {
		t.Errorf("roles = %s, want %s", got, want)
	}

	var mon model.Role
	for _, r := range s.Roles {
		if r.Name == "monitoring" {
			mon = r
		}
	}
	if len(mon.AggregationSelectors) != 1 ||
		mon.AggregationSelectors[0].MatchLabels["rbac.example.com/aggregate-to-monitoring"] != "true" {
		t.Errorf("aggregation selectors not parsed: %+v", mon.AggregationSelectors)
	}

	if len(s.Bindings) != 2 {
		t.Fatalf("bindings = %d, want 2", len(s.Bindings))
	}
	crb := s.Bindings[0] // sorted: ClusterRoleBinding before RoleBinding
	if crb.Key() != "ClusterRoleBinding/readers" || crb.Subjects[1].String() != "ServiceAccount/tools/scanner" {
		t.Errorf("unexpected CRB: %+v", crb)
	}
	rb := s.Bindings[1]
	if rb.Subjects[0].String() != "ServiceAccount/ci/builder" {
		t.Errorf("SA subject should default to binding namespace, got %s", rb.Subjects[0])
	}
	if rb.Subjects[1].String() != "User/alice" {
		t.Errorf("user subject = %s", rb.Subjects[1])
	}
	if len(s.Warnings) != 0 {
		t.Errorf("a namespace-less SA subject is valid in a RoleBinding; warnings = %v", s.Warnings)
	}

	if len(s.ServiceAccounts) != 1 || s.ServiceAccounts[0].AutomountToken == nil || *s.ServiceAccounts[0].AutomountToken {
		t.Errorf("service account automount not parsed: %+v", s.ServiceAccounts)
	}
	if len(s.Namespaces) != 1 || s.Namespaces[0].Labels["team"] != "platform" {
		t.Errorf("namespaces = %+v", s.Namespaces)
	}
}

func TestDefaultNamespaceOption(t *testing.T) {
	s := load(t, Options{DefaultNamespace: "team-a"}, "multi.yaml")
	for _, r := range s.Roles {
		if r.Name == "pod-creator" && r.Namespace != "team-a" {
			t.Errorf("Role namespace = %q, want team-a", r.Namespace)
		}
	}
}

func TestDirectoryWalkAndWorkloads(t *testing.T) {
	s := load(t, Options{}, "dir")

	if len(s.Roles) != 0 {
		t.Errorf("hidden directory should be skipped, got roles %+v", s.Roles)
	}
	var got []string
	for _, w := range s.Workloads {
		got = append(got, w.Key()+"→"+w.ServiceAccount)
	}
	// ReplicaSet and its Pod collapse into the Deployment; the orphan Pod
	// stays because its owner is not in the snapshot.
	want := "CronJob/ops/backup→backup,Deployment/prod/web→web-sa,Pod/prod/orphan→default"
	if g := strings.Join(got, ","); g != want {
		t.Errorf("workloads = %s\nwant        %s", g, want)
	}
	for _, w := range s.Workloads {
		if w.Name == "orphan" && (w.AutomountToken == nil || *w.AutomountToken) {
			t.Errorf("pod automount override not parsed")
		}
	}
}

func TestKraneEmptyItemsFile(t *testing.T) {
	s := load(t, Options{}, "krane-psp.json")
	if len(s.Roles)+len(s.Bindings) != 0 {
		t.Errorf("expected empty snapshot, got %+v", s)
	}
}

func TestDuplicateWarns(t *testing.T) {
	s := load(t, Options{}, "dup.yaml")
	if len(s.ServiceAccounts) != 1 || len(s.Warnings) != 1 || !strings.Contains(s.Warnings[0], "more than once") {
		t.Errorf("sas=%v warnings=%v", s.ServiceAccounts, s.Warnings)
	}
}

func TestParseErrorNamesFile(t *testing.T) {
	_, err := LoadFiles([]string{fixtures + "bad.yaml"}, Options{})
	if err == nil || !strings.Contains(err.Error(), "bad.yaml") {
		t.Fatalf("expected error naming bad.yaml, got %v", err)
	}
}

func TestMissingPath(t *testing.T) {
	if _, err := LoadFiles([]string{fixtures + "nope"}, Options{}); err == nil {
		t.Fatal("expected error for missing path")
	}
	if _, err := LoadFiles(nil, Options{}); err == nil {
		t.Fatal("expected error for no paths")
	}
}

func loadString(t *testing.T, yaml string) *model.Snapshot {
	t.Helper()
	b := NewBuilder(Options{})
	if err := b.AddReader(strings.NewReader(yaml), "test.yaml"); err != nil {
		t.Fatal(err)
	}
	return b.Snapshot()
}

func TestSymlinkedDirectory(t *testing.T) {
	abs, err := filepath.Abs(fixtures + "dir")
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(abs, link); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	s, err := LoadFiles([]string{link}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Workloads) != 3 {
		t.Errorf("workloads = %d, want 3 through the symlink", len(s.Workloads))
	}
}

func TestEmptyDirectoryIsAnError(t *testing.T) {
	_, err := LoadFiles([]string{t.TempDir()}, Options{})
	if err == nil || !strings.Contains(err.Error(), "no .yaml") {
		t.Fatalf("expected no-manifests error, got %v", err)
	}
}

func TestOverlappingPathsReadOnce(t *testing.T) {
	s := load(t, Options{}, "dir", "dir/workloads.yml")
	if len(s.Warnings) != 0 {
		t.Errorf("overlapping inputs should not warn: %v", s.Warnings)
	}
}

func TestGenerateNameDoesNotCollide(t *testing.T) {
	s := loadString(t, `
apiVersion: batch/v1
kind: Job
metadata: {generateName: migrate-, namespace: ops}
spec: {template: {spec: {serviceAccountName: a}}}
---
apiVersion: batch/v1
kind: Job
metadata: {generateName: backfill-, namespace: ops}
spec: {template: {spec: {serviceAccountName: b}}}
`)
	if len(s.Workloads) != 2 || len(s.Warnings) != 0 {
		t.Fatalf("workloads=%+v warnings=%v", s.Workloads, s.Warnings)
	}
	if !strings.HasPrefix(s.Workloads[0].Name, "backfill-") || !strings.HasPrefix(s.Workloads[1].Name, "migrate-") {
		t.Errorf("names = %s, %s", s.Workloads[0].Name, s.Workloads[1].Name)
	}
}

func TestOwnedWorkloadWithDifferentIdentityIsKept(t *testing.T) {
	s := loadString(t, `
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: prod}
spec: {template: {spec: {serviceAccountName: web-sa}}}
---
apiVersion: apps/v1
kind: ReplicaSet
metadata:
  name: web-old
  namespace: prod
  ownerReferences: [{apiVersion: apps/v1, kind: Deployment, name: web, uid: x, controller: true}]
spec: {template: {spec: {serviceAccountName: admin-sa}}}
---
apiVersion: apps/v1
kind: ReplicaSet
metadata:
  name: web-new
  namespace: prod
  ownerReferences: [{apiVersion: apps/v1, kind: Deployment, name: web, uid: x, controller: true}]
spec: {template: {spec: {serviceAccountName: web-sa}}}
`)
	var got []string
	for _, w := range s.Workloads {
		got = append(got, w.Key()+"→"+w.ServiceAccount)
	}
	want := "Deployment/prod/web→web-sa,ReplicaSet/prod/web-old→admin-sa"
	if g := strings.Join(got, ","); g != want {
		t.Errorf("workloads = %s\nwant        %s", g, want)
	}
}

func TestClusterRoleBindingSAWithoutNamespaceWarns(t *testing.T) {
	s := loadString(t, `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: x}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
subjects: [{kind: ServiceAccount, name: robot}]
`)
	if len(s.Warnings) != 1 || !strings.Contains(s.Warnings[0], "API server rejects") {
		t.Errorf("warnings = %v", s.Warnings)
	}
	if got := s.Bindings[0].Subjects[0].String(); got != "ServiceAccount/default/robot" {
		t.Errorf("subject = %s", got)
	}
}

func TestMalformedAutomountWarns(t *testing.T) {
	s := loadString(t, `
apiVersion: v1
kind: ServiceAccount
metadata: {name: x, namespace: a}
automountServiceAccountToken: "false"
---
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: a}
spec: {serviceAccountName: x, automountServiceAccountToken: "no"}
`)
	if s.ServiceAccounts[0].AutomountToken != nil || s.Workloads[0].AutomountToken != nil {
		t.Error("malformed values should be treated as unset")
	}
	if len(s.Warnings) != 2 || !strings.Contains(s.Warnings[0], "non-boolean") {
		t.Errorf("warnings = %v", s.Warnings)
	}
}

func TestEmptyCollectionsMarshalAsArrays(t *testing.T) {
	s := load(t, Options{}, "krane-psp.json")
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "null") {
		t.Errorf("empty collections should be [], got %s", b)
	}
}

// writeTree creates files under a temp dir and returns it.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const saManifest = "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: a, namespace: x}\n"

func hasWarning(s *model.Snapshot, substr string) bool {
	for _, w := range s.Warnings {
		if strings.Contains(w, substr) {
			return true
		}
	}
	return false
}

func TestWalkSkipsBadSymlinks(t *testing.T) {
	dir := writeTree(t, map[string]string{"ok.yaml": saManifest, "sub/x.txt": ""})
	if err := os.Symlink(filepath.Join(dir, "missing.yaml"), filepath.Join(dir, "old.yaml")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	if err := os.Symlink(filepath.Join(dir, "sub"), filepath.Join(dir, "charts.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "ok.yaml"), filepath.Join(dir, "linked.yml")); err != nil {
		t.Fatal(err)
	}
	s, err := LoadFiles([]string{dir}, Options{})
	if err != nil {
		t.Fatalf("bad symlinks must not abort the load: %v", err)
	}
	if !hasWarning(s, "broken symlink") || !hasWarning(s, "symlink to a directory") {
		t.Errorf("warnings = %v", s.Warnings)
	}
	if len(s.ServiceAccounts) != 1 {
		t.Errorf("the file and its symlink are the same object: %+v", s.ServiceAccounts)
	}
}

func TestWalkSkipsHiddenFiles(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"rbac.yaml":              saManifest,
		".pre-commit-hooks.yaml": "- id: x\n  name: y\n",
	})
	s, err := LoadFiles([]string{dir}, Options{})
	if err != nil {
		t.Fatalf("hidden files should be skipped: %v", err)
	}
	if len(s.ServiceAccounts) != 1 || len(s.Warnings) != 0 {
		t.Errorf("sas=%v warnings=%v", s.ServiceAccounts, s.Warnings)
	}
	// An explicitly named hidden file is still read.
	if _, err := LoadFiles([]string{filepath.Join(dir, ".pre-commit-hooks.yaml")}, Options{}); err == nil {
		t.Error("an explicitly named non-manifest file should fail")
	}
}

func TestWalkSkipsNonManifestYAML(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"templates/sa.yaml": saManifest,
		"values.yaml":       "items: [foo, bar]\nreplicas: 3\n",
		"config.yaml":       "- just\n- a list\n",
	})
	s, err := LoadFiles([]string{dir}, Options{})
	if err != nil {
		t.Fatalf("non-manifest YAML in a walked directory must not abort: %v", err)
	}
	if len(s.ServiceAccounts) != 1 {
		t.Errorf("sas = %+v", s.ServiceAccounts)
	}
	if !hasWarning(s, "config.yaml: not a Kubernetes manifest") {
		t.Errorf("warnings = %v", s.Warnings)
	}
	if hasWarning(s, "values.yaml") {
		t.Errorf("a values file with an items key is simply not a List: %v", s.Warnings)
	}
}

func TestSuspiciousAPIVersionWarns(t *testing.T) {
	s := loadString(t, `
kind: ClusterRoleBinding
metadata: {name: no-version}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: User, name: x}]
---
apiVersion: rbac.authorization.k8s.io
kind: Role
metadata: {name: no-slash}
---
apiVersion: iam.example.io/v1
kind: Role
metadata: {name: some-crd}
`)
	if len(s.Bindings)+len(s.Roles) != 0 {
		t.Errorf("objects with a bad apiVersion are not analysed")
	}
	if !hasWarning(s, "ignoring ClusterRoleBinding with apiVersion <missing>") ||
		!hasWarning(s, "ignoring Role with apiVersion rbac.authorization.k8s.io") {
		t.Errorf("warnings = %v", s.Warnings)
	}
	if hasWarning(s, "iam.example.io") {
		t.Errorf("a CRD reusing the Role kind should be ignored quietly: %v", s.Warnings)
	}
}

func TestLabelsHandledConsistently(t *testing.T) {
	s := loadString(t, `
apiVersion: v1
kind: Namespace
metadata: {name: ns, labels: {team: platform, tier: 1}}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cr, labels: {team: platform, tier: 1}}
`)
	if len(s.Roles) != 1 || s.Roles[0].Labels["tier"] != "1" {
		t.Errorf("ClusterRole labels = %+v", s.Roles)
	}
	if len(s.Namespaces) != 1 || s.Namespaces[0].Labels["tier"] != "1" || s.Namespaces[0].Labels["team"] != "platform" {
		t.Errorf("Namespace labels = %+v", s.Namespaces)
	}
	if len(s.Warnings) != 2 || !hasWarning(s, "non-string value") {
		t.Errorf("warnings = %v", s.Warnings)
	}
}

func TestFlowMappingYAML(t *testing.T) {
	s := loadString(t, "{apiVersion: v1, kind: ServiceAccount, metadata: {name: b, namespace: x}}\n")
	if len(s.ServiceAccounts) != 1 {
		t.Errorf("flow-mapping YAML should parse: %+v", s)
	}
	j := loadString(t, `{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "c", "namespace": "x"}}`)
	if len(j.ServiceAccounts) != 1 {
		t.Errorf("JSON should still parse: %+v", j)
	}
}

func TestMalformedPodSpecWarns(t *testing.T) {
	s := loadString(t, `
apiVersion: apps/v1
kind: Deployment
metadata: {name: bad-template, namespace: a}
spec: {template: oops}
---
apiVersion: v1
kind: Pod
metadata: {name: bad-sa, namespace: a}
spec: {serviceAccountName: 123, serviceAccount: legacy}
`)
	var got []string
	for _, w := range s.Workloads {
		got = append(got, w.Key()+"→"+w.ServiceAccount)
	}
	if g := strings.Join(got, ","); g != "Deployment/a/bad-template→default,Pod/a/bad-sa→legacy" {
		t.Errorf("workloads = %s", g)
	}
	if !hasWarning(s, "malformed pod template") || !hasWarning(s, "serviceAccountName is not a string") {
		t.Errorf("warnings = %v", s.Warnings)
	}
}

func TestSourcesRecordFileAndLine(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "rbac.yaml")
	body := `# leading comment
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: one}
rules: []
---

apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata:
    name: two
    namespace: dev
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: one}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata:
    name: "three"
`
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadFiles([]string{file}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range s.Roles {
		got[r.Key()] = fmt.Sprintf("%s:%d", filepath.Base(r.Source.File), r.Source.Line)
	}
	for _, b := range s.Bindings {
		got[b.Key()] = fmt.Sprintf("%s:%d", filepath.Base(b.Source.File), b.Source.Line)
	}
	want := map[string]string{
		"ClusterRole/one":     "rbac.yaml:3",
		"RoleBinding/dev/two": "rbac.yaml:15",
		"ClusterRole/three":   "rbac.yaml:21",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s at %s, want %s", k, got[k], v)
		}
	}

	// JSON Lists with inline metadata, and no file for readers.
	s = load(t, Options{}, "list.json")
	if b := s.Bindings[0]; b.Source == nil || b.Source.Line != 3 {
		t.Errorf("list.json binding source = %+v", b.Source)
	}
	b := NewBuilder(Options{})
	if err := b.AddReader(strings.NewReader(body), "stdin"); err != nil {
		t.Fatal(err)
	}
	if r := b.Snapshot().Roles[0]; r.Source != nil {
		t.Errorf("objects not read from a file have no source: %+v", r.Source)
	}
}

func writeTemp(t *testing.T, name, body string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestListItemsLocatedByTheirOwnMetadata(t *testing.T) {
	// Same name on every item, and on roleRef and subject lines: each
	// object must still get its own line.
	file := writeTemp(t, "list.yaml", `apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: ServiceAccount
  metadata: {name: foo, namespace: dev}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata:
    name: foo
    namespace: dev
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: foo}
  subjects: [{kind: ServiceAccount, name: foo}]
  metadata:
    name: foo
    namespace: dev
`)
	s, err := LoadFiles([]string{file}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if l := s.Roles[0].Source.Line; l != 10 {
		t.Errorf("role at line %d, want 10", l)
	}
	if l := s.Bindings[0].Source.Line; l != 17 {
		t.Errorf("binding at line %d, want 17", l)
	}

	// Single-line JSON: every item is on line 1.
	file = writeTemp(t, "one.json", `{"kind":"List","apiVersion":"v1","items":[{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"a"}},{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"b"}}]}`)
	if s, err = LoadFiles([]string{file}, Options{}); err != nil {
		t.Fatal(err)
	}
	for _, r := range s.Roles {
		if r.Source.Line != 1 {
			t.Errorf("%s at line %d", r.Key(), r.Source.Line)
		}
	}
}

func TestSeparatorComments(t *testing.T) {
	file := writeTemp(t, "c.yaml", `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: one}
--- # the second document
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: two}
`)
	s, err := LoadFiles([]string{file}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Roles) != 2 || s.Roles[1].Source.Line != 5 {
		t.Errorf("roles = %+v", s.Roles)
	}
	bad := writeTemp(t, "bad.yaml", "kind: Namespace\n--- kind: x\n")
	if _, err := LoadFiles([]string{bad}, Options{}); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("content after --- should be an error naming the line, got %v", err)
	}
}

func TestAddDefaultRoles(t *testing.T) {
	roles := defaultRoles()
	for _, name := range []string{"cluster-admin", "admin", "edit", "view"} {
		r, ok := roles[name]
		if !ok || len(r.Rules) == 0 || r.Labels["kubernetes.io/bootstrapping"] != "rbac-defaults" {
			t.Errorf("%s: %+v", name, r)
		}
		// admin, edit and view take in roles labelled aggregate-to-NAME.
		aggregates := len(r.AggregationSelectors) == 1 &&
			r.AggregationSelectors[0].MatchLabels["rbac.authorization.k8s.io/aggregate-to-"+name] == "true"
		if aggregates != (name != "cluster-admin") {
			t.Errorf("%s aggregation selectors: %+v", name, r.AggregationSelectors)
		}
	}
	b := NewBuilder(Options{})
	body := `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: a}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: User, name: alice}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: e, namespace: dev}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: edit}
subjects: [{kind: User, name: bob}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: edit}
rules: [{apiGroups: [""], resources: [configmaps], verbs: [get]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: o, namespace: dev}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: custom}
subjects: [{kind: User, name: carol}]
`
	if err := b.AddReader(strings.NewReader(body), "t"); err != nil {
		t.Fatal(err)
	}
	b.AddDefaultRoles()
	s := b.Snapshot()
	keys := map[string]int{}
	for _, r := range s.Roles {
		keys[r.Name] = len(r.Rules)
	}
	// cluster-admin is assumed; the input's own edit wins; custom is not a default.
	if keys["cluster-admin"] != 2 || keys["edit"] != 1 || len(keys) != 2 {
		t.Errorf("roles = %v", keys)
	}
	if len(s.Warnings) != 1 || !strings.Contains(s.Warnings[0], "of ClusterRole cluster-admin, which") {
		t.Errorf("warnings = %v", s.Warnings)
	}
}
