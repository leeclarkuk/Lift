package ingest

import (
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
	if len(s.Warnings) != 1 || !strings.Contains(s.Warnings[0], "has no namespace") {
		t.Errorf("warnings = %v", s.Warnings)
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
