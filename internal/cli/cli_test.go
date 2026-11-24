package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leeclarkuk/Lift/internal/model"
)

func run(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	root := NewRootCommand("lift", &out, &errOut)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errOut.String(), err
}

// A converted Krane whitelist silences the findings it names in a scan.
func TestKraneWhitelistSuppresses(t *testing.T) {
	dir := t.TempDir()
	wl := filepath.Join(dir, "whitelist.yaml")
	if err := os.WriteFile(wl, []byte("rules:\n  global:\n    whitelist_subject_names: [dev-user]\n    whitelist_role_names: [imp-all]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, err := run(t, "krane", "whitelist", wl)
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, ".lift.yaml")
	if err := os.WriteFile(cfg, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, err = run(t, "scan", "-f", "../../testdata/graph", "--config", cfg, "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Findings []struct {
			Target     string          `json:"target"`
			Suppressed json.RawMessage `json:"suppressed"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		named := f.Target == "User/dev-user" || f.Target == "ClusterRole/imp-all"
		if named {
			seen[f.Target] = true
		}
		if suppressed := len(f.Suppressed) > 0 && string(f.Suppressed) != "null"; suppressed != named {
			t.Errorf("%s: suppressed = %v", f.Target, suppressed)
		}
	}
	if len(seen) != 2 {
		t.Errorf("the fixture should have findings for both: %v", seen)
	}
	if out, _, err := run(t, "krane", "rules"); err != nil || !strings.Contains(out, "risky-exec-pods") {
		t.Errorf("krane rules: %v\n%s", err, out)
	}
}

func TestSnapshotJSON(t *testing.T) {
	out, _, err := run(t, "snapshot", "-o", "json", "-f", "../../testdata/ingest/multi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var s model.Snapshot
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(s.Roles) != 3 {
		t.Errorf("roles = %d, want 3", len(s.Roles))
	}
	if s.Cluster != "../../testdata/ingest/multi.yaml" {
		t.Errorf("cluster label should default to the input path, got %q", s.Cluster)
	}
	out, _, err = run(t, "snapshot", "-o", "json", "--cluster", "prod-eu", "-f", "../../testdata/ingest/multi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(out), &s); err != nil || s.Cluster != "prod-eu" {
		t.Errorf("--cluster not applied: %q %v", s.Cluster, err)
	}
}

func TestSnapshotSummaryWarnsOnStderr(t *testing.T) {
	out, errOut, err := run(t, "snapshot", "-f", "../../testdata/ingest/dup.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Roles") || !strings.Contains(errOut, "warning:") {
		t.Errorf("stdout=%q stderr=%q", out, errOut)
	}
}

// TestMain points KUBECONFIG at nothing, so tests without file input can
// never read a real cluster from the developer's kubeconfig.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "lift-cli-test")
	if err != nil {
		panic(err)
	}
	os.Setenv("KUBECONFIG", filepath.Join(dir, "no-kubeconfig"))
	os.Unsetenv("KUBERNETES_SERVICE_HOST")
	os.Setenv("HOME", dir) // ~/.kube/config
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func TestSnapshotErrors(t *testing.T) {
	// No file input means the live cluster, and there is no kubeconfig.
	if _, _, err := run(t, "snapshot"); err == nil || !strings.Contains(err.Error(), "kubeconfig") {
		t.Errorf("expected a kubeconfig error without input, got %v", err)
	}
	if _, _, err := run(t, "snapshot", "-f", "../../testdata/ingest/multi.yaml", "--context", "prod"); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Errorf("files and live flags together: %v", err)
	}
	if _, _, err := run(t, "snapshot", "--in-cluster"); err == nil || !strings.Contains(err.Error(), "in-cluster") {
		t.Errorf("--in-cluster outside a pod: %v", err)
	}
	if _, _, err := run(t, "snapshot", "-o", "xml", "-f", "../../testdata/ingest/multi.yaml"); err == nil {
		t.Error("expected error for unknown format")
	}
}

func TestFilenameWithComma(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "eu,us")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("../../testdata/ingest/multi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "rbac.yaml")
	if err := os.WriteFile(f, src, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := run(t, "snapshot", "-f", f); err != nil {
		t.Fatalf("a comma in a path must not split it: %v", err)
	}
}
