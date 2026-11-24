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

func TestSnapshotErrors(t *testing.T) {
	if _, _, err := run(t, "snapshot"); err == nil {
		t.Error("expected error without -f")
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
