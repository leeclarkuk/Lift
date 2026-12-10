package ingest

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeTool writes an executable script that records its arguments to
// args.txt beside it and prints out.
func fakeTool(t *testing.T, name, out string) (bin, argsFile string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts")
	}
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args.txt")
	outFile := filepath.Join(dir, "out.yaml")
	if err := os.WriteFile(outFile, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	bin = filepath.Join(dir, name)
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsFile + "'\ncat '" + outFile + "'\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin, argsFile
}

func TestAddHelm(t *testing.T) {
	chart := t.TempDir()
	if err := os.MkdirAll(filepath.Join(chart, "templates"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(chart, "templates", "rbac.yaml"), []byte("# template"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin, argsFile := fakeTool(t, "helm", `---
# Source: mychart/templates/rbac.yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: mychart-admin}
rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
---
# Source: mychart/charts/sub/templates/sa.yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: sub}
`)
	b := NewBuilder(Options{DefaultNamespace: "apps"})
	err := b.AddHelm(context.Background(), HelmOptions{Chart: chart, Release: "r1", Namespace: "apps",
		Values: []string{"v.yaml"}, Set: []string{"a=b"}, Binary: bin})
	if err != nil {
		t.Fatal(err)
	}
	args, _ := os.ReadFile(argsFile)
	want := "template\nr1\n" + chart + "\n--namespace\napps\n--values\nv.yaml\n--set\na=b\n"
	if string(args) != want {
		t.Errorf("helm args:\n%s\nwant:\n%s", args, want)
	}
	s := b.Snapshot()
	src := map[string]string{}
	for _, r := range s.Roles {
		if r.Source != nil {
			src[r.Key()] = r.Source.File
			if r.Source.Line != 0 {
				t.Errorf("%s: rendered objects have no line, got %d", r.Key(), r.Source.Line)
			}
		} else {
			src[r.Key()] = ""
		}
	}
	if src["ClusterRole/mychart-admin"] != filepath.Join(chart, "templates", "rbac.yaml") {
		t.Errorf("admin source = %q", src["ClusterRole/mychart-admin"])
	}
	if s, ok := src["Role/apps/sub"]; !ok || s != "" {
		t.Errorf("a template file that does not exist gives no source: %v", src)
	}
}

func TestAddHelmErrors(t *testing.T) {
	if err := NewBuilder(Options{}).AddHelm(context.Background(), HelmOptions{Chart: "x", Binary: "no-such-helm"}); err == nil || !strings.Contains(err.Error(), "needs the helm command") {
		t.Errorf("err = %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	bin := filepath.Join(t.TempDir(), "helm")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho 'Error: chart not found' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := NewBuilder(Options{}).AddHelm(context.Background(), HelmOptions{Chart: "x", Binary: bin}); err == nil || !strings.Contains(err.Error(), "chart not found") {
		t.Errorf("stderr should be in the error: %v", err)
	}
	// --set values may be secrets: they stay out of the error.
	err := NewBuilder(Options{}).AddHelm(context.Background(), HelmOptions{Chart: "x", Binary: bin, Set: []string{"db.password=hunter2"}})
	if err == nil || strings.Contains(err.Error(), "hunter2") || !strings.Contains(err.Error(), "--set …") {
		t.Errorf("err = %v", err)
	}
}

func TestAddKustomize(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "base"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "base", "rbac.yaml"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin, argsFile := fakeTool(t, "kustomize", `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: admins
  annotations:
    config.kubernetes.io/origin: |
      path: base/rbac.yaml
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: Group, name: ops}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: remote
  annotations:
    config.kubernetes.io/origin: |
      path: rbac.yaml
      repo: https://example.com/other
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
`)
	b := NewBuilder(Options{})
	if err := b.AddKustomize(context.Background(), KustomizeOptions{Dir: dir, Binary: bin}); err != nil {
		t.Fatal(err)
	}
	if args, _ := os.ReadFile(argsFile); string(args) != "build\n"+dir+"\n" {
		t.Errorf("args = %q", args)
	}
	for _, bd := range b.Snapshot().Bindings {
		switch bd.Name {
		case "admins":
			if bd.Source == nil || bd.Source.File != filepath.Join(dir, "base", "rbac.yaml") {
				t.Errorf("admins source = %+v", bd.Source)
			}
		case "remote":
			if bd.Source != nil {
				t.Errorf("remote origins give no source: %+v", bd.Source)
			}
		}
	}
}

func TestRenderedThenFilesKeepLines(t *testing.T) {
	// After rendered input, file input gets lines again.
	bin, _ := fakeTool(t, "helm", "apiVersion: v1\nkind: Namespace\nmetadata: {name: x}\n")
	b := NewBuilder(Options{})
	if err := b.AddHelm(context.Background(), HelmOptions{Chart: "remote/chart", Binary: bin}); err != nil {
		t.Fatal(err)
	}
	file := writeTemp(t, "r.yaml", "\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: c}\n")
	if err := b.AddPaths([]string{file}); err != nil {
		t.Fatal(err)
	}
	if r := b.Snapshot().Roles[0]; r.Source == nil || r.Source.Line != 2 {
		t.Errorf("source = %+v", r.Source)
	}
}
