package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMainExitCodes(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := Main("lift", []string{"version"}, &out, &errOut); code != ExitOK || !strings.HasPrefix(out.String(), "lift ") {
		t.Errorf("version: %d %q", code, out.String())
	}
	errOut.Reset()
	if code := Main("lift", []string{"scan", "-f", scanFixture, "--fail-on", "critical"}, &out, &errOut); code != ExitFindings || !strings.Contains(errOut.String(), "at or above critical") {
		t.Errorf("scan: %d %q", code, errOut.String())
	}
	errOut.Reset()
	if code := Main("lift", []string{"scan", "-f", "no-such-dir"}, &out, &errOut); code != ExitError || !strings.HasPrefix(errOut.String(), "error: ") {
		t.Errorf("bad input: %d %q", code, errOut.String())
	}
}

func TestKubectlPluginName(t *testing.T) {
	var out bytes.Buffer
	if code := Main("kubectl lift", []string{"scan", "--help"}, &out, &out); code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out.String(), "kubectl lift scan") {
		t.Errorf("help should name the plugin as kubectl lift:\n%s", out.String())
	}
}

// fakeOnPath installs an executable script called name on a PATH of its
// own that prints the manifests.
func fakeOnPath(t *testing.T, name, manifests string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "out.yaml")
	if err := os.WriteFile(out, []byte(manifests), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\ncat '"+out+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

const adminBinding = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: chart-admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: app}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cluster-admin}
rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
`

func TestHelmInput(t *testing.T) {
	fakeOnPath(t, "helm", adminBinding)
	out, _, err := run(t, "who-can", "*", "*", "--helm", "./chart", "--helm-namespace", "apps")
	if err != nil {
		t.Fatal(err)
	}
	// The subject has no namespace; the release namespace is assumed.
	if !strings.Contains(out, "ServiceAccount/apps/app") {
		t.Errorf("who-can over a rendered chart:\n%s", out)
	}
	out, _, err = run(t, "snapshot", "--helm", "./chart", "-o", "json")
	if err != nil || !strings.Contains(out, `"cluster": "helm:./chart"`) {
		t.Errorf("snapshot label: %v\n%s", err, out)
	}
}

// The release namespace applies to the chart's objects only, not to files
// read alongside it.
func TestHelmNamespaceOnlyForChart(t *testing.T) {
	fakeOnPath(t, "helm", adminBinding)
	file := filepath.Join(t.TempDir(), "rbac.yaml")
	other := `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: file-admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: tool}]
`
	if err := os.WriteFile(file, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, err := run(t, "who-can", "*", "*", "-f", file, "--helm", "./chart", "--helm-namespace", "apps")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ServiceAccount/apps/app") || !strings.Contains(out, "ServiceAccount/default/tool") {
		t.Errorf("namespaces of chart and file subjects:\n%s", out)
	}
}

func TestHelmFlagsNeedHelm(t *testing.T) {
	_, _, err := run(t, "scan", "--helm-values", "prod.yaml")
	if err == nil || !strings.Contains(err.Error(), "need --helm") {
		t.Errorf("err = %v, want a --helm error rather than a live scan", err)
	}
}

func TestKustomizeInput(t *testing.T) {
	fakeOnPath(t, "kustomize", adminBinding)
	out, _, err := run(t, "scan", "-k", "overlays/prod", "--fail-on", "critical", "--default-namespace", "web")
	if exitCode(err) != ExitFindings || !strings.Contains(out, "ServiceAccount/web/app") {
		t.Errorf("err = %v\n%s", err, out)
	}
}
