package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leeclarkuk/Lift/internal/output"
)

const scanFixture = "../../testdata/graph"

func exitCode(err error) int {
	var e *ExitCodeError
	if errors.As(err, &e) {
		return e.Code
	}
	if err != nil {
		return ExitError
	}
	return ExitOK
}

func TestScanTable(t *testing.T) {
	out, _, err := run(t, "scan", "-f", scanFixture)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"SEVERITY", "CRITICAL", "LIFT-001", "LIFT-042", "[escalation]", "findings ("} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q", want)
		}
	}
}

func TestScanFailOn(t *testing.T) {
	_, _, err := run(t, "scan", "-f", scanFixture, "--fail-on", "critical")
	if exitCode(err) != ExitFindings || !strings.Contains(err.Error(), "at or above critical") {
		t.Errorf("err = %v", err)
	}
	// LIFT-001 is the fixture's only critical rule.
	if _, _, err := run(t, "scan", "-f", scanFixture, "--fail-on", "critical", "--disable", "LIFT-001"); err != nil {
		t.Errorf("no critical findings left, scan should pass: %v", err)
	}
	if _, _, err := run(t, "scan", "-f", scanFixture, "--fail-on", "urgent"); exitCode(err) != ExitError {
		t.Errorf("bad --fail-on: %v", err)
	}
}

func scanJSON(t *testing.T, args ...string) (output.Report, error) {
	t.Helper()
	out, _, err := run(t, append([]string{"scan", "-o", "json", "-f", scanFixture}, args...)...)
	var r output.Report
	if jerr := json.Unmarshal([]byte(out), &r); jerr != nil {
		t.Fatalf("bad json (%v): %s", jerr, out)
	}
	return r, err
}

func TestScanBaseline(t *testing.T) {
	file := filepath.Join(t.TempDir(), "baseline.json")
	if _, _, err := run(t, "scan", "-f", scanFixture, "--write-baseline", file); err != nil {
		t.Fatal(err)
	}
	r, err := scanJSON(t, "--baseline", file, "--fail-on", "info")
	if err != nil {
		t.Fatalf("nothing is new, so the scan should pass: %v", err)
	}
	if r.Summary.New == nil || *r.Summary.New != 0 || *r.Summary.Resolved != 0 || r.Summary.Total == 0 {
		t.Errorf("summary = %+v", r.Summary)
	}

	// Drop one finding from the baseline: it becomes new and fails the scan.
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var b struct {
		Version  int              `json:"version"`
		Findings []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	b.Findings = b.Findings[1:]
	raw, _ = json.Marshal(b)
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err = scanJSON(t, "--baseline", file, "--fail-on", "info")
	if exitCode(err) != ExitFindings || !strings.Contains(err.Error(), "1 new finding at") {
		t.Errorf("err = %v", err)
	}
	if *r.Summary.New != 1 {
		t.Errorf("new = %d", *r.Summary.New)
	}

	if _, _, err := run(t, "scan", "-f", scanFixture, "--baseline", file, "--write-baseline", file); err == nil {
		t.Error("--baseline and --write-baseline together should fail")
	}
}

func TestScanSuppressionsFromConfig(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "lift.yaml")
	body := `
disable: [LIFT-035]
severity: {LIFT-042: critical}
suppressions:
  - rule: LIFT-001
    target: "*"
    reason: accepted for test
  - rule: LIFT-099
    reason: stale
`
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	// A suppression for a rule that matches nothing is only a warning.
	r, err := scanJSON(t, "--config", cfg)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	suppressed, dangling := 0, false
	for _, f := range r.Findings {
		if f.RuleID == "LIFT-035" {
			t.Error("LIFT-035 is disabled")
		}
		if f.RuleID == "LIFT-001" && f.Suppressed == nil {
			t.Error("LIFT-001 should be suppressed")
		}
		if f.Suppressed != nil {
			suppressed++
		}
		if f.RuleID == "LIFT-042" {
			dangling = f.Severity.String() == "critical"
		}
	}
	if suppressed == 0 || suppressed != r.Summary.Suppressed || !dangling {
		t.Errorf("suppressed=%d summary=%+v dangling-critical=%v", suppressed, r.Summary, dangling)
	}
	warned := false
	for _, w := range r.Warnings {
		warned = warned || strings.Contains(w, "LIFT-099")
	}
	if !warned {
		t.Errorf("expected a warning about the stale suppression, got %v", r.Warnings)
	}

	// Suppressed findings are listed only with --show-suppressed.
	out, _, err := run(t, "scan", "-f", scanFixture, "--config", cfg)
	if err != nil || strings.Contains(out, "suppressed: accepted") || !strings.Contains(out, " suppressed.") {
		t.Errorf("table hides suppressed findings: %v\n%s", err, out)
	}
	out, _, _ = run(t, "scan", "-f", scanFixture, "--config", cfg, "--show-suppressed")
	if !strings.Contains(out, "[suppressed: accepted for test]") {
		t.Errorf("--show-suppressed:\n%s", out)
	}
}

func TestScanConfigErrors(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("disable: [NOPE]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := run(t, "scan", "-f", scanFixture, "--config", bad); err == nil || !strings.Contains(err.Error(), "unknown rule NOPE") {
		t.Errorf("err = %v", err)
	}
	if _, _, err := run(t, "scan", "-f", scanFixture, "--disable", "NOPE"); err == nil {
		t.Error("--disable with unknown id should fail")
	}

	// Disabling a rule twice, or one a rule file already disabled, is fine.
	off := filepath.Join(dir, "off.yaml")
	if err := os.WriteFile(off, []byte("rules: [{id: LIFT-035, disabled: true}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	twice := filepath.Join(dir, "twice.yaml")
	if err := os.WriteFile(twice, []byte("rules: [./off.yaml]\ndisable: [LIFT-035]\nseverity: {LIFT-035: low}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := run(t, "scan", "-f", scanFixture, "--config", twice, "--disable", "LIFT-035"); err != nil {
		t.Errorf("already-disabled rule: %v", err)
	}
}

func TestScanCleanJSONHasEmptyList(t *testing.T) {
	clean := filepath.Join(t.TempDir(), "clean.yaml")
	if err := os.WriteFile(clean, []byte("apiVersion: v1\nkind: Namespace\nmetadata: {name: quiet}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, err := run(t, "scan", "-o", "json", "-f", clean)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"findings": []`) {
		t.Errorf("findings should be an empty list:\n%s", out)
	}
}

const customRules = `
rules:
  - id: ORG-001
    title: Reads secrets in dev
    severity: medium
    scope: namespace
    match: [{verbs: [get], resources: [secrets]}]
    when: scope == 'dev'
    tests:
      - name: dev reader
        manifests: |
          apiVersion: rbac.authorization.k8s.io/v1
          kind: RoleBinding
          metadata: {name: r, namespace: dev}
          roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view-secrets}
          subjects: [{kind: User, name: dana}]
          ---
          apiVersion: rbac.authorization.k8s.io/v1
          kind: ClusterRole
          metadata: {name: view-secrets}
          rules: [{apiGroups: [""], resources: [secrets], verbs: [get]}]
        expect: ["User/dana@dev"]
`

func TestRulesCommands(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "rules.yaml")
	if err := os.WriteFile(good, []byte(customRules), 0o600); err != nil {
		t.Fatal(err)
	}

	out, _, err := run(t, "rules", "test", "-v", good)
	if err != nil || !strings.Contains(out, "ok    ORG-001 / dev reader") || !strings.Contains(out, "1 tests, 0 failed") {
		t.Errorf("rules test: %v\n%s", err, out)
	}

	failing := filepath.Join(dir, "failing.yaml")
	if err := os.WriteFile(failing, []byte(strings.Replace(customRules, `"User/dana@dev"`, `"User/erin@dev"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, err = run(t, "rules", "test", failing)
	if exitCode(err) != ExitError || !strings.Contains(out, "want: User/erin@dev") || !strings.Contains(out, "got:  User/dana@dev") {
		t.Errorf("failing rules test: %v\n%s", err, out)
	}

	if _, _, err := run(t, "rules", "test", good, "--disable", "ORG-001"); err == nil {
		t.Error("--disable with rule files should be rejected, not ignored")
	}

	out, _, err = run(t, "rules", "test")
	if err != nil || !strings.Contains(out, " 0 failed") {
		t.Errorf("built-in rule tests: %v\n%s", err, out)
	}

	out, _, err = run(t, "rules", "lint", good)
	if err != nil || !strings.Contains(out, "1 rules OK") {
		t.Errorf("lint: %v\n%s", err, out)
	}
	badCEL := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badCEL, []byte(strings.Replace(customRules, "scope == 'dev'", "scope ==", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := run(t, "rules", "lint", badCEL); err == nil {
		t.Error("lint should reject bad CEL")
	}

	out, _, err = run(t, "rules", "list", "--rules", good)
	if err != nil || !strings.Contains(out, "ORG-001") || !strings.Contains(out, "LIFT-001") {
		t.Errorf("list: %v\n%s", err, out)
	}
	out, _, err = run(t, "rules", "list", "-o", "json", "--disable", "LIFT-001")
	var items []map[string]any
	if err != nil || json.Unmarshal([]byte(out), &items) != nil || len(items) == 0 {
		t.Fatalf("list json: %v\n%s", err, out)
	}
	for _, it := range items {
		if it["id"] == "LIFT-001" {
			t.Error("disabled rule listed")
		}
	}

	// Custom rules feed the scan.
	out, _, err = run(t, "scan", "-f", scanFixture, "--rules", good, "-o", "json")
	if err != nil || !strings.Contains(out, `"ruleID": "ORG-001"`) {
		t.Errorf("custom rule not in scan: %v", err)
	}
}

func TestScanReports(t *testing.T) {
	dir := t.TempDir()
	sarif, junit, md := filepath.Join(dir, "lift.sarif"), filepath.Join(dir, "lift.xml"), filepath.Join(dir, "summary.md")
	// From the repository root, as in CI, so SARIF URIs are relative.
	t.Chdir("../..")
	out, _, err := run(t, "scan", "-f", "testdata/graph", "--fail-on", "critical",
		"--report", "sarif="+sarif, "--report", "junit="+junit, "--report", "md="+md)
	// Reports are written even when the scan fails.
	if exitCode(err) != ExitFindings || !strings.Contains(out, "SEVERITY") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	raw, err := os.ReadFile(sarif)
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	results := log.Runs[0].Results
	if len(results) == 0 {
		t.Fatal("no SARIF results")
	}
	for _, r := range results {
		if len(r.Locations) == 0 || !strings.HasPrefix(r.Locations[0].PhysicalLocation.ArtifactLocation.URI, "testdata/graph/") {
			t.Errorf("%s has no manifest location: %+v", r.RuleID, r.Locations)
		}
	}
	for _, f := range []string{junit, md} {
		if info, err := os.Stat(f); err != nil || info.Size() == 0 {
			t.Errorf("%s not written: %v", f, err)
		}
	}

	out, _, err = run(t, "scan", "-f", "testdata/graph", "-o", "junit")
	if err != nil || !strings.HasPrefix(out, "<?xml") {
		t.Errorf("-o junit: %v", err)
	}
	for _, bad := range [][]string{
		{"--report", "sarif"}, {"--report", "xml=x"}, {"-o", "yaml"},
		{"--report", "sarif=" + sarif, "--report", "junit=" + sarif},
		{"--write-baseline", sarif, "--report", "sarif=" + sarif},
	} {
		if _, _, err := run(t, append([]string{"scan", "-f", "testdata/graph"}, bad...)...); exitCode(err) != ExitError {
			t.Errorf("%v should be a usage error: %v", bad, err)
		}
	}
}

func TestSARIFFromStdinWarns(t *testing.T) {
	f, err := os.Open(filepath.Join(scanFixture, "direct.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	stdin := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = stdin }()
	out, errOut, err := run(t, "scan", "-f", "-", "-o", "sarif")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut, "left out of SARIF") || !strings.Contains(out, `"results": []`) {
		t.Errorf("stderr = %s\nstdout = %s", errOut, out)
	}
}
