package output

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leeclarkuk/Lift/internal/findings"
)

var update = flag.Bool("update", false, "rewrite golden files")

func ptr[T any](v T) *T { return &v }

// sample is a report exercising every rendering case: escalation, a
// suppressed finding, baseline states, multiple locations, a finding with
// no location, a rule with no findings, and characters needing escaping.
func sample() *Report {
	fs := []findings.Finding{
		{RuleID: "LIFT-001", Title: "Subject is effectively a cluster admin", Severity: findings.Critical, Category: "privilege",
			Description: "Full control.", Remediation: "Remove the binding.", Target: "User/dev-user", Escalated: true,
			Paths: []string{"⇒[create-workload in ci] ServiceAccount/ci/deployer → ClusterRoleBinding/deployer-admin → ClusterRole/cluster-admin"},
			Locations: []findings.Location{
				{Object: "RoleBinding/ci/dev-deploys", File: "manifests/rbac.yaml", Line: 10},
				{Object: "ClusterRoleBinding/deployer-admin", File: "manifests/admin.yaml", Line: 3},
			},
			New: ptr(true)},
		{RuleID: "LIFT-003", Title: "Subject can read secrets in a namespace", Severity: findings.Medium, Category: "secrets",
			Target: "User/a|b", Namespace: "dev", Paths: []string{"RoleBinding/dev/x → Role/dev/<reader>"},
			Locations: []findings.Location{{Object: "RoleBinding/dev/x", File: "./manifests/dev.yaml", Line: 1}},
			New:       ptr(false)},
		{RuleID: "LIFT-003", Title: "Subject can read secrets in a namespace", Severity: findings.Medium, Category: "secrets",
			Target: "ServiceAccount/ci/builder", Namespace: "ci", Workloads: []string{"Deployment/ci/build"},
			Locations:  []findings.Location{{Object: "RoleBinding/ci/b", File: "manifests/ci.yaml", Line: 4}},
			Suppressed: &findings.Suppression{Rule: "LIFT-003", Reason: "build needs it"}, New: ptr(true)},
		{RuleID: "LIFT-035", Title: "Role is not used", Severity: findings.Info, Target: "ClusterRole/old", New: ptr(true)},
	}
	for i := range fs {
		fs[i].Fingerprint = findings.Fingerprint(fs[i].RuleID, fs[i].Target, fs[i].Namespace)
	}
	r := &Report{
		Cluster: "manifests", Findings: fs, Warnings: []string{"x defined more than once"},
		FailOn: findings.High, Version: "v0.0.0-test",
		Rules: []Rule{
			{ID: "LIFT-001", Title: "Subject is effectively a cluster admin", Severity: findings.Critical, Category: "privilege", Description: "Full control.", Remediation: "Remove the binding."},
			{ID: "LIFT-003", Title: "Subject can read secrets in a namespace", Severity: findings.Medium, Category: "secrets"},
			{ID: "LIFT-035", Title: "Role is not used", Severity: findings.Info},
			{ID: "LIFT-040", Title: "Unauthenticated users are granted access", Severity: findings.Critical},
		},
	}
	r.Summarize(ptr(2))
	return r
}

func render(t *testing.T, format string, r *Report, opts Options) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := Write(&buf, format, r, opts); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestGolden(t *testing.T) {
	for _, format := range Formats {
		t.Run(format, func(t *testing.T) {
			got := render(t, format, sample(), Options{})
			file := filepath.Join("testdata", format+".golden")
			if *update {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(file)
			if err != nil {
				t.Fatalf("%v (run with -update)", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s output differs from %s (run with -update and review the diff):\n%s", format, file, got)
			}
		})
	}
}

func TestSummarize(t *testing.T) {
	s := sample().Summary
	if s.Total != 3 || s.Suppressed != 1 || *s.New != 2 || *s.Resolved != 2 || s.BySeverity["medium"] != 1 {
		t.Errorf("summary = %+v", s)
	}
	r := &Report{Findings: sample().Findings}
	r.Summarize(nil)
	if r.Summary.New != nil || r.Summary.Resolved != nil {
		t.Error("no baseline: new and resolved stay unset")
	}
}

func TestSARIFIsConsistent(t *testing.T) {
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string } `json:"artifactLocation"`
						Region           *struct{ StartLine int }
					} `json:"physicalLocation"`
				} `json:"locations"`
				BaselineState string              `json:"baselineState"`
				Suppressions  []map[string]string `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	r := sample()
	if err := json.Unmarshal(render(t, SARIF, r, Options{}), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	// LIFT-035's finding has no location, so it is left out.
	if log.Version != "2.1.0" || len(run.Tool.Driver.Rules) != 4 || len(run.Results) != 3 || r.Unlocated() != 1 {
		t.Fatalf("shape: %+v", log)
	}
	for _, res := range run.Results {
		if run.Tool.Driver.Rules[res.RuleIndex].ID != res.RuleID {
			t.Errorf("ruleIndex %d does not point at %s", res.RuleIndex, res.RuleID)
		}
		for _, l := range res.Locations {
			if strings.HasPrefix(l.PhysicalLocation.ArtifactLocation.URI, "./") || (l.PhysicalLocation.Region != nil && l.PhysicalLocation.Region.StartLine < 1) {
				t.Errorf("bad location %+v", l)
			}
		}
	}
	if res := run.Results[0]; res.Level != "error" || res.BaselineState != "new" || len(res.Locations) != 1 {
		t.Errorf("first result: %+v", res)
	}
	if res := run.Results[1]; res.Level != "warning" || res.BaselineState != "unchanged" {
		t.Errorf("second result: %+v", res)
	}
	if res := run.Results[2]; len(res.Suppressions) != 1 || res.Suppressions[0]["justification"] != "build needs it" {
		t.Errorf("suppressed result: %+v", res)
	}
	if sev := run.Tool.Driver.Rules[0].Properties["security-severity"]; sev != "9.5" {
		t.Errorf("security-severity = %v", sev)
	}
}

func TestJUnitCounts(t *testing.T) {
	var suites junitSuites
	if err := xml.Unmarshal(render(t, JUnit, sample(), Options{}), &suites); err != nil {
		t.Fatal(err)
	}
	// Critical new finding fails; the unchanged one, the suppressed one and
	// the info one below --fail-on high are skipped; LIFT-040 passes.
	if suites.Tests != 5 || suites.Failures != 1 || suites.Skipped != 3 || len(suites.Suites) != 4 {
		t.Errorf("counts = %d tests, %d failures, %d skipped, %d suites", suites.Tests, suites.Failures, suites.Skipped, len(suites.Suites))
	}
	reasons := map[string]bool{}
	for _, s := range suites.Suites {
		for _, c := range s.Cases {
			if c.Skipped != nil {
				reasons[c.Skipped.Message] = true
			}
		}
	}
	for _, want := range []string{"in baseline", "suppressed: build needs it", "below --fail-on high"} {
		if !reasons[want] {
			t.Errorf("no case skipped as %q (got %v)", want, reasons)
		}
	}

	// Without --fail-on, every finding that counts fails.
	r := sample()
	r.FailOn = 0
	if err := xml.Unmarshal(render(t, JUnit, r, Options{}), &suites); err != nil {
		t.Fatal(err)
	}
	if suites.Failures != 2 {
		t.Errorf("failures without --fail-on = %d, want 2", suites.Failures)
	}
}

func TestMarkdownEscapesAndCaps(t *testing.T) {
	md := string(render(t, Markdown, sample(), Options{}))
	if !strings.Contains(md, `User/a\|b`) || !strings.Contains(md, "&lt;reader&gt;") || strings.Contains(md, "ServiceAccount/ci/builder") {
		t.Errorf("escaping or suppression wrong:\n%s", md)
	}
	if !strings.Contains(md, "**Failed:** 1 at or above high.") {
		t.Errorf("status line:\n%s", md)
	}
	if !strings.Contains(string(render(t, Markdown, sample(), Options{ShowSuppressed: true})), "ServiceAccount/ci/builder") {
		t.Error("ShowSuppressed should list suppressed findings")
	}

	r := sample()
	for i := 0; i < maxMarkdownRows+5; i++ {
		r.Findings = append(r.Findings, findings.Finding{RuleID: "LIFT-035", Title: "t", Severity: findings.Info, Target: fmt.Sprintf("ClusterRole/r%d", i)})
	}
	if md := string(render(t, Markdown, r, Options{})); !strings.Contains(md, "8 more findings not shown") {
		t.Errorf("cap note missing")
	}
}

func TestPaths(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][2]string{ // file → {SARIF URI, display path}
		"manifests/a.yaml":                    {"manifests/a.yaml", "manifests/a.yaml"},
		"./..config/a.yaml":                   {"..config/a.yaml", "..config/a.yaml"},
		filepath.Join(wd, "x", "b c.yaml"):    {"x/b%20c.yaml", "x/b c.yaml"},
		filepath.Join(wd, "..", "out.yaml"):   {"file://" + filepath.ToSlash(filepath.Join(filepath.Dir(wd), "out.yaml")), filepath.ToSlash(filepath.Join(filepath.Dir(wd), "out.yaml"))},
		filepath.Join("..", "..", "t", "y.y"): {"file://" + filepath.ToSlash(filepath.Join(filepath.Dir(filepath.Dir(wd)), "t", "y.y")), "../../t/y.y"},
	}
	for in, want := range cases {
		if got := fileURI(in); got != want[0] {
			t.Errorf("fileURI(%q) = %q, want %q", in, got, want[0])
		}
		if got := displayPath(in); got != want[1] {
			t.Errorf("displayPath(%q) = %q, want %q", in, got, want[1])
		}
	}
}

func TestParseFormat(t *testing.T) {
	if f, err := ParseFormat("MD"); err != nil || f != Markdown {
		t.Errorf("md = %q, %v", f, err)
	}
	if _, err := ParseFormat("xml"); err == nil {
		t.Error("expected error")
	}
}
