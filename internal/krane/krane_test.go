package krane

import (
	"os"
	"strings"
	"testing"

	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/rules"
)

// kraneRuleCount is the number of rules in Krane's config/rules.yaml.
const kraneRuleCount = 53

func TestRulesMapToLiftRules(t *testing.T) {
	builtin, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, r := range builtin {
		ids[r.ID] = true
	}
	seen := map[string]bool{}
	for _, m := range Rules {
		if seen[m.Krane] {
			t.Errorf("%s is mapped twice", m.Krane)
		}
		seen[m.Krane] = true
		if len(m.Lift) == 0 && m.Note == "" {
			t.Errorf("%s has no Lift rule and no note saying why", m.Krane)
		}
		for _, id := range m.Lift {
			if !ids[id] {
				t.Errorf("%s maps to %s, which is not a built-in rule", m.Krane, id)
			}
		}
	}
	if len(seen) != kraneRuleCount {
		t.Errorf("%d Krane rules mapped, want %d", len(seen), kraneRuleCount)
	}
}

// The migration guide lists every Krane rule.
func TestGuideListsEveryRule(t *testing.T) {
	b, err := os.ReadFile("../../docs/migrating-from-krane.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range Rules {
		if !strings.Contains(string(b), "`"+m.Krane+"`") {
			t.Errorf("docs/migrating-from-krane.md does not list %s", m.Krane)
		}
	}
}

const sample = `
rules:
  global:
    whitelist_role_names: [acp:prometheus:operator]
    whitelist_subject_names: [admin, "weird*name"]
  common:
    subjects-with-open-cluster-wide-access:
      whitelist_subject_names: [system:masters]
      whitelist_role_names: [cluster-admin]
    risky-any-verb-secrets:
      whitelist_role_names: [vault]
    subjects-with-privileged-psp-not-scoped-to-ns:
      whitelist_subject_names: [psp-users]
    no-such-rule:
      whitelist_subject_names: [x]
  cluster:
    default:
      risky-exec-pods:
        whitelist_subject_names: [oncall]
    minikube:
      risky-exec-pods:
        whitelist_subject_names: [dev]
`

func has(sups []findings.Suppression, rule, target string) bool {
	for _, s := range sups {
		if s.Rule == rule && s.Target == target && s.Reason != "" {
			return true
		}
	}
	return false
}

func TestConvert(t *testing.T) {
	sups, warnings, err := Convert([]byte(sample), "default")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range [][2]string{
		{"*", "ClusterRole/acp:prometheus:operator"},
		{"*", "Role/*/acp:prometheus:operator"},
		{"*", "[GSU]*/admin"},
		{"*", `[GSU]*/weird\*name`},
		{"LIFT-001", "[GSU]*/system:masters"},
		{"LIFT-031", "ClusterRole/vault"},
		{"LIFT-006", "[GSU]*/oncall"},
	} {
		if !has(sups, want[0], want[1]) {
			t.Errorf("missing suppression %s %s", want[0], want[1])
		}
	}
	for _, s := range sups {
		if err := s.Validate(); err != nil {
			t.Error(err)
		}
		switch {
		case s.Target == "[GSU]*/dev":
			t.Error("another cluster's entries should be left out")
		case s.Rule == "LIFT-001" && strings.Contains(s.Target, "cluster-admin"):
			t.Error("a role name cannot suppress findings about subjects")
		case s.Rule == "LIFT-002" && strings.Contains(s.Target, "vault"):
			t.Error("a role name cannot suppress findings about subjects")
		}
	}
	all := strings.Join(warnings, "\n")
	for _, want := range []string{"no-such-rule", "PodSecurityPolicy", `cluster "minikube"`, "whitelist_role_names cannot be carried over",
		"(global): acp:prometheus:operator are suppressed as roles only", "(risky-any-verb-secrets): vault are suppressed as roles only"} {
		if !strings.Contains(all, want) {
			t.Errorf("warnings do not mention %q:\n%s", want, all)
		}
	}

	if sups, _, _ := Convert([]byte(sample), "minikube"); !has(sups, "LIFT-006", "[GSU]*/dev") || has(sups, "LIFT-006", "[GSU]*/oncall") {
		t.Errorf("--cluster minikube: %+v", sups)
	}
	if _, _, err := Convert([]byte("rules:\n  globel: {}\n"), "default"); err == nil {
		t.Error("a misspelt scope should be an error, not ignored")
	}
	if sups, _, err := Convert([]byte("---\nrules:\n"), "default"); err != nil || len(sups) != 0 {
		t.Errorf("Krane's own empty whitelist: %v %v", sups, err)
	}
}

// Suppressions match what they are meant to and nothing else.
func TestTargetsMatch(t *testing.T) {
	s := findings.Suppression{Rule: "*", Target: "[GSU]*/alice", Reason: "x"}
	for target, want := range map[string]bool{
		"User/alice": true, "Group/alice": true, "ServiceAccount/ci/alice": true,
		"ClusterRole/alice": false, "RoleBinding/dev/alice": false, "User/alice2": false,
	} {
		if got := s.Matches(findings.Finding{RuleID: "LIFT-001", Target: target}); got != want {
			t.Errorf("%s: matched = %v", target, got)
		}
	}
}
