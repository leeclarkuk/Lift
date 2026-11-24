package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

const graphFixtures = "../../testdata/graph"

func TestParseResource(t *testing.T) {
	cases := map[string][2]string{
		"pods":                   {"", "pods"},
		"pods/exec":              {"", "pods/exec"},
		"deployments":            {"apps", "deployments"},
		"deployments.apps/scale": {"apps", "deployments/scale"},
		"widgets.example.com":    {"example.com", "widgets"},
		"*":                      {"*", "*"},
	}
	cases["endpointslices"] = [2]string{"discovery.k8s.io", "endpointslices"}
	cases["users"] = [2]string{"", "users"}
	for in, want := range cases {
		g, r, guessed := parseResource(in, "", false)
		if g != want[0] || r != want[1] || guessed {
			t.Errorf("parseResource(%q) = %q,%q,%v want %q,%q,false", in, g, r, guessed, want[0], want[1])
		}
	}
	if g, _, _ := parseResource("deployments", "extensions", true); g != "extensions" {
		t.Errorf("--group should override, got %q", g)
	}
	if g, _, guessed := parseResource("widgets", "", false); g != "" || !guessed {
		t.Errorf("unknown resource should default to core and be flagged, got %q %v", g, guessed)
	}
	if _, _, guessed := parseResource("widgets", "example.com", true); guessed {
		t.Error("--group means the group is not a guess")
	}
}

func TestUnknownResourceWarns(t *testing.T) {
	_, errOut, err := run(t, "who-can", "list", "widgets", "-f", graphFixtures)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut, `unknown resource "widgets"`) {
		t.Errorf("stderr = %q", errOut)
	}
}

func TestDirectOnlyDropsEscalatedGrants(t *testing.T) {
	// ServiceAccount/ci/deployer holds cluster-admin directly and, by
	// impersonating prod/web, also the separate rule for this named secret.
	// Only the direct grant may remain.
	args := []string{"who-can", "get", "secrets", "--name", "tls-cert", "-n", "prod", "-o", "json", "-f", graphFixtures}
	all, _, err := run(t, args...)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(all, `"act-as"`) {
		t.Fatalf("fixture should produce an escalated grant without --direct-only:\n%s", all)
	}
	out, _, err := run(t, append(args, "--direct-only")...)
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		Answers []struct {
			Grants []struct {
				Path []struct{ Kind string }
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	for _, a := range res.Answers {
		for _, gr := range a.Grants {
			for _, s := range gr.Path {
				if s.Kind == "act-as" || s.Kind == "derived" {
					t.Fatalf("--direct-only output contains an escalated grant:\n%s", out)
				}
			}
		}
	}
}

func TestWhoCanTable(t *testing.T) {
	out, _, err := run(t, "who-can", "*", "*", "-f", graphFixtures)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"can * all resources cluster-wide", "User/dev-user", "escalation", "⇒[create-workload in ci]"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	out, _, _ = run(t, "who-can", "*", "*", "--direct-only", "-f", graphFixtures)
	if strings.Contains(out, "dev-user") {
		t.Errorf("--direct-only should hide escalations:\n%s", out)
	}
}

func TestWhoCanJSON(t *testing.T) {
	out, _, err := run(t, "who-can", "get", "pods", "-n", "dev", "-o", "json", "-f", graphFixtures)
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		Answers []struct {
			Subject struct{ Kind, Name string }
			Direct  bool
		}
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range res.Answers {
		if a.Subject.Name == "alice" && a.Direct {
			found = true
		}
	}
	if !found {
		t.Errorf("alice should be a direct answer: %s", out)
	}
}

func TestCanExplainsVia(t *testing.T) {
	out, _, err := run(t, "can", "user/eve", "list", "nodes", "-f", graphFixtures)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "yes:") || !strings.Contains(out, "token-request is possible because of: RoleBinding/ops/frank-token") {
		t.Errorf("unexpected:\n%s", out)
	}
	out, _, _ = run(t, "can", "user/alice", "get", "pods", "-n", "prod", "-f", graphFixtures)
	if !strings.HasPrefix(out, "no:") {
		t.Errorf("unexpected:\n%s", out)
	}
	if _, _, err := run(t, "can", "alice", "get", "pods", "-f", graphFixtures); err == nil {
		t.Error("expected invalid subject error")
	}
}

func TestExplain(t *testing.T) {
	out, _, err := run(t, "explain", "sa/prod/web", "-f", graphFixtures)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"used by Deployment/prod/web", "secrets [core] names=tls-cert"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	out, _, _ = run(t, "explain", "user/ops", "-f", graphFixtures)
	if strings.Count(out, "/healthz") != 1 {
		t.Errorf("direct grant should not repeat as escalation:\n%s", out)
	}
}
