package graph

import (
	"testing"

	"github.com/leeclarkuk/Lift/internal/model"
)

func TestRuleCovers(t *testing.T) {
	pods := model.PolicyRule{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}
	star := model.PolicyRule{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}
	anyScale := model.PolicyRule{APIGroups: []string{"apps"}, Resources: []string{"*/scale"}, Verbs: []string{"update"}}
	named := model.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{"a"}, Verbs: []string{"get"}}
	urls := model.PolicyRule{NonResourceURLs: []string{"/healthz", "/api/*"}, Verbs: []string{"get"}}

	cases := []struct {
		name string
		rule model.PolicyRule
		req  Request
		want bool
	}{
		{"exact", pods, Request{Verb: "get", Resource: "pods"}, true},
		{"wrong verb", pods, Request{Verb: "list", Resource: "pods"}, false},
		{"wrong group", pods, Request{Verb: "get", APIGroup: "apps", Resource: "pods"}, false},
		{"subresource not implied", pods, Request{Verb: "get", Resource: "pods/exec"}, false},
		{"star matches all", star, Request{Verb: "delete", APIGroup: "x.io", Resource: "foos/status"}, true},
		{"*/scale", anyScale, Request{Verb: "update", APIGroup: "apps", Resource: "deployments/scale"}, true},
		{"*/scale not parent", anyScale, Request{Verb: "update", APIGroup: "apps", Resource: "deployments"}, false},
		{"named ok", named, Request{Verb: "get", Resource: "secrets", Name: "a"}, true},
		{"named other", named, Request{Verb: "get", Resource: "secrets", Name: "b"}, false},
		{"named needs name", named, Request{Verb: "get", Resource: "secrets"}, false},
		{"url exact", urls, Request{Verb: "get", NonResourceURL: "/healthz"}, true},
		{"url prefix", urls, Request{Verb: "get", NonResourceURL: "/api/v1"}, true},
		{"url miss", urls, Request{Verb: "get", NonResourceURL: "/metrics"}, false},
		{"url rule vs resource req", urls, Request{Verb: "get", Resource: "pods"}, false},
		{"resource rule vs url req", pods, Request{Verb: "get", NonResourceURL: "/healthz"}, false},
	}
	for _, c := range cases {
		if got := ruleCovers(c.rule, c.req); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestGrantScope(t *testing.T) {
	r := model.PolicyRule{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}
	urls := model.PolicyRule{NonResourceURLs: []string{"*"}, Verbs: []string{"get"}}
	ns := Grant{Rule: r, Namespace: "dev"}
	cl := Grant{Rule: r}
	if !ns.Covers(Request{Verb: "get", Resource: "pods", Namespace: "dev"}) {
		t.Error("ns grant should cover same ns")
	}
	if ns.Covers(Request{Verb: "get", Resource: "pods", Namespace: "prod"}) {
		t.Error("ns grant should not cover other ns")
	}
	if ns.Covers(Request{Verb: "get", Resource: "pods"}) {
		t.Error("ns grant should not cover cluster-wide request")
	}
	if !cl.Covers(Request{Verb: "get", Resource: "pods", Namespace: "prod"}) || !cl.Covers(Request{Verb: "get", Resource: "pods"}) {
		t.Error("cluster grant should cover everything")
	}
	if (Grant{Rule: urls, Namespace: "dev"}).Covers(Request{Verb: "get", NonResourceURL: "/x"}) {
		t.Error("namespaced grant must not cover non-resource URLs")
	}
}

func TestParseSubject(t *testing.T) {
	for in, want := range map[string]string{
		"user/alice":             "User/alice",
		"Group/system:masters":   "Group/system:masters",
		"sa/kube-system/default": "ServiceAccount/kube-system/default",
		"serviceaccount/a/b":     "ServiceAccount/a/b",
	} {
		got, err := ParseSubject(in)
		if err != nil || got.String() != want {
			t.Errorf("ParseSubject(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, bad := range []string{"alice", "user/", "sa/ns", "robot/x"} {
		if _, err := ParseSubject(bad); err == nil {
			t.Errorf("ParseSubject(%q): expected error", bad)
		}
	}
}
