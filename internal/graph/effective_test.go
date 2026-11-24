package graph

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leeclarkuk/Lift/internal/ingest"
	"github.com/leeclarkuk/Lift/internal/model"
)

var update = flag.Bool("update", false, "rewrite golden files")

const fixtures = "../../testdata/graph/"

func build(t *testing.T, files ...string) *Graph {
	t.Helper()
	paths := []string{fixtures + "common.yaml"}
	for _, f := range files {
		paths = append(paths, fixtures+f)
	}
	snap, err := ingest.LoadFiles(paths, ingest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return Build(snap)
}

func subj(t *testing.T, s string) model.SubjectRef {
	t.Helper()
	r, err := ParseSubject(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func req(verb, group, resource, ns string) Request {
	return Request{Verb: verb, APIGroup: group, Resource: resource, Namespace: ns}
}

var clusterAdmin = req("*", "*", "*", "")

func TestDirectAccessAndScope(t *testing.T) {
	g := build(t, "direct.yaml")
	alice := g.Effective(subj(t, "user/alice"))
	if !alice.Can(req("get", "", "pods/log", "dev")) {
		t.Error("alice should read pod logs in dev")
	}
	if alice.Can(req("get", "", "pods", "prod")) || alice.Can(req("get", "", "pods", "")) {
		t.Error("alice's RoleBinding must not grant outside dev")
	}
	gr := alice.Covering(req("list", "", "pods", "dev"))
	if len(gr) == 0 || gr[0].Path.String() != "RoleBinding/dev/alice-pods → ClusterRole/pod-reader" {
		t.Errorf("path = %v", gr)
	}
	// Implicit system:authenticated group.
	hz := alice.Covering(Request{Verb: "get", NonResourceURL: "/livez/ping"})
	if len(hz) == 0 || !strings.HasPrefix(hz[0].Path.String(), "member of Group/system:authenticated") {
		t.Errorf("alice should get /livez via system:authenticated: %v", hz)
	}
	// Anonymous is not authenticated.
	if g.Effective(subj(t, "user/system:anonymous")).Can(Request{Verb: "get", NonResourceURL: "/healthz"}) {
		t.Error("anonymous must not inherit system:authenticated")
	}
	// The URL rule bound via RoleBinding must not apply on its own: bob only
	// has it through system:authenticated.
	for _, gr := range g.Effective(subj(t, "user/bob")).Grants {
		if len(gr.Rule.NonResourceURLs) > 0 && gr.Namespace != "" {
			t.Errorf("non-resource rule leaked through RoleBinding: %+v", gr)
		}
	}
	if issues := g.BindingIssues(); len(issues) != 1 || issues[0].Binding != "RoleBinding/dev/dangling" {
		t.Errorf("binding issues = %+v", issues)
	}
}

func TestTransitiveAggregation(t *testing.T) {
	g := build(t, "aggregation.yaml")
	e := g.Effective(subj(t, "group/platform"))
	if !e.Can(req("get", "apps", "deployments", "x")) {
		t.Error("should inherit mid's rule")
	}
	gr := e.Covering(req("delete", "", "configmaps", ""))
	if len(gr) == 0 {
		t.Fatal("should inherit leaf's rule through mid")
	}
	if got := gr[0].Path.String(); got != "ClusterRoleBinding/top → ClusterRole/top (aggregated from ClusterRole/leaf)" {
		t.Errorf("path = %s", got)
	}
}

// Subjects that appear nowhere in the input are answered but not cached,
// so asking about many made-up names does not grow memory.
func TestUnknownSubjectsAreNotCached(t *testing.T) {
	g := build(t, "podcreate.yaml")
	g.Effective(subj(t, "user/dev-user"))
	cached := len(g.effective)
	for i := range 50 {
		g.Effective(model.SubjectRef{Kind: "User", Name: "made-up-" + strings.Repeat("x", i+1)})
	}
	if len(g.effective) != cached {
		t.Errorf("effective cache grew from %d to %d entries", cached, len(g.effective))
	}
	for k := range g.identity {
		if !g.known[k] {
			t.Errorf("identity cache holds unknown %s", k)
		}
	}
	if e := g.Effective(model.SubjectRef{Kind: "User", Name: "made-up-x"}); e == nil {
		t.Error("unknown subjects still get an answer")
	}
}

func TestPodCreateEscalation(t *testing.T) {
	g := build(t, "podcreate.yaml")
	e := g.Effective(subj(t, "user/dev-user"))
	gr := e.Covering(clusterAdmin)
	if len(gr) == 0 {
		t.Fatal("dev-user should reach cluster-admin via the deployer SA")
	}
	want := "⇒[create-workload in ci] ServiceAccount/ci/deployer → ClusterRoleBinding/deployer-admin → ClusterRole/cluster-admin"
	if got := gr[0].Path.String(); got != want {
		t.Errorf("path\n got %s\nwant %s", got, want)
	}
	if v := gr[0].Path[0].Via.String(); v != "RoleBinding/ci/dev-deploys → Role/ci/deployer" {
		t.Errorf("via = %s", v)
	}
	ans := g.WhoCan(clusterAdmin)
	var got []string
	for _, a := range ans {
		got = append(got, a.Subject.String()+map[bool]string{true: "(direct)", false: "(escalated)"}[a.Direct])
	}
	wantWho := "Group/system:masters(direct),ServiceAccount/ci/deployer(direct),User/dev-user(escalated)"
	if s := strings.Join(got, ","); s != wantWho {
		t.Errorf("who-can cluster-admin = %s\nwant %s", s, wantWho)
	}
}

func TestExecReachesOnlyMountedWorkloads(t *testing.T) {
	g := build(t, "exec.yaml")
	e := g.Effective(subj(t, "user/ops"))
	var reached []string
	for _, r := range e.Reaches {
		reached = append(reached, r.Subject.String()+":"+string(r.Path[0].Technique))
	}
	if s := strings.Join(reached, ","); s != "ServiceAccount/prod/web:exec-into-pod" {
		t.Errorf("reaches = %s", s)
	}
	if !e.Can(Request{Verb: "get", Resource: "secrets", Name: "tls-cert", Namespace: "prod"}) {
		t.Error("ops should get the web SA's named secret")
	}
	if e.Can(req("get", "", "secrets", "prod")) {
		t.Error("named secret grant must not become all-secrets")
	}
	if len(g.WorkloadsFor(subj(t, "sa/prod/web"))) != 1 {
		t.Error("workload linkage missing")
	}
}

func TestImpersonationChainsAndCycles(t *testing.T) {
	g := build(t, "impersonate.yaml")
	e := g.Effective(subj(t, "user/eve"))
	gr := e.Covering(req("list", "", "nodes", ""))
	if len(gr) == 0 {
		t.Fatal("eve → frank → robot should list nodes")
	}
	want := "⇒[impersonate] User/frank ⇒[token-request in ops] ServiceAccount/ops/robot → ClusterRoleBinding/robot-nodes → ClusterRole/node-reader"
	if got := gr[0].Path.String(); got != want {
		t.Errorf("path\n got %s\nwant %s", got, want)
	}
	for _, r := range e.Reaches {
		if r.Subject.String() == "ServiceAccount/ops/other" {
			t.Error("token request is restricted to robot")
		}
		if r.Subject.String() == "User/eve" {
			t.Error("cycle should not revisit the start subject")
		}
	}
	if !g.Effective(subj(t, "user/grace")).Can(clusterAdmin) {
		t.Error("grace impersonates any group → system:masters")
	}
	if g.Effective(subj(t, "user/heidi")).Can(clusterAdmin) {
		t.Error("group impersonation without user impersonation is not usable")
	}
}

func TestBindEscalateAndCSR(t *testing.T) {
	g := build(t, "bind.yaml")
	ivan := g.Effective(subj(t, "user/ivan"))
	if !ivan.Can(req("delete", "", "secrets", "team-a")) {
		t.Error("ivan can bind any ClusterRole in team-a")
	}
	if ivan.Can(req("delete", "", "secrets", "team-b")) || ivan.Can(clusterAdmin) {
		t.Error("ivan's escalation is limited to team-a")
	}
	if g.Effective(subj(t, "user/judy")).Can(req("delete", "", "secrets", "team-a")) {
		t.Error("writing bindings without bind/escalate grants nothing new")
	}
	if !g.Effective(subj(t, "user/mallory")).Can(clusterAdmin) {
		t.Error("mallory can bind cluster-admin cluster-wide")
	}
	csr := g.Effective(subj(t, "user/csr-bot"))
	if !csr.Can(clusterAdmin) || csr.Reaches[0].Path[0].Technique != TechCSRApprove {
		t.Errorf("csr-bot should reach system:masters: %+v", csr.Reaches)
	}
	// Cluster-wide bind-escalate also yields non-resource URLs.
	if !g.Effective(subj(t, "user/mallory")).Can(Request{Verb: "get", NonResourceURL: "/metrics"}) {
		t.Error("binding cluster-admin cluster-wide grants URLs too")
	}
}

func reachedBy(e *Effective, subject string) (Reach, bool) {
	for _, r := range e.Reaches {
		if r.Subject.String() == subject {
			return r, true
		}
	}
	return Reach{}, false
}

func TestEscalationEdgeCases(t *testing.T) {
	g := build(t, "bind.yaml")

	named := g.Effective(subj(t, "user/named-binder"))
	gr := named.Covering(clusterAdmin)
	if len(gr) == 0 {
		t.Fatal("bind limited to cluster-admin still lets named-binder bind cluster-admin")
	}
	if got := gr[0].Path.String(); got != "⇒[bind-escalate] ClusterRole/cluster-admin" {
		t.Errorf("path = %s", got)
	}
	if !named.Can(Request{Verb: "get", NonResourceURL: "/healthz"}) {
		t.Error("cluster-admin bound cluster-wide includes its URL rule")
	}

	cr := g.Effective(subj(t, "user/cr-escalator"))
	if !cr.Can(req("delete", "", "secrets", "dev")) {
		t.Error("escalate+update clusterroles with create rolebindings in dev → full access in dev")
	}
	if cr.Can(req("delete", "", "secrets", "prod")) || cr.Can(clusterAdmin) {
		t.Error("without clusterrolebinding write, cr-escalator is limited to dev")
	}

	if _, ok := reachedBy(g.Effective(subj(t, "user/wild-signer")), "Group/system:masters"); !ok {
		t.Error("signer resourceName kubernetes.io/* covers kube-apiserver-client")
	}

	// Impersonating users does not cover service accounts: their usernames
	// are authorized against the serviceaccounts resource. (user-imp may
	// still reach the SA further along, e.g. through named-binder.)
	ui := g.Effective(subj(t, "user/user-imp"))
	if r, ok := reachedBy(ui, "ServiceAccount/kube-system/admin-sa"); ok && len(r.Path) == 1 {
		t.Errorf("impersonate users must not directly reach service accounts: %s", r.Path)
	}
	if _, ok := reachedBy(ui, "User/named-binder"); !ok {
		t.Error("impersonate users reaches named users")
	}

	if r, ok := reachedBy(g.Effective(subj(t, "user/old-exec")), "ServiceAccount/prod/api"); !ok || r.Path[0].Technique != TechExec {
		t.Errorf("get pods/exec allowed exec before 1.31: %+v", r)
	}

	n := 0
	for _, id := range g.Identities() {
		if id.String() == "Group/system:masters" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("system:masters listed %d times", n)
	}
}

func TestParseSubjectWithSlashes(t *testing.T) {
	for in, want := range map[string]string{
		"user/https://accounts.example.com#1234": "User/https://accounts.example.com#1234",
		"group/oidc:/platform/admins":            "Group/oidc:/platform/admins",
	} {
		got, err := ParseSubject(in)
		if err != nil || got.String() != want {
			t.Errorf("ParseSubject(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	if _, err := ParseSubject("sa/ns/name/extra"); err == nil {
		t.Error("service-account names cannot contain /")
	}
}

func TestEffectiveGolden(t *testing.T) {
	g := build(t, "podcreate.yaml", "exec.yaml", "impersonate.yaml")
	for _, s := range []string{"user/dev-user", "user/eve", "user/ops"} {
		e := g.Effective(subj(t, s))
		got, err := json.MarshalIndent(e, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		golden := filepath.Join(fixtures, "golden", strings.ReplaceAll(s, "/", "_")+".json")
		if *update {
			if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(golden, append(got, '\n'), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Fatalf("%v (run go test ./internal/graph -update)", err)
		}
		if strings.TrimSpace(string(want)) != string(got) {
			t.Errorf("%s differs from %s (run with -update and review the diff)", s, golden)
		}
	}
}
