package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leeclarkuk/Lift/internal/analysis"
	"github.com/leeclarkuk/Lift/internal/ingest"
	"github.com/leeclarkuk/Lift/internal/rules"
	"github.com/leeclarkuk/Lift/internal/server/ui"
)

// fixtureLoader analyses testdata/graph with the built-in rules.
func fixtureLoader(t *testing.T) Loader {
	t.Helper()
	builtin, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	engine, err := rules.Compile(builtin)
	if err != nil {
		t.Fatal(err)
	}
	return func(context.Context) (*analysis.Result, error) {
		snap, err := ingest.LoadFiles([]string{"../../testdata/graph"}, ingest.Options{Cluster: "fixtures"})
		if err != nil {
			return nil, err
		}
		return analysis.Run(snap, engine, nil, time.Now())
	}
}

func newTestServer(t *testing.T, opts Options) (*Server, *httptest.Server) {
	t.Helper()
	if opts.Load == nil {
		opts.Load = fixtureLoader(t)
	}
	if opts.Listen == "" {
		opts.Listen = "127.0.0.1:0"
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, ts
}

type client struct {
	t    *testing.T
	base string
	http *http.Client
	hdr  http.Header
}

func newClient(t *testing.T, ts *httptest.Server) *client {
	return &client{t: t, base: ts.URL, http: &http.Client{
		Jar: newJar(t),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, hdr: http.Header{}}
}

func (c *client) do(method, path string, body string) (int, []byte, *http.Response) {
	c.t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, c.base+path, r)
	if err != nil {
		c.t.Fatal(err)
	}
	for k, v := range c.hdr {
		req.Header[k] = v
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, resp
}

func (c *client) getJSON(path string, v any) int {
	c.t.Helper()
	code, b, _ := c.do(http.MethodGet, path, "")
	if v != nil && code == http.StatusOK {
		if err := json.Unmarshal(b, v); err != nil {
			c.t.Fatalf("%s: %v\n%s", path, err, b)
		}
	}
	return code
}

func TestNewRequiresAuthOffLoopback(t *testing.T) {
	load := func(context.Context) (*analysis.Result, error) { return nil, errors.New("unused") }
	for _, addr := range []string{":8080", "0.0.0.0:8080", "10.0.0.1:80", "[::]:80"} {
		if _, err := New(Options{Listen: addr, Load: load}); err == nil || !strings.Contains(err.Error(), "needs authentication") {
			t.Errorf("%s: err = %v", addr, err)
		}
	}
	for _, addr := range []string{"127.0.0.1:8080", "localhost:80", "[::1]:80", "127.0.0.2:1"} {
		if _, err := New(Options{Listen: addr, Load: load}); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	if _, err := New(Options{Listen: "127.0.0.1:1", Load: load, TLSCertFile: "x"}); err == nil {
		t.Error("TLS without a key should fail")
	}
}

func TestAPI(t *testing.T) {
	_, ts := newTestServer(t, Options{})
	c := newClient(t, ts)

	var ov overview
	if c.getJSON("/api/v1/overview", &ov) != 200 || ov.Cluster != "fixtures" || ov.Summary.Total == 0 ||
		len(ov.TopRules) == 0 || ov.Counts["roles"] == 0 {
		t.Fatalf("overview = %+v", ov)
	}

	var fs struct {
		Total    int `json:"total"`
		Findings []struct {
			RuleID   string `json:"ruleID"`
			Severity string `json:"severity"`
			Target   string `json:"target"`
		} `json:"findings"`
	}
	c.getJSON("/api/v1/findings?severity=critical", &fs)
	if fs.Total == 0 || fs.Total != len(fs.Findings) {
		t.Fatalf("critical findings = %+v", fs)
	}
	for _, f := range fs.Findings {
		if f.Severity != "critical" {
			t.Errorf("severity filter let through %+v", f)
		}
	}
	c.getJSON("/api/v1/findings?rule=LIFT-001&limit=1", &fs)
	if len(fs.Findings) != 1 || fs.Total < 1 || fs.Findings[0].RuleID != "LIFT-001" {
		t.Errorf("rule filter and limit: %+v", fs)
	}
	if code := c.getJSON("/api/v1/findings?severity=bogus", nil); code != 400 {
		t.Errorf("bad severity: %d", code)
	}

	var subjects []subjectSummary
	c.getJSON("/api/v1/subjects", &subjects)
	if len(subjects) == 0 || subjects[0].Severity == nil {
		t.Fatalf("subjects should list the worst first: %+v", subjects)
	}
	for _, s := range subjects {
		if s.System {
			t.Errorf("system subject listed by default: %s", s.Key)
		}
	}
	var withSystem []subjectSummary
	c.getJSON("/api/v1/subjects?system=true", &withSystem)
	if len(withSystem) <= len(subjects) {
		t.Errorf("system=true should add subjects: %d vs %d", len(withSystem), len(subjects))
	}

	var subject struct {
		Key      string            `json:"key"`
		Known    bool              `json:"known"`
		Grants   []json.RawMessage `json:"grants"`
		Bindings []bindingRef      `json:"bindings"`
	}
	c.getJSON("/api/v1/subject?subject="+url.QueryEscape("user/alice"), &subject)
	if subject.Key != "User/alice" || !subject.Known || len(subject.Grants) == 0 || len(subject.Bindings) == 0 {
		t.Errorf("subject = %+v", subject)
	}
	if code := c.getJSON("/api/v1/subject?subject=nonsense", nil); code != 400 {
		t.Errorf("bad subject: %d", code)
	}

	var roles []roleSummary
	c.getJSON("/api/v1/roles", &roles)
	if len(roles) == 0 {
		t.Fatal("no roles")
	}
	var role struct {
		Key            string            `json:"key"`
		EffectiveRules []json.RawMessage `json:"effectiveRules"`
		Bindings       []bindingRef      `json:"bindings"`
	}
	c.getJSON("/api/v1/role?role="+url.QueryEscape("ClusterRole/pod-reader"), &role)
	if role.Key != "ClusterRole/pod-reader" || len(role.EffectiveRules) == 0 || len(role.Bindings) == 0 ||
		len(role.Bindings[0].Subjects) == 0 {
		t.Errorf("role = %+v", role)
	}
	if code := c.getJSON("/api/v1/role?role=ClusterRole/none", nil); code != 404 {
		t.Errorf("missing role: %d", code)
	}

	var who struct {
		Answers []struct {
			Subject     struct{ Kind, Name string } `json:"subject"`
			Grants      []json.RawMessage           `json:"grants"`
			TotalGrants int                         `json:"totalGrants"`
		} `json:"answers"`
		Warnings []string `json:"warnings"`
	}
	c.getJSON("/api/v1/who-can?verb=get&resource=pods&namespace=dev", &who)
	found := false
	for _, a := range who.Answers {
		found = found || a.Subject.Name == "alice"
		if len(a.Grants) > maxGrantsShown || a.TotalGrants < len(a.Grants) {
			t.Errorf("grants not capped: %+v", a)
		}
	}
	if !found {
		t.Errorf("alice should be able to get pods in dev: %+v", who)
	}
	c.getJSON("/api/v1/who-can?verb=get&resource=widgets", &who)
	if len(who.Warnings) != 1 {
		t.Errorf("an unknown resource should warn: %+v", who.Warnings)
	}
	if code := c.getJSON("/api/v1/who-can?verb=get", nil); code != 400 {
		t.Errorf("missing resource: %d", code)
	}

	var can struct {
		Allowed bool `json:"allowed"`
	}
	c.getJSON("/api/v1/can?subject=user/alice&verb=get&resource=pods&namespace=dev", &can)
	if !can.Allowed {
		t.Error("alice can get pods in dev")
	}
	c.getJSON("/api/v1/can?subject=user/alice&verb=delete&resource=nodes", &can)
	if can.Allowed {
		t.Error("alice cannot delete nodes")
	}

	var g struct {
		Nodes []pathNode `json:"nodes"`
		Edges []pathEdge `json:"edges"`
	}
	c.getJSON("/api/v1/graph?subject=user/alice", &g)
	ids := map[string]bool{}
	for _, n := range g.Nodes {
		ids[n.ID] = true
	}
	if !ids["User/alice"] || !ids["ClusterRole/pod-reader"] || len(g.Edges) == 0 {
		t.Errorf("graph = %+v", g)
	}
	for _, e := range g.Edges {
		if !ids[e.Source] || !ids[e.Target] {
			t.Errorf("edge to a missing node: %+v", e)
		}
	}

	// ci/deployer can act as everyone, so by default its graph leaves out
	// the roles it holds through them.
	var big struct {
		Nodes  []pathNode `json:"nodes"`
		All    bool       `json:"all"`
		Hidden int        `json:"escalatedGrantsHidden"`
	}
	c.getJSON("/api/v1/graph?subject=sa/ci/deployer", &big)
	if big.All || big.Hidden == 0 {
		t.Errorf("a cluster admin's graph should hide escalated grants by default: all=%v hidden=%d", big.All, big.Hidden)
	}
	partial := len(big.Nodes)
	c.getJSON("/api/v1/graph?subject=sa/ci/deployer&all=true", &big)
	if !big.All || big.Hidden != 0 || len(big.Nodes) <= partial {
		t.Errorf("all=true should draw everything: all=%v hidden=%d nodes %d vs %d", big.All, big.Hidden, len(big.Nodes), partial)
	}

	var rs []struct {
		ID       string `json:"id"`
		Findings int    `json:"findings"`
		Tests    any    `json:"tests"`
	}
	c.getJSON("/api/v1/rules", &rs)
	if len(rs) < 20 || rs[0].Tests != nil {
		t.Errorf("rules: %d, first %+v", len(rs), rs[0])
	}

	if code := c.getJSON("/api/v1/nope", nil); code != 404 {
		t.Errorf("unknown endpoint: %d", code)
	}
}

func TestRefresh(t *testing.T) {
	fail := false
	ok := fixtureLoader(t)
	s, ts := newTestServer(t, Options{Load: func(ctx context.Context) (*analysis.Result, error) {
		if fail {
			return nil, errors.New("cluster unreachable")
		}
		return ok(ctx)
	}})
	c := newClient(t, ts)
	if code, _, _ := c.do(http.MethodPost, "/api/v1/refresh", ""); code != http.StatusForbidden {
		t.Errorf("refresh without the CSRF header: %d", code)
	}
	c.hdr.Set(csrfHeader, "1")
	if code, b, _ := c.do(http.MethodPost, "/api/v1/refresh", ""); code != 200 {
		t.Errorf("refresh: %d %s", code, b)
	}
	before := s.current.Load()
	fail = true
	if code, _, _ := c.do(http.MethodPost, "/api/v1/refresh", ""); code != http.StatusBadGateway {
		t.Errorf("failed refresh: %d", code)
	}
	if s.current.Load() != before {
		t.Error("a failed refresh should keep the previous analysis")
	}
	var ov overview
	c.getJSON("/api/v1/overview", &ov)
	if ov.LastError == nil || !strings.Contains(ov.LastError.Message, "unreachable") {
		t.Errorf("overview should report the failed reload: %+v", ov.LastError)
	}
}

func TestRefreshTimesOut(t *testing.T) {
	ok := fixtureLoader(t)
	hang := false
	s, _ := newTestServer(t, Options{Load: func(ctx context.Context) (*analysis.Result, error) {
		if hang {
			<-ctx.Done() // a load that only ends when it is given up
			return nil, ctx.Err()
		}
		return ok(ctx)
	}})
	old := refreshTimeout
	refreshTimeout = 50 * time.Millisecond
	t.Cleanup(func() { refreshTimeout = old })
	hang = true
	// A caller without a deadline of its own, as background refreshes are.
	if err := s.Refresh(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a hanging analysis should time out: %v", err)
	}
	hang = false
	if err := s.Refresh(context.Background()); err != nil {
		t.Errorf("the next refresh should run: %v", err)
	}
}

func TestNotReady(t *testing.T) {
	s, err := New(Options{Listen: "127.0.0.1:0", Load: fixtureLoader(t)})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	c := newClient(t, ts)
	if code, _, _ := c.do(http.MethodGet, "/readyz", ""); code != 503 {
		t.Errorf("readyz before loading: %d", code)
	}
	if code := c.getJSON("/api/v1/overview", nil); code != 503 {
		t.Errorf("overview before loading: %d", code)
	}
	if code, _, _ := c.do(http.MethodGet, "/healthz", ""); code != 200 {
		t.Errorf("healthz: %d", code)
	}
}

func TestUIAndHeaders(t *testing.T) {
	_, ts := newTestServer(t, Options{})
	c := newClient(t, ts)
	code, body, resp := c.do(http.MethodGet, "/", "")
	if code != 200 || !strings.Contains(string(body), "Lift") {
		t.Errorf("/: %d %s", code, body)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") ||
		!strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("CSP = %q", csp)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing nosniff")
	}
	if code, _, _ := c.do(http.MethodPost, "/", "x"); code != http.StatusMethodNotAllowed {
		t.Errorf("POST /: %d", code)
	}
	_, _, resp = c.do(http.MethodGet, "/api/v1/overview", "")
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("API responses should not be cached")
	}
	if ui.Built() {
		// An asset that is not there is not the page under a year's cache.
		code, _, resp = c.do(http.MethodGet, "/assets/index-old.js", "")
		if code != 404 || strings.Contains(resp.Header.Get("Cache-Control"), "immutable") {
			t.Errorf("missing asset: %d, Cache-Control %q", code, resp.Header.Get("Cache-Control"))
		}
		if code, _, _ := c.do(http.MethodGet, "/some/page", ""); code != 200 {
			t.Errorf("other paths serve the page: %d", code)
		}
	}
}

func TestDNSRebindingRefused(t *testing.T) {
	s, _ := newTestServer(t, Options{})
	for host, want := range map[string]int{
		"127.0.0.1:8080": 200, "localhost:8080": 200, "[::1]:8080": 200, "localhost": 200,
		"evil.example.com:8080": http.StatusMisdirectedRequest, "10.0.0.5": http.StatusMisdirectedRequest,
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("Host %s: %d, want %d", host, rec.Code, want)
		}
	}
	// With authentication, any Host is fine (e.g. behind an ingress).
	auth, _ := NewTokenAuth(goodToken, testSessions(t))
	s, _ = newTestServer(t, Options{Listen: "0.0.0.0:0", Auth: auth})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	req.Host = "lift.example.com"
	req.Header.Set("Authorization", "Bearer "+goodToken)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Errorf("authenticated request via a hostname: %d", rec.Code)
	}
}

func TestRecoverer(t *testing.T) {
	s, err := New(Options{Listen: "127.0.0.1:0", Load: fixtureLoader(t)})
	if err != nil {
		t.Fatal(err)
	}
	h := s.recoverer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != 500 {
		t.Errorf("code = %d", rec.Code)
	}
}

func TestRun(t *testing.T) {
	s, err := New(Options{Listen: "127.0.0.1:0", Load: fixtureLoader(t)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	addr := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, func(a string) { addr <- a }) }()
	var a string
	select {
	case a = <-addr:
	case err := <-done:
		t.Fatal(err)
	}
	resp, err := http.Get("http://" + a + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("readyz = %d", resp.StatusCode)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run after cancel: %v", err)
	}
}
