package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/history"
	"github.com/leeclarkuk/Lift/internal/notify"
)

// Each fails before serving, so none listens.
func TestServeFlagErrors(t *testing.T) {
	shortToken := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(shortToken, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		args  []string
		token string // $LIFT_AUTH_TOKEN
		want  string
	}{
		{[]string{"--listen", ":0"}, "", "--auth is required"},
		{[]string{"--listen", ":0", "--auth", "none"}, "", "needs authentication"},
		{[]string{"--auth", "token"}, "", "needs --auth-token-file"},
		{[]string{"--auth", "token", "--auth-token-file", shortToken}, "", "at least 16 characters"},
		{[]string{"--auth", "token", "--auth-token-file", "/nonexistent"}, "", "--auth-token-file"},
		{[]string{"--auth", "token", "--session-key-file", "/nonexistent"}, "0123456789abcdef-long", "--session-key-file"},
		{[]string{"--auth", "oidc"}, "", "needs --external-url"},
		{[]string{"--auth", "oidc", "--external-url", "ftp://x"}, "", "want an http or https URL"},
		{[]string{"--auth", "oidc", "--external-url", "https://lift.example.com", "--oidc-issuer", "https://x",
			"--oidc-client-id", "lift"}, "", "allowed email"},
		{[]string{"--auth", "magic"}, "", "want none, token, oidc or kubernetes"},
		{[]string{"--tls-cert-file", "c.pem"}, "", "both a certificate and a key"},
		{[]string{"--watch"}, "", "cannot be used with -f"},
		{[]string{"--refresh-interval", "1s"}, "", "at least 10s"},
		{[]string{"--notify-min-severity", "dire"}, "", "--notify-min-severity"},
		{[]string{"--webhook-url", "ftp://x"}, "", "want an http or https URL"},
		{[]string{"--webhook-secret-file", shortToken}, "", "needs --webhook-url"},
		{[]string{"--history-file", shortToken}, "", "history"},
	}
	for _, c := range cases {
		t.Setenv(envAuthToken, c.token)
		_, _, err := run(t, append([]string{"serve", "-f", "../../testdata/graph"}, c.args...)...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("serve %v: err = %v, want %q", c.args, err, c.want)
		}
	}
}

// serve answers, and stops when its context ends.
func TestServeRuns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	root := NewRootCommand("lift", io.Discard, io.Discard)
	root.SetArgs([]string{"serve", "-f", "../../testdata/graph", "--listen", "127.0.0.1:18399"})
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	var resp *http.Response
	var err error
	for range 100 {
		if resp, err = http.Get("http://127.0.0.1:18399/api/v1/overview"); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("overview: %d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not stop")
	}
}

const everythingRole = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: everything}
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
`

func userAdminBinding(user string) string {
	return `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: ` + user + `-everything}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: everything}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: User, name: ` + user + `}]
`
}

// A reload that finds a new risky binding announces it once, and the
// metrics and the history show it.
func TestServeAnnouncesChanges(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("role.yaml", everythingRole)
	write("alice.yaml", userAdminBinding("alice"))

	events := make(chan notify.WebhookPayload, 10)
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var p notify.WebhookPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		events <- p
	}))
	defer hook.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	root := NewRootCommand("lift", io.Discard, io.Discard)
	root.SetArgs([]string{"serve", "-f", dir, "--listen", "127.0.0.1:18398", "--metrics-listen", "127.0.0.1:18397",
		"--webhook-url", hook.URL, "--history-file", filepath.Join(state, "history.json"), "--notify-min-severity", "high"})
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	base := "http://127.0.0.1:18398"
	var err error
	for range 100 {
		var resp *http.Response
		if resp, err = http.Get(base + "/readyz"); err == nil {
			resp.Body.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}

	write("bob.yaml", userAdminBinding("bob"))
	req, _ := http.NewRequest(http.MethodPost, base+"/api/v1/refresh", nil)
	req.Header.Set("X-Lift-Request", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("refresh: %d", resp.StatusCode)
	}
	select {
	case p := <-events:
		if len(p.New) == 0 || len(p.Resolved) != 0 {
			t.Fatalf("event = %+v", p)
		}
		for _, b := range p.New {
			if b.Target != "User/bob" || b.Severity < findings.High {
				t.Errorf("only bob's findings, high or worse, are new: %+v", b)
			}
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no webhook event")
	}
	select {
	case p := <-events:
		t.Errorf("one change, one event; also got %+v", p)
	case <-time.After(300 * time.Millisecond):
	}

	resp, err = http.Get("http://127.0.0.1:18397/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{`lift_finding_changes_total{change="new"`, `lift_notifications_total{notifier="webhook",result="success"} 1`,
		`lift_analyses_total{result="success"} 2`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	resp, err = http.Get(base + "/api/v1/history")
	if err != nil {
		t.Fatal(err)
	}
	var entries []history.Entry
	_ = json.NewDecoder(resp.Body).Decode(&entries)
	resp.Body.Close()
	if len(entries) != 2 || entries[1].New == 0 {
		t.Errorf("history = %+v", entries)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not stop")
	}
}
