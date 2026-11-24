package cli

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
