package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/history"
)

func brief(rule, target string, sev findings.Severity) history.Brief {
	return history.Brief{Fingerprint: rule + target, RuleID: rule, Title: rule + " title", Severity: sev, Target: target}
}

type receiver struct {
	mu       sync.Mutex
	bodies   [][]byte
	headers  []http.Header
	statuses []int // returned in turn; 200 once used up
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.bodies = append(r.bodies, b)
	r.headers = append(r.headers, req.Header.Clone())
	status := 200
	if len(r.statuses) > 0 {
		status, r.statuses = r.statuses[0], r.statuses[1:]
	}
	r.mu.Unlock()
	w.WriteHeader(status)
}

func (r *receiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.bodies)
}

func TestWebhookSignsPayload(t *testing.T) {
	rec := &receiver{}
	srv := httptest.NewServer(rec)
	defer srv.Close()
	secret := []byte("s3cret")
	w, err := NewWebhook(srv.URL+"/hook", secret)
	if err != nil {
		t.Fatal(err)
	}
	ev := Event{Cluster: "prod", At: time.Unix(1700000000, 0).UTC(), New: []history.Brief{brief("LIFT-001", "User/alice", findings.Critical)},
		Resolved: []history.Brief{}}
	if err := w.Notify(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	body, h := rec.bodies[0], rec.headers[0]
	var p WebhookPayload
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatal(err)
	}
	if p.Type != "findings.changed" || p.Cluster != "prod" || len(p.New) != 1 || p.New[0].Severity != findings.Critical {
		t.Errorf("payload = %s", body)
	}
	if got, want := h.Get("X-Lift-Signature-256"), "sha256="+Sign(secret, h.Get("X-Lift-Timestamp"), body); got != want || h.Get("X-Lift-Timestamp") == "" {
		t.Errorf("signature %q, want %q", got, want)
	}
	if _, err := NewWebhook("ftp://x", nil); err == nil {
		t.Error("non-HTTP URLs should be refused")
	}
	if _, err := NewSlack("http://hooks.example.com/x"); err == nil {
		t.Error("Slack URLs must be https")
	}
}

func TestDispatcherRetriesAndFilters(t *testing.T) {
	rec := &receiver{statuses: []int{503, 500}} // then 200
	srv := httptest.NewServer(rec)
	defer srv.Close()
	w, _ := NewWebhook(srv.URL, nil)
	d := NewDispatcher([]Notifier{w}, findings.High, nil)
	d.retryWait = 10 * time.Millisecond
	results := make(chan error, 10)
	d.Result = func(_ string, err error) { results <- err }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.Run(ctx)

	// Below the minimum severity: nothing is sent.
	d.Send(Event{New: []history.Brief{brief("LIFT-009", "User/x", findings.Low)}})
	d.Send(Event{New: []history.Brief{brief("LIFT-001", "User/a", findings.Critical), brief("LIFT-009", "User/x", findings.Low)}})
	select {
	case err := <-results:
		if err != nil {
			t.Fatalf("after two failures the third try should succeed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no delivery")
	}
	if rec.count() != 3 {
		t.Errorf("tries = %d, want 3", rec.count())
	}
	var p WebhookPayload
	if err := json.Unmarshal(rec.bodies[2], &p); err != nil {
		t.Fatal(err)
	}
	if len(p.New) != 1 || p.New[0].RuleID != "LIFT-001" {
		t.Errorf("the low finding should be left out: %+v", p.New)
	}

	// A 4xx is not tried again.
	rec.mu.Lock()
	rec.statuses = []int{404}
	rec.mu.Unlock()
	d.Send(Event{Resolved: []history.Brief{brief("LIFT-001", "User/a", findings.Critical)}})
	if err := <-results; err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("404: %v", err)
	}
	if rec.count() != 4 {
		t.Errorf("a 404 was tried %d times", rec.count()-3)
	}
}

type failing struct{ err error }

func (failing) Name() string                          { return "failing" }
func (f failing) Notify(context.Context, Event) error { return f.err }

func TestDeliverErrorsHideTheURL(t *testing.T) {
	w, _ := NewWebhook("http://127.0.0.1:1/secret-token", nil)
	err := w.Notify(context.Background(), Event{})
	if err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Errorf("error = %v", err)
	}
	d := NewDispatcher([]Notifier{failing{&permanentError{errors.New("bad")}}}, findings.Info, nil)
	calls := 0
	d.retryWait = time.Millisecond
	if err := d.deliver(context.Background(), countingNotifier{&calls, d.notifiers[0]}, Event{}); err == nil || calls != 1 {
		t.Errorf("a permanent error is tried once: %d tries, %v", calls, err)
	}
}

type countingNotifier struct {
	n *int
	Notifier
}

func (c countingNotifier) Notify(ctx context.Context, ev Event) error {
	*c.n++
	return c.Notifier.Notify(ctx, ev)
}

func TestSlackMessage(t *testing.T) {
	var many []history.Brief
	for range 20 {
		many = append(many, brief("LIFT-001", "User/a", findings.High))
	}
	evil := brief("LIFT-002", "User/<!channel>", findings.Critical)
	evil.Namespace = "dev"
	m := SlackMessage(Event{Cluster: "prod", New: append([]history.Brief{evil}, many...),
		Resolved: []history.Brief{brief("LIFT-003", "User/b", findings.Low)}, Dashboard: "https://lift.example.com"})
	b, _ := json.Marshal(m)
	s := string(b)
	for _, want := range []string{"21 new findings, 1 finding resolved on prod", "\\u0026lt;!channel\\u0026gt;", "in dev",
		"and 6 more", "No longer reported", "lift.example.com|Open the dashboard"} {
		if !strings.Contains(s, want) {
			t.Errorf("message lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "<!channel>") {
		t.Error("cluster names must not become Slack mentions")
	}
	long := strings.Repeat("é", 2000)
	if sec := section(long)["text"].(map[string]any)["text"].(string); !strings.HasSuffix(sec, "…") || !utf8Valid(sec) {
		t.Error("long sections are cut on a character boundary")
	}
}

func utf8Valid(s string) bool { return strings.ToValidUTF8(s, "\uFFFD") == s }
