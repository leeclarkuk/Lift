// Package notify tells people when findings appear or go away: in Slack,
// or as a signed JSON webhook.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/history"
	"github.com/leeclarkuk/Lift/internal/version"
)

// Event is a change in what an analysis found.
type Event struct {
	Cluster string    `json:"cluster"`
	At      time.Time `json:"at"`
	// New and Resolved are the changed findings at or above the
	// dispatcher's minimum severity, worst first.
	New      []history.Brief `json:"new"`
	Resolved []history.Brief `json:"resolved"`
	// Dashboard is the dashboard's URL, when known.
	Dashboard string `json:"dashboard,omitempty"`
}

// Notifier delivers events somewhere.
type Notifier interface {
	Name() string
	Notify(ctx context.Context, ev Event) error
}

// ---- dispatcher ---------------------------------------------------------------

// Dispatcher filters events and delivers them to every notifier, in the
// background and in order, retrying failures a few times.
type Dispatcher struct {
	notifiers []Notifier
	min       findings.Severity
	log       *slog.Logger
	queue     chan Event
	// Result, when set, is called after each delivery with its outcome.
	Result func(notifier string, err error)
	// retryWait is the wait before the second attempt; it doubles after.
	retryWait time.Duration
}

// queueSize bounds the events waiting for delivery; more are dropped,
// with an error in the log.
const queueSize = 32

// attempts is how often an event is tried per notifier.
const attempts = 3

// NewDispatcher sends events with findings at or above minimum to notifiers.
func NewDispatcher(notifiers []Notifier, minimum findings.Severity, log *slog.Logger) *Dispatcher {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Dispatcher{notifiers: notifiers, min: minimum, log: log, queue: make(chan Event, queueSize), retryWait: 2 * time.Second}
}

// Send queues ev without waiting for delivery. Findings below the minimum
// severity are left out, and an event left with none is not sent.
func (d *Dispatcher) Send(ev Event) {
	if len(d.notifiers) == 0 {
		return
	}
	ev.New, ev.Resolved = d.filter(ev.New), d.filter(ev.Resolved)
	if len(ev.New) == 0 && len(ev.Resolved) == 0 {
		return
	}
	select {
	case d.queue <- ev:
	default:
		d.log.Error("notification queue full; dropping an event", "new", len(ev.New), "resolved", len(ev.Resolved))
		for _, n := range d.notifiers {
			if d.Result != nil {
				d.Result(n.Name(), errors.New("queue full"))
			}
		}
	}
}

func (d *Dispatcher) filter(bs []history.Brief) []history.Brief {
	out := []history.Brief{}
	for _, b := range bs {
		if b.Severity >= d.min {
			out = append(out, b)
		}
	}
	return out
}

// Run delivers queued events until ctx ends.
func (d *Dispatcher) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-d.queue:
			for _, n := range d.notifiers {
				err := d.deliver(ctx, n, ev)
				if ctx.Err() != nil {
					return
				}
				if err != nil {
					d.log.Error("notification failed", "notifier", n.Name(), "error", err)
				} else {
					d.log.Info("notification sent", "notifier", n.Name(), "new", len(ev.New), "resolved", len(ev.Resolved))
				}
				if d.Result != nil {
					d.Result(n.Name(), err)
				}
			}
		}
	}
}

func (d *Dispatcher) deliver(ctx context.Context, n Notifier, ev Event) error {
	wait := d.retryWait
	var err error
	for try := 1; try <= attempts; try++ {
		if err = n.Notify(ctx, ev); err == nil {
			return nil
		}
		var p *permanentError
		if errors.As(err, &p) || try == attempts {
			break
		}
		if ra, ok := retryAfter(err); ok && ra > wait {
			wait = min(ra, time.Minute)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		wait *= 2
	}
	return err
}

// ---- HTTP delivery ------------------------------------------------------------

// permanentError is a failure that trying again will not fix, such as a
// 404 or a 400.
type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

type statusError struct {
	status     int
	retryAfter time.Duration
}

func (e *statusError) Error() string { return "HTTP " + strconv.Itoa(e.status) }

func retryAfter(err error) (time.Duration, bool) {
	var s *statusError
	if errors.As(err, &s) && s.retryAfter > 0 {
		return s.retryAfter, true
	}
	return 0, false
}

// defaultClient bounds each delivery attempt.
var defaultClient = &http.Client{Timeout: 15 * time.Second}

func post(ctx context.Context, client *http.Client, u string, body []byte, header http.Header) error {
	if client == nil {
		client = defaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return &permanentError{err}
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "lift/"+version.Version)
	resp, err := client.Do(req)
	if err != nil {
		// Without the URL, which may hold a secret.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	se := &statusError{status: resp.StatusCode}
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
		se.retryAfter = time.Duration(s) * time.Second
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return se
	}
	return &permanentError{se}
}

// checkURL accepts http and https URLs; https only when httpsOnly.
func checkURL(raw string, httpsOnly bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && (httpsOnly || u.Scheme != "http")) {
		if httpsOnly {
			return errors.New("want an https URL")
		}
		return errors.New("want an http or https URL")
	}
	return nil
}

// ---- generic webhook ----------------------------------------------------------

// Webhook posts each event as JSON. With a secret, it signs the request:
// X-Lift-Signature-256 is "sha256=" and the hex HMAC-SHA256, keyed with
// the secret, of the X-Lift-Timestamp value, a ".", and the body.
// Receivers should check it, and that the timestamp is recent.
type Webhook struct {
	url    string
	secret []byte
	Client *http.Client
}

// NewWebhook returns a webhook notifier.
func NewWebhook(u string, secret []byte) (*Webhook, error) {
	if err := checkURL(u, false); err != nil {
		return nil, fmt.Errorf("webhook: %w", err)
	}
	return &Webhook{url: u, secret: secret}, nil
}

// Name implements Notifier.
func (w *Webhook) Name() string { return "webhook" }

// WebhookPayload is the body of a webhook request.
type WebhookPayload struct {
	// Type is "findings.changed".
	Type string `json:"type"`
	Event
}

// Notify implements Notifier.
func (w *Webhook) Notify(ctx context.Context, ev Event) error {
	body, err := json.Marshal(WebhookPayload{Type: "findings.changed", Event: ev})
	if err != nil {
		return &permanentError{err}
	}
	h := http.Header{}
	h.Set("X-Lift-Event", "findings.changed")
	if len(w.secret) > 0 {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		h.Set("X-Lift-Timestamp", ts)
		h.Set("X-Lift-Signature-256", "sha256="+Sign(w.secret, ts, body))
	}
	return post(ctx, w.Client, w.url, body, h)
}

// Sign returns the hex signature of a webhook body sent at timestamp ts.
func Sign(secret []byte, ts string, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(ts))
	m.Write([]byte("."))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

// ---- Slack --------------------------------------------------------------------

// Slack posts to a Slack incoming webhook.
type Slack struct {
	url    string
	Client *http.Client
}

// NewSlack returns a Slack notifier for an incoming-webhook URL.
func NewSlack(u string) (*Slack, error) {
	if err := checkURL(u, true); err != nil {
		return nil, fmt.Errorf("slack: %w", err)
	}
	return &Slack{url: u}, nil
}

// Name implements Notifier.
func (s *Slack) Name() string { return "slack" }

// slackListed is how many findings of each list a message names.
const slackListed = 15

// Notify implements Notifier.
func (s *Slack) Notify(ctx context.Context, ev Event) error {
	body, err := json.Marshal(SlackMessage(ev))
	if err != nil {
		return &permanentError{err}
	}
	return post(ctx, s.Client, s.url, body, nil)
}

// SlackMessage renders an event as a Slack message.
func SlackMessage(ev Event) map[string]any {
	cluster := slackEscape(ev.Cluster)
	if cluster == "" {
		cluster = "the cluster"
	}
	summary := fmt.Sprintf("Lift: %s on %s", counts(len(ev.New), len(ev.Resolved)), cluster)
	blocks := []any{section("*" + summary + "*")}
	if len(ev.New) > 0 {
		blocks = append(blocks, section(":rotating_light: *New*\n"+slackList(ev.New)))
	}
	if len(ev.Resolved) > 0 {
		blocks = append(blocks, section(":white_check_mark: *No longer reported*\n"+slackList(ev.Resolved)))
	}
	if ev.Dashboard != "" {
		blocks = append(blocks, map[string]any{"type": "context", "elements": []any{
			map[string]any{"type": "mrkdwn", "text": "<" + slackEscape(ev.Dashboard) + "|Open the dashboard>"},
		}})
	}
	return map[string]any{"text": summary, "blocks": blocks}
}

func counts(added, resolved int) string {
	var parts []string
	if added > 0 {
		parts = append(parts, plural(added, "new finding"))
	}
	if resolved > 0 {
		parts = append(parts, plural(resolved, "finding")+" resolved")
	}
	return strings.Join(parts, ", ")
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return strconv.Itoa(n) + " " + what + "s"
}

func section(text string) map[string]any {
	// Slack refuses section text over 3000 characters.
	if len(text) > 2900 {
		n := 2900
		for n > 0 && !utf8.RuneStart(text[n]) {
			n--
		}
		text = text[:n] + "…"
	}
	return map[string]any{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": text}}
}

func slackList(bs []history.Brief) string {
	var sb strings.Builder
	for i, b := range bs {
		if i == slackListed {
			fmt.Fprintf(&sb, "…and %d more\n", len(bs)-slackListed)
			break
		}
		scope := ""
		if b.Namespace != "" {
			scope = " in " + slackEscape(b.Namespace)
		}
		fmt.Fprintf(&sb, "• `%s` %s %s: %s%s\n", b.Severity, slackEscape(b.RuleID), slackEscape(b.Title),
			"`"+strings.ReplaceAll(slackEscape(b.Target), "`", "'")+"`", scope)
	}
	return strings.TrimSuffix(sb.String(), "\n")
}

// slackEscape escapes the characters Slack's mrkdwn treats as markup, so
// names from the cluster cannot add links or mentions.
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}
