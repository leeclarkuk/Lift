package metrics

import (
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/history"
)

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	b, _ := io.ReadAll(rec.Body)
	return string(b)
}

func TestMetrics(t *testing.T) {
	m := New()
	fs := []findings.Finding{
		{RuleID: "LIFT-001", Severity: findings.Critical},
		{RuleID: "LIFT-001", Severity: findings.Critical},
		{RuleID: "LIFT-002", Severity: findings.High, Suppressed: &findings.Suppression{}},
	}
	ch := history.Change{New: []history.Brief{{Severity: findings.Critical}}}
	m.Analysed(fs, ch, time.Unix(1700000000, 0), 1500*time.Millisecond)
	m.WatchEvent("rolebindings")
	m.Notification("slack", nil)
	m.Notification("slack", errors.New("x"))
	m.Failed(time.Second)
	out := scrape(t, m)
	for _, want := range []string{
		`lift_findings{rule="LIFT-001",severity="critical"} 2`,
		`lift_findings_suppressed{rule="LIFT-002"} 1`,
		`lift_finding_changes_total{change="new",severity="critical"} 1`,
		`lift_analyses_total{result="success"} 1`,
		`lift_analyses_total{result="failure"} 1`,
		`lift_analysis_last_success_timestamp_seconds 1.7e+09`,
		`lift_watch_events_total{resource="rolebindings"} 1`,
		`lift_notifications_total{notifier="slack",result="failure"} 1`,
		`lift_build_info{version=`,
		`go_goroutines`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %s", want)
		}
	}

	// A rule that no longer matches drops out.
	m.Analysed(fs[2:], history.Change{}, time.Now(), time.Second)
	if out := scrape(t, m); strings.Contains(out, `lift_findings{rule="LIFT-001"`) {
		t.Error("stale findings gauge kept")
	}
}
