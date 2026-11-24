package history

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leeclarkuk/Lift/internal/findings"
)

func finding(rule, target string, sev findings.Severity) findings.Finding {
	return findings.Finding{RuleID: rule, Title: rule + " title", Severity: sev, Target: target,
		Fingerprint: findings.Fingerprint(rule, target, "")}
}

func TestRecordAndDiff(t *testing.T) {
	file := filepath.Join(t.TempDir(), "history.json")
	s, err := Open(file, 3)
	if err != nil {
		t.Fatal(err)
	}
	a := finding("LIFT-001", "User/alice", findings.Critical)
	b := finding("LIFT-002", "User/bob", findings.High)
	c := finding("LIFT-003", "User/carol", findings.Low)
	sup := finding("LIFT-004", "User/dan", findings.High)
	sup.Suppressed = &findings.Suppression{Rule: "LIFT-004", Reason: "ok"}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	ch, first, err := s.Record("c1", t0, []findings.Finding{a, b, sup})
	if err != nil || !first || !ch.Empty() {
		t.Fatalf("the first analysis has nothing to compare with: %+v first=%v err=%v", ch, first, err)
	}
	ch, first, _ = s.Record("c1", t0.Add(time.Minute), []findings.Finding{b, c, sup})
	if first || len(ch.New) != 1 || ch.New[0].RuleID != "LIFT-003" || len(ch.Resolved) != 1 || ch.Resolved[0].RuleID != "LIFT-001" {
		t.Fatalf("change = %+v", ch)
	}

	// A new store on the same file carries on where this one left off.
	s2, err := Open(file, 3)
	if err != nil {
		t.Fatal(err)
	}
	ch, first, _ = s2.Record("c1", t0.Add(2*time.Minute), []findings.Finding{b, c})
	if first || !ch.Empty() {
		t.Errorf("after a restart nothing changed, but got %+v first=%v", ch, first)
	}
	if _, _, err := s2.Record("c1", t0.Add(3*time.Minute), []findings.Finding{b}); err != nil {
		t.Fatal(err)
	}
	es := s2.Entries()
	if len(es) != 3 {
		t.Fatalf("the trend keeps 3 entries, got %d", len(es))
	}
	if e := es[0]; e.Total != 2 || e.BySeverity["high"] != 1 || e.BySeverity["low"] != 1 || e.Suppressed != 1 || e.New != 1 {
		t.Errorf("oldest kept entry = %+v", e)
	}
	if e := es[2]; e.Resolved != 1 || e.Total != 1 {
		t.Errorf("latest entry = %+v", e)
	}
}

func TestAnotherClusterStartsAgain(t *testing.T) {
	s, _ := Open("", 10)
	a := finding("LIFT-001", "User/alice", findings.Critical)
	b := finding("LIFT-002", "User/bob", findings.High)
	_, _, _ = s.Record("prod", time.Now(), []findings.Finding{a})
	ch, first, _ := s.Record("dev", time.Now(), []findings.Finding{b})
	if !first || !ch.Empty() || len(s.Entries()) != 1 {
		t.Errorf("another cluster is not a change of this one: %+v first=%v entries=%d", ch, first, len(s.Entries()))
	}
	if ch, first, _ := s.Record("dev", time.Now(), []findings.Finding{a, b}); first || len(ch.New) != 1 {
		t.Errorf("then it is compared as usual: %+v first=%v", ch, first)
	}
}

func TestMerge(t *testing.T) {
	a, b, c := Briefs([]findings.Finding{finding("LIFT-001", "User/a", findings.High)})[0],
		Briefs([]findings.Finding{finding("LIFT-002", "User/b", findings.High)})[0],
		Briefs([]findings.Finding{finding("LIFT-003", "User/c", findings.High)})[0]
	m := Merge(Change{New: []Brief{a, b}, Resolved: []Brief{c}}, Change{New: []Brief{c, a}, Resolved: []Brief{b}})
	if len(m.New) != 1 || m.New[0] != a || len(m.Resolved) != 0 {
		t.Errorf("merged = %+v", m)
	}
}

func TestOpenErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := Open("", 0); err == nil {
		t.Error("a size of 0 should be refused")
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(bad, 10); err == nil {
		t.Error("a corrupt file should be refused, not overwritten")
	}
	future := filepath.Join(dir, "future.json")
	if err := os.WriteFile(future, []byte(`{"version": 9}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(future, 10); err == nil || !strings.Contains(err.Error(), "version 9") {
		t.Errorf("another version: %v", err)
	}
	if s, err := Open(filepath.Join(dir, "missing.json"), 10); err != nil || len(s.Entries()) != 0 {
		t.Errorf("a missing file starts empty: %v", err)
	}
	// A write error is reported, and the change still stands.
	s, _ := Open(filepath.Join(dir, "no-such-dir", "h.json"), 10)
	_, _, _ = s.Record("c1", time.Now(), nil) // fails to write; only the state matters here
	ch, _, err := s.Record("c1", time.Now(), []findings.Finding{finding("LIFT-001", "User/a", findings.High)})
	if err == nil || len(ch.New) != 1 {
		t.Errorf("write error = %v, change = %+v", err, ch)
	}
}
