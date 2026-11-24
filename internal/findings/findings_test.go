package findings

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSeverityRoundTrip(t *testing.T) {
	for _, name := range []string{"critical", "HIGH", "Medium", "low", "info"} {
		s, err := ParseSeverity(name)
		if err != nil || !strings.EqualFold(s.String(), name) {
			t.Errorf("ParseSeverity(%q) = %v, %v", name, s, err)
		}
	}
	if _, err := ParseSeverity("urgent"); err == nil {
		t.Error("expected error")
	}
	var s Severity
	if err := json.Unmarshal([]byte(`"high"`), &s); err != nil || s != High {
		t.Errorf("unmarshal = %v, %v", s, err)
	}
	b, _ := json.Marshal(Critical)
	if string(b) != `"critical"` {
		t.Errorf("marshal = %s", b)
	}
	if Critical <= High || High <= Medium || Medium <= Low || Low <= Info {
		t.Error("severity order")
	}
}

func TestFingerprintStable(t *testing.T) {
	a := Fingerprint("LIFT-001", "User/alice", "")
	if a != Fingerprint("LIFT-001", "User/alice", "") || len(a) != 16 {
		t.Errorf("fingerprint not stable: %s", a)
	}
	if a == Fingerprint("LIFT-001", "User/alice", "dev") || a == Fingerprint("LIFT-002", "User/alice", "") {
		t.Error("fingerprints should differ by namespace and rule")
	}
	// No ambiguity from concatenation.
	if Fingerprint("a", "bc", "") == Fingerprint("ab", "c", "") {
		t.Error("separator missing")
	}
}

func sample() []Finding {
	return []Finding{
		{RuleID: "LIFT-001", Target: "User/alice", Severity: Critical, Fingerprint: Fingerprint("LIFT-001", "User/alice", "")},
		{RuleID: "LIFT-003", Target: "ServiceAccount/kube-system/x", Namespace: "kube-system", Severity: Medium,
			Fingerprint: Fingerprint("LIFT-003", "ServiceAccount/kube-system/x", "kube-system")},
		{RuleID: "LIFT-003", Target: "User/bob", Namespace: "dev", Severity: Medium, Fingerprint: Fingerprint("LIFT-003", "User/bob", "dev")},
	}
}

func TestSuppressions(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	fs := sample()
	warnings := Apply(fs, []Suppression{
		{Rule: "LIFT-003", Target: "ServiceAccount/kube-system/*", Reason: "system"},
		{Rule: "*", Target: "User/alice", Reason: "break-glass", Expires: "2026-11-23"}, // expired yesterday
		{Rule: "LIFT-009", Reason: "stale"},
		{Rule: "LIFT-003", Namespace: "dev", Reason: "until migration", Expires: "2026-11-24"}, // valid all of today
	}, now)
	if fs[0].Suppressed != nil {
		t.Error("expired suppression must not apply")
	}
	if fs[1].Suppressed == nil || fs[1].Suppressed.Reason != "system" {
		t.Error("glob target suppression should apply")
	}
	if fs[2].Suppressed == nil {
		t.Error("suppression is valid through its expiry day")
	}
	joined := strings.Join(warnings, "\n")
	if len(warnings) != 2 || !strings.Contains(joined, "expired on 2026-11-23") || !strings.Contains(joined, "LIFT-009 (all targets) matches no finding") {
		t.Errorf("warnings = %v", warnings)
	}
	if !fs[0].Counts() || fs[1].Counts() {
		t.Error("Counts should ignore suppressed findings")
	}
}

func TestSuppressionGlobCrossesSlashes(t *testing.T) {
	f := Finding{RuleID: "LIFT-001", Target: "ServiceAccount/ci/builder"}
	for _, target := range []string{"ServiceAccount/*", "*/ci/*", "ServiceAccount/ci/builde?"} {
		if !(Suppression{Rule: "LIFT-*", Target: target}).Matches(f) {
			t.Errorf("%s should match %s", target, f.Target)
		}
	}
	if (Suppression{Rule: "*", Target: "User/*"}).Matches(f) {
		t.Error("User/* must not match a service account")
	}
}

func TestSuppressionExpiryUsesLocalDay(t *testing.T) {
	la := time.FixedZone("UTC-7", -7*3600)
	s := Suppression{Rule: "*", Reason: "r", Expires: "2027-03-31"}
	// 17:30 local on the expiry day is already April 1 in UTC.
	if s.expired(time.Date(2027, 3, 31, 17, 30, 0, 0, la)) {
		t.Error("still valid on the local expiry day")
	}
	if !s.expired(time.Date(2027, 4, 1, 0, 0, 0, 0, la)) {
		t.Error("expired from local midnight after the expiry day")
	}
}

func TestSuppressionValidate(t *testing.T) {
	bad := []Suppression{
		{Target: "x", Reason: "r"},
		{Rule: "LIFT-001"},
		{Rule: "LIFT-001", Reason: "r", Expires: "next week"},
		{Rule: "[", Reason: "r"},
	}
	for _, s := range bad {
		if s.Validate() == nil {
			t.Errorf("%+v should be invalid", s)
		}
	}
	if err := (Suppression{Rule: "*", Reason: "ok", Expires: "2027-01-01"}).Validate(); err != nil {
		t.Error(err)
	}
}

func TestBaseline(t *testing.T) {
	fs := sample()
	fs[1].Suppressed = &Suppression{Rule: "x", Reason: "y"}
	b := NewBaseline(fs)
	if len(b.Findings) != 2 {
		t.Fatalf("suppressed findings are not baselined: %+v", b.Findings)
	}
	file := filepath.Join(t.TempDir(), "baseline.json")
	if err := b.Save(file); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadBaseline(file)
	if err != nil {
		t.Fatal(err)
	}

	// Next run: alice fixed, bob unchanged, carol new.
	next := []Finding{
		fs[2],
		{RuleID: "LIFT-001", Target: "User/carol", Severity: Critical, Fingerprint: Fingerprint("LIFT-001", "User/carol", "")},
	}
	resolved := loaded.Mark(next)
	if resolved != 1 {
		t.Errorf("resolved = %d, want 1", resolved)
	}
	if *next[0].New || !*next[1].New {
		t.Errorf("new flags = %v, %v", *next[0].New, *next[1].New)
	}
	if next[0].Counts() || !next[1].Counts() {
		t.Error("only new findings count once a baseline is applied")
	}
}

func TestLoadBaselineErrors(t *testing.T) {
	if _, err := LoadBaseline(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("expected error for missing file")
	}
	file := filepath.Join(t.TempDir(), "v2.json")
	if err := (Baseline{Version: 2}).Save(file); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBaseline(file); err == nil || !strings.Contains(err.Error(), "version 2") {
		t.Errorf("expected version error, got %v", err)
	}
}

func TestSort(t *testing.T) {
	fs := []Finding{
		{RuleID: "B", Severity: Low, Target: "x"},
		{RuleID: "A", Severity: Critical, Target: "y"},
		{RuleID: "A", Severity: Critical, Target: "x"},
	}
	Sort(fs)
	if fs[0].Target != "x" || fs[1].Target != "y" || fs[2].RuleID != "B" {
		t.Errorf("order = %+v", fs)
	}
}
