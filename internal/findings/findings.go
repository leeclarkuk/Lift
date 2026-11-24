// Package findings defines rule findings, their stable fingerprints, and the
// suppression and baseline mechanisms that decide which findings count.
package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

// Severity orders findings. Higher is worse.
type Severity int

// Severities, lowest first.
const (
	Info Severity = iota + 1
	Low
	Medium
	High
	Critical
)

var severityNames = map[Severity]string{Info: "info", Low: "low", Medium: "medium", High: "high", Critical: "critical"}

// ParseSeverity parses a severity name (case-insensitive).
func ParseSeverity(s string) (Severity, error) {
	for sev, name := range severityNames {
		if strings.EqualFold(s, name) {
			return sev, nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want critical, high, medium, low or info)", s)
}

func (s Severity) String() string {
	if n, ok := severityNames[s]; ok {
		return n
	}
	return "unknown"
}

// MarshalJSON writes the severity's name.
func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// UnmarshalJSON reads a severity name.
func (s *Severity) UnmarshalJSON(b []byte) error {
	var name string
	if err := json.Unmarshal(b, &name); err != nil {
		return err
	}
	v, err := ParseSeverity(name)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Finding is one rule match.
type Finding struct {
	RuleID      string   `json:"ruleID"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category,omitempty"`
	Description string   `json:"description,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	// Target is what the finding is about: a subject ("User/alice"), a
	// role ("ClusterRole/x") or a binding ("RoleBinding/ns/x").
	Target string `json:"target"`
	// Namespace is the scope the finding applies to; empty means
	// cluster-wide or not namespaced.
	Namespace string `json:"namespace,omitempty"`
	// Escalated is true when the access needs an escalation technique.
	Escalated bool `json:"escalated,omitempty"`
	// Paths explain the finding (shortest first, a few at most).
	Paths []string `json:"paths,omitempty"`
	// Workloads running as the target service account, if any.
	Workloads []string `json:"workloads,omitempty"`
	// Locations are the manifests behind the finding: the role or binding
	// itself, or for a subject the bindings on its paths. Only objects
	// read from files have one.
	Locations   []Location `json:"locations,omitempty"`
	Fingerprint string     `json:"fingerprint"`

	// Set by Apply: why the finding does not count.
	Suppressed *Suppression `json:"suppressed,omitempty"`
	// Set by a baseline comparison: true when not in the baseline.
	New *bool `json:"new,omitempty"`
}

// Fingerprint identifies a finding across runs: the same rule about the same
// target in the same scope always gets the same value, regardless of paths,
// wording or severity overrides.
func Fingerprint(ruleID, target, namespace string) string {
	sum := sha256.Sum256([]byte(ruleID + "\x00" + target + "\x00" + namespace))
	return hex.EncodeToString(sum[:8])
}

// Sort orders findings worst first, then by rule, target and namespace.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Namespace < b.Namespace
	})
}

// Counts reports whether the finding counts towards a failure: it is not
// suppressed and, when a baseline was applied, it is new.
func (f Finding) Counts() bool {
	return f.Suppressed == nil && (f.New == nil || *f.New)
}

// Location is a manifest object behind a finding.
type Location struct {
	Object string `json:"object"` // e.g. ClusterRoleBinding/admins
	File   string `json:"file"`
	Line   int    `json:"line,omitempty"`
}

// Suppression silences matching findings. Rule, Target and Namespace are
// shell-style globs in which "*" also matches "/", so
// "ServiceAccount/*" covers every service account. Empty matches anything.
type Suppression struct {
	Rule      string `json:"rule"`
	Target    string `json:"target,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Reason    string `json:"reason"`
	// Expires (YYYY-MM-DD), after which the suppression no longer applies.
	Expires string `json:"expires,omitempty"`
}

// Validate checks the suppression is well formed.
func (s Suppression) Validate() error {
	if s.Rule == "" {
		return fmt.Errorf("suppression has no rule (use \"*\" for every rule)")
	}
	if strings.TrimSpace(s.Reason) == "" {
		return fmt.Errorf("suppression for rule %s has no reason", s.Rule)
	}
	for _, p := range []string{s.Rule, s.Target, s.Namespace} {
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("suppression for rule %s: bad pattern %q", s.Rule, p)
		}
	}
	if s.Expires != "" {
		if _, err := time.Parse(time.DateOnly, s.Expires); err != nil {
			return fmt.Errorf("suppression for rule %s: expires %q is not YYYY-MM-DD", s.Rule, s.Expires)
		}
	}
	return nil
}

func globMatch(pattern, s string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	// path.Match stops "*" at "/"; hide the slashes so it does not.
	hide := func(v string) string { return strings.ReplaceAll(v, "/", "\x00") }
	ok, _ := path.Match(hide(pattern), hide(s))
	return ok
}

// Matches reports whether the suppression covers f.
func (s Suppression) Matches(f Finding) bool {
	return globMatch(s.Rule, f.RuleID) && globMatch(s.Target, f.Target) && globMatch(s.Namespace, f.Namespace)
}

func (s Suppression) expired(now time.Time) bool {
	if s.Expires == "" {
		return false
	}
	t, err := time.ParseInLocation(time.DateOnly, s.Expires, now.Location())
	// Valid through the whole of the expiry day, in now's time zone.
	return err == nil && !now.Before(t.AddDate(0, 0, 1))
}

// Apply marks findings covered by a suppression. Expired suppressions are
// not applied; a warning is returned for each one that would have matched.
// Suppressions that match nothing are also reported, so stale entries can
// be cleaned up.
func Apply(fs []Finding, sups []Suppression, now time.Time) (warnings []string) {
	used := make([]bool, len(sups))
	expiredHit := make([]bool, len(sups))
	for i := range fs {
		for j, s := range sups {
			if !s.Matches(fs[i]) {
				continue
			}
			if s.expired(now) {
				expiredHit[j] = true
				continue
			}
			used[j] = true
			if fs[i].Suppressed == nil {
				sup := s
				fs[i].Suppressed = &sup
			}
		}
	}
	for j, s := range sups {
		switch {
		case expiredHit[j]:
			warnings = append(warnings, fmt.Sprintf("suppression for %s (%s) expired on %s and no longer applies", s.Rule, describe(s), s.Expires))
		case !used[j]:
			warnings = append(warnings, fmt.Sprintf("suppression for %s (%s) matches no finding", s.Rule, describe(s)))
		}
	}
	return warnings
}

func describe(s Suppression) string {
	var parts []string
	if s.Target != "" {
		parts = append(parts, "target "+s.Target)
	}
	if s.Namespace != "" {
		parts = append(parts, "namespace "+s.Namespace)
	}
	if len(parts) == 0 {
		return "all targets"
	}
	return strings.Join(parts, ", ")
}

// Baseline records the findings that already existed, so CI can fail only
// on new ones.
type Baseline struct {
	Version  int             `json:"version"`
	Findings []BaselineEntry `json:"findings"`
}

// BaselineEntry is one recorded finding. Rule and Target are for people
// reading the file; only Fingerprint is compared.
type BaselineEntry struct {
	Fingerprint string `json:"fingerprint"`
	Rule        string `json:"rule"`
	Target      string `json:"target"`
	Namespace   string `json:"namespace,omitempty"`
}

// NewBaseline records every unsuppressed finding.
func NewBaseline(fs []Finding) Baseline {
	b := Baseline{Version: 1, Findings: []BaselineEntry{}}
	for _, f := range fs {
		if f.Suppressed != nil {
			continue
		}
		b.Findings = append(b.Findings, BaselineEntry{Fingerprint: f.Fingerprint, Rule: f.RuleID, Target: f.Target, Namespace: f.Namespace})
	}
	sort.Slice(b.Findings, func(i, j int) bool { return b.Findings[i].Fingerprint < b.Findings[j].Fingerprint })
	return b
}

// LoadBaseline reads a baseline file.
func LoadBaseline(file string) (Baseline, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return Baseline{}, err
	}
	var b Baseline
	if err := json.Unmarshal(raw, &b); err != nil {
		return Baseline{}, fmt.Errorf("%s: %w", file, err)
	}
	if b.Version != 1 {
		return Baseline{}, fmt.Errorf("%s: unsupported baseline version %d", file, b.Version)
	}
	return b, nil
}

// Save writes the baseline as indented JSON.
func (b Baseline) Save(file string) error {
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(file, append(raw, '\n'), 0o644)
}

// Mark sets New on every finding, and returns how many baseline entries no
// longer match a finding (fixed since the baseline was taken).
func (b Baseline) Mark(fs []Finding) (resolved int) {
	known := map[string]bool{}
	for _, e := range b.Findings {
		known[e.Fingerprint] = true
	}
	seen := map[string]bool{}
	for i := range fs {
		isNew := !known[fs[i].Fingerprint]
		fs[i].New = &isNew
		seen[fs[i].Fingerprint] = true
	}
	for fp := range known {
		if !seen[fp] {
			resolved++
		}
	}
	return resolved
}
