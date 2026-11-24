// Package output renders scan reports: a terminal table, JSON, SARIF (for
// code-scanning tools), JUnit XML (for CI test reports) and Markdown (for
// pull-request comments and job summaries).
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/leeclarkuk/Lift/internal/findings"
)

// Formats, as accepted by --output and --report.
const (
	Table    = "table"
	JSON     = "json"
	SARIF    = "sarif"
	JUnit    = "junit"
	Markdown = "markdown"
)

// Formats lists every format, for help text and errors.
var Formats = []string{Table, JSON, SARIF, JUnit, Markdown}

// ParseFormat validates a format name; "md" is accepted for markdown.
func ParseFormat(s string) (string, error) {
	f := strings.ToLower(s)
	if f == "md" {
		f = Markdown
	}
	for _, known := range Formats {
		if f == known {
			return f, nil
		}
	}
	return "", fmt.Errorf("unknown format %q (want %s)", s, strings.Join(Formats, ", "))
}

// Rule describes a rule that ran, for formats that list rules (SARIF, JUnit).
type Rule struct {
	ID          string
	Title       string
	Severity    findings.Severity
	Category    string
	Description string
	Remediation string
}

// Summary counts a report's findings.
type Summary struct {
	Total      int            `json:"total"` // not suppressed
	BySeverity map[string]int `json:"bySeverity"`
	Suppressed int            `json:"suppressed"`
	// New and Resolved are set when a baseline was used.
	New      *int `json:"new,omitempty"`
	Resolved *int `json:"resolved,omitempty"`
}

// Report is the result of one scan.
type Report struct {
	Cluster  string             `json:"cluster,omitempty"`
	Summary  Summary            `json:"summary"`
	Findings []findings.Finding `json:"findings"`
	Warnings []string           `json:"warnings,omitempty"`

	// Rules that ran, in order.
	Rules []Rule `json:"-"`
	// FailOn is the --fail-on threshold; 0 when not set.
	FailOn findings.Severity `json:"-"`
	// Version is Lift's version, for tool metadata.
	Version string `json:"-"`
}

// Summarize fills in Summary from the findings. resolved is the number of
// baseline entries no longer found, or nil when no baseline was used.
func (r *Report) Summarize(resolved *int) {
	s := Summary{BySeverity: map[string]int{}}
	if resolved != nil {
		n, res := 0, *resolved
		s.New, s.Resolved = &n, &res
	}
	for _, f := range r.Findings {
		if f.Suppressed != nil {
			s.Suppressed++
			continue
		}
		s.Total++
		s.BySeverity[f.Severity.String()]++
		if s.New != nil && f.New != nil && *f.New {
			*s.New++
		}
	}
	r.Summary = s
}

// Failing reports whether a finding fails the scan: it counts (not
// suppressed, and new when a baseline was used) and is at or above FailOn.
func (r *Report) Failing(f findings.Finding) bool {
	return r.FailOn != 0 && f.Counts() && f.Severity >= r.FailOn
}

// Options tune rendering.
type Options struct {
	// ShowSuppressed lists suppressed findings in the table and Markdown.
	ShowSuppressed bool
}

// Write renders the report in the given format.
func Write(w io.Writer, format string, r *Report, opts Options) error {
	switch format {
	case Table:
		return writeTable(w, r, opts)
	case JSON:
		return writeJSON(w, r)
	case SARIF:
		return writeSARIF(w, r)
	case JUnit:
		return writeJUnit(w, r)
	case Markdown:
		return writeMarkdown(w, r, opts)
	}
	return fmt.Errorf("unknown format %q", format)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// summaryLine renders e.g. "3 findings (1 critical, 2 high), 1 suppressed."
func summaryLine(s Summary) string {
	var parts []string
	for _, sev := range []findings.Severity{findings.Critical, findings.High, findings.Medium, findings.Low, findings.Info} {
		if n := s.BySeverity[sev.String()]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	line := fmt.Sprintf("%d findings", s.Total)
	if s.Total == 1 {
		line = "1 finding"
	}
	if len(parts) > 0 {
		line += " (" + strings.Join(parts, ", ") + ")"
	}
	if s.Suppressed > 0 {
		line += fmt.Sprintf(", %d suppressed", s.Suppressed)
	}
	if s.New != nil {
		line += fmt.Sprintf(", %d new since baseline, %d resolved", *s.New, *s.Resolved)
	}
	return line + "."
}

// tags are the bracketed notes shown after a finding's title.
func tags(f findings.Finding) []string {
	var out []string
	if f.Escalated {
		out = append(out, "escalation")
	}
	if f.New != nil && *f.New && f.Suppressed == nil {
		out = append(out, "new")
	}
	if f.Suppressed != nil {
		out = append(out, "suppressed: "+f.Suppressed.Reason)
	}
	return out
}

func scope(f findings.Finding) string {
	if f.Namespace == "" {
		return "cluster"
	}
	return f.Namespace
}

func writeTable(out io.Writer, r *Report, opts Options) error {
	shown := 0
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	for _, f := range r.Findings {
		if f.Suppressed != nil && !opts.ShowSuppressed {
			continue
		}
		if shown == 0 {
			fmt.Fprintln(tw, "SEVERITY\tRULE\tTARGET\tSCOPE\tFINDING")
		}
		shown++
		title := f.Title
		if t := tags(f); len(t) > 0 {
			title += " [" + strings.Join(t, "] [") + "]"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", strings.ToUpper(f.Severity.String()), f.RuleID, f.Target, scope(f), title)
		for _, p := range f.Paths {
			fmt.Fprintf(tw, "\t\t\t\t  %s\n", p)
		}
		if len(f.Workloads) > 0 {
			fmt.Fprintf(tw, "\t\t\t\t  used by %s\n", strings.Join(f.Workloads, ", "))
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if shown > 0 {
		fmt.Fprintln(out)
	}
	_, err := fmt.Fprintln(out, summaryLine(r.Summary))
	return err
}

// relPath renders a source file as a forward-slash path relative to the
// working directory; ok is false when the file is outside it, and the path
// is then absolute.
func relPath(file string) (path string, ok bool) {
	abs, err := filepath.Abs(file)
	if err != nil {
		return filepath.ToSlash(file), false
	}
	wd, err := os.Getwd()
	if err != nil {
		return filepath.ToSlash(abs), false
	}
	rel, err := filepath.Rel(wd, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filepath.ToSlash(abs), false
	}
	return filepath.ToSlash(rel), true
}

// displayPath is the path relative to the working directory, or as given
// when outside it, for people and test reports.
func displayPath(file string) string {
	if p, inside := relPath(file); inside {
		return p
	}
	return filepath.ToSlash(filepath.Clean(file))
}

// fileURI renders a source file for SARIF: a relative URI inside the
// working directory (the repository root in CI), else a file:// URI.
func fileURI(file string) string {
	p, inside := relPath(file)
	u := url.URL{Path: p}
	if !inside {
		u = url.URL{Scheme: "file", Path: p}
		if !strings.HasPrefix(p, "/") {
			u.Path = "/" + p // Windows drive paths
		}
	}
	return u.String()
}
