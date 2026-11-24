package output

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"github.com/leeclarkuk/Lift/internal/findings"
)

// JUnit XML as read by CI test reporters: one test suite per rule, one
// test case per finding. A finding is a failure when it would fail the
// scan (see Report.Failing; with no --fail-on, every finding that counts),
// and skipped when suppressed, already in the baseline, or below the
// threshold. A rule with no findings has one passing case.

type junitSuites struct {
	XMLName  xml.Name     `xml:"testsuites"`
	Name     string       `xml:"name,attr"`
	Tests    int          `xml:"tests,attr"`
	Failures int          `xml:"failures,attr"`
	Skipped  int          `xml:"skipped,attr"`
	Suites   []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Skipped  int         `xml:"skipped,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name      string        `xml:"name,attr"`
	ClassName string        `xml:"classname,attr"`
	File      string        `xml:"file,attr,omitempty"`
	Line      int           `xml:"line,attr,omitempty"`
	Failure   *junitFailure `xml:"failure,omitempty"`
	Skipped   *junitSkipped `xml:"skipped,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Text    string `xml:",cdata"`
}

type junitSkipped struct {
	Message string `xml:"message,attr"`
}

func (r *Report) fails(f findings.Finding) bool {
	if r.FailOn == 0 {
		return f.Counts()
	}
	return r.Failing(f)
}

func skipReason(f findings.Finding, failOn findings.Severity) string {
	switch {
	case f.Suppressed != nil:
		return "suppressed: " + f.Suppressed.Reason
	case f.New != nil && !*f.New:
		return "in baseline"
	}
	return "below --fail-on " + failOn.String()
}

func failureText(f findings.Finding) string {
	var b strings.Builder
	if f.Description != "" {
		fmt.Fprintf(&b, "%s\n\n", f.Description)
	}
	for _, p := range f.Paths {
		fmt.Fprintf(&b, "path: %s\n", p)
	}
	if len(f.Workloads) > 0 {
		fmt.Fprintf(&b, "used by: %s\n", strings.Join(f.Workloads, ", "))
	}
	for _, l := range f.Locations {
		fmt.Fprintf(&b, "defined in: %s:%d (%s)\n", displayPath(l.File), l.Line, l.Object)
	}
	if f.Remediation != "" {
		fmt.Fprintf(&b, "\nremediation: %s\n", f.Remediation)
	}
	return b.String()
}

func writeJUnit(w io.Writer, r *Report) error {
	byRule := map[string][]findings.Finding{}
	for _, f := range r.Findings {
		byRule[f.RuleID] = append(byRule[f.RuleID], f)
	}
	rules := append([]Rule(nil), r.Rules...)
	listed := map[string]bool{}
	for _, ru := range rules {
		listed[ru.ID] = true
	}
	for _, f := range r.Findings {
		if !listed[f.RuleID] {
			listed[f.RuleID] = true
			rules = append(rules, Rule{ID: f.RuleID, Title: f.Title})
		}
	}

	out := junitSuites{Name: "lift"}
	for _, ru := range rules {
		s := junitSuite{Name: ru.ID + ": " + ru.Title}
		class := "lift." + ru.ID
		for _, f := range byRule[ru.ID] {
			c := junitCase{Name: f.Target + " (" + scope(f) + ")", ClassName: class}
			if len(f.Locations) > 0 {
				c.File, c.Line = displayPath(f.Locations[0].File), f.Locations[0].Line
			}
			if r.fails(f) {
				c.Failure = &junitFailure{Message: f.Title, Type: f.Severity.String(), Text: failureText(f)}
				s.Failures++
			} else {
				c.Skipped = &junitSkipped{Message: skipReason(f, r.FailOn)}
				s.Skipped++
			}
			s.Cases = append(s.Cases, c)
		}
		if len(s.Cases) == 0 {
			s.Cases = []junitCase{{Name: "no findings", ClassName: class}}
		}
		s.Tests = len(s.Cases)
		out.Tests += s.Tests
		out.Failures += s.Failures
		out.Skipped += s.Skipped
		out.Suites = append(out.Suites, s)
	}

	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(out); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}
