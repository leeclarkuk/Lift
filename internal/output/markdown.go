package output

import (
	"fmt"
	"io"
	"strings"

	"github.com/leeclarkuk/Lift/internal/findings"
)

// maxMarkdownRows caps the findings table; GitHub limits comment and job
// summary sizes.
const maxMarkdownRows = 100

// mdCell escapes text for a Markdown table cell.
func mdCell(s string) string {
	r := strings.NewReplacer("|", `\|`, "\n", " ", "<", "&lt;", ">", "&gt;", "`", "'")
	return r.Replace(s)
}

func writeMarkdown(w io.Writer, r *Report, opts Options) error {
	var b strings.Builder
	b.WriteString("## Lift RBAC scan\n\n")
	if r.Cluster != "" {
		fmt.Fprintf(&b, "Source: `%s`\n\n", strings.ReplaceAll(r.Cluster, "`", "'"))
	}
	status := summaryLine(r.Summary)
	if r.FailOn != 0 {
		failing := 0
		for _, f := range r.Findings {
			if r.Failing(f) {
				failing++
			}
		}
		if failing > 0 {
			status = fmt.Sprintf("**Failed:** %d at or above %s. %s", failing, r.FailOn, status)
		} else {
			status = fmt.Sprintf("**Passed:** nothing at or above %s. %s", r.FailOn, status)
		}
	}
	b.WriteString(status + "\n\n")

	var rows []findings.Finding
	for _, f := range r.Findings {
		if f.Suppressed == nil || opts.ShowSuppressed {
			rows = append(rows, f)
		}
	}
	if len(rows) > 0 {
		b.WriteString("| Severity | Rule | Target | Scope | Finding |\n|---|---|---|---|---|\n")
		for i, f := range rows {
			if i == maxMarkdownRows {
				fmt.Fprintf(&b, "\n_%d more findings not shown; see the full report._\n", len(rows)-maxMarkdownRows)
				break
			}
			title := mdCell(f.Title)
			if t := tags(f); len(t) > 0 {
				title += " _(" + mdCell(strings.Join(t, ", ")) + ")_"
			}
			if len(f.Paths) > 0 {
				title += "<br>" + mdCell(f.Paths[0])
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				strings.ToUpper(f.Severity.String()), mdCell(f.RuleID), mdCell(f.Target), mdCell(scope(f)), title)
		}
		b.WriteString("\n")
	}

	if len(r.Warnings) > 0 {
		noun := "warnings"
		if len(r.Warnings) == 1 {
			noun = "warning"
		}
		fmt.Fprintf(&b, "<details><summary>%d %s</summary>\n\n", len(r.Warnings), noun)
		for _, warn := range r.Warnings {
			fmt.Fprintf(&b, "- %s\n", mdCell(warn))
		}
		b.WriteString("\n</details>\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
