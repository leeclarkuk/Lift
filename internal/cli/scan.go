package cli

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/leeclarkuk/Lift/internal/config"
	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/graph"
	"github.com/leeclarkuk/Lift/internal/rules"
)

// ExitCodeError carries a specific process exit code.
type ExitCodeError struct {
	Code int
	Msg  string
}

func (e *ExitCodeError) Error() string { return e.Msg }

// ruleFlags select the rule set.
type ruleFlags struct {
	configFile string
	ruleFiles  []string
	disable    []string
}

func (f *ruleFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.configFile, "config", "", "config file (default: "+config.DefaultFile+" if present)")
	cmd.Flags().StringArrayVar(&f.ruleFiles, "rules", nil, "extra rule file or directory; overrides built-in rules by id (repeatable)")
	cmd.Flags().StringArrayVar(&f.disable, "disable", nil, "rule id to skip (repeatable)")
}

// load returns the config and the final, compiled rule set.
func (f *ruleFlags) load() (*config.Config, *rules.Engine, error) {
	cfg, err := config.LoadOrDefault(f.configFile)
	if err != nil {
		return nil, nil, err
	}
	builtin, err := rules.Builtin()
	if err != nil {
		return nil, nil, err
	}
	extra, err := rules.LoadPaths(append(cfg.RulePaths(), f.ruleFiles...))
	if err != nil {
		return nil, nil, err
	}
	// Every id defined anywhere, including rules an overlay disabled, so
	// disabling an already-disabled rule is not an error.
	var all []string
	known := map[string]bool{}
	for _, r := range append(append([]rules.Rule{}, builtin...), extra...) {
		all = append(all, r.ID)
		known[r.ID] = true
	}
	rs, err := cfg.Apply(rules.Merge(builtin, extra), all...)
	if err != nil {
		return nil, nil, err
	}
	if len(f.disable) > 0 {
		off := map[string]bool{}
		for _, id := range f.disable {
			if !known[id] {
				return nil, nil, fmt.Errorf("--disable: unknown rule %s", id)
			}
			off[id] = true
		}
		kept := rs[:0]
		for _, r := range rs {
			if !off[r.ID] {
				kept = append(kept, r)
			}
		}
		rs = kept
	}
	e, err := rules.Compile(rs)
	return cfg, e, err
}

type scanSummary struct {
	Total      int            `json:"total"`
	BySeverity map[string]int `json:"bySeverity"`
	Suppressed int            `json:"suppressed"`
	// New and Resolved are set when a baseline was used.
	New      *int `json:"new,omitempty"`
	Resolved *int `json:"resolved,omitempty"`
}

type scanReport struct {
	Cluster  string             `json:"cluster,omitempty"`
	Summary  scanSummary        `json:"summary"`
	Findings []findings.Finding `json:"findings"`
	Warnings []string           `json:"warnings,omitempty"`
}

func newScanCommand() *cobra.Command {
	var src sourceFlags
	var rf ruleFlags
	var output, failOn, baseline, writeBaseline string
	var showSuppressed bool
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Check RBAC against Lift's risk rules",
		Long: "Evaluates every rule against the input and reports findings, worst first.\n\n" +
			"Exit codes: 0 no failing findings, 1 error, 2 findings at or above --fail-on\n" +
			"(only findings that are not suppressed, and new since --baseline when given).",
		Example: `  lift scan -f ./manifests
  lift scan -f ./manifests --fail-on high
  lift scan -f ./manifests --write-baseline lift-baseline.json
  lift scan -f ./manifests --baseline lift-baseline.json --fail-on medium`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var threshold findings.Severity
			if failOn != "" {
				var err error
				if threshold, err = findings.ParseSeverity(failOn); err != nil {
					return fmt.Errorf("--fail-on: %w", err)
				}
			}
			if baseline != "" && writeBaseline != "" {
				return fmt.Errorf("use either --baseline or --write-baseline, not both")
			}
			if output != "table" && output != "json" {
				return fmt.Errorf("unknown --output %q (want table or json)", output)
			}
			cfg, engine, err := rf.load()
			if err != nil {
				return err
			}
			snap, err := src.load()
			if err != nil {
				return err
			}
			fs, err := engine.Evaluate(graph.Build(snap))
			if err != nil {
				return err
			}
			if fs == nil {
				fs = []findings.Finding{} // "findings": [] in JSON, not null
			}
			report := scanReport{Cluster: snap.Cluster, Findings: fs, Warnings: snap.Warnings}
			report.Warnings = append(report.Warnings, findings.Apply(fs, cfg.Suppressions, time.Now())...)

			if writeBaseline != "" {
				b := findings.NewBaseline(fs)
				if err := b.Save(writeBaseline); err != nil {
					return err
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "wrote %d findings to baseline %s\n", len(b.Findings), writeBaseline)
			}
			if baseline != "" {
				b, err := findings.LoadBaseline(baseline)
				if err != nil {
					return err
				}
				resolved := b.Mark(fs)
				report.Summary.Resolved = &resolved
				n := 0
				for _, f := range fs {
					if f.Suppressed == nil && f.New != nil && *f.New {
						n++
					}
				}
				report.Summary.New = &n
			}
			report.Summary.BySeverity = map[string]int{}
			for _, f := range fs {
				if f.Suppressed != nil {
					report.Summary.Suppressed++
					continue
				}
				report.Summary.Total++
				report.Summary.BySeverity[f.Severity.String()]++
			}

			out := cmd.OutOrStdout()
			if output == "json" {
				if err := writeJSON(out, report); err != nil {
					return err
				}
			} else if err := writeScanTable(out, report, showSuppressed); err != nil {
				return err
			}
			for _, w := range report.Warnings {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w)
			}

			if threshold != 0 {
				failing := 0
				for _, f := range fs {
					if f.Counts() && f.Severity >= threshold {
						failing++
					}
				}
				if failing > 0 {
					what := "finding"
					if baseline != "" {
						what = "new finding"
					}
					if failing != 1 {
						what += "s"
					}
					return &ExitCodeError{Code: ExitFindings, Msg: fmt.Sprintf("%d %s at or above %s", failing, what, threshold)}
				}
			}
			return nil
		},
	}
	src.register(cmd)
	rf.register(cmd)
	cmd.Flags().StringVarP(&output, "output", "o", "table", "output format: table, json")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit 2 if a finding has at least this severity (critical, high, medium, low, info)")
	cmd.Flags().StringVar(&baseline, "baseline", "", "baseline file: only findings not in it are new and can fail the scan")
	cmd.Flags().StringVar(&writeBaseline, "write-baseline", "", "record the current findings as a baseline file")
	cmd.Flags().BoolVar(&showSuppressed, "show-suppressed", false, "also list suppressed findings")
	return cmd
}

func writeScanTable(out io.Writer, r scanReport, showSuppressed bool) error {
	shown := 0
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	for _, f := range r.Findings {
		if f.Suppressed != nil && !showSuppressed {
			continue
		}
		if shown == 0 {
			fmt.Fprintln(tw, "SEVERITY\tRULE\tTARGET\tSCOPE\tFINDING")
		}
		shown++
		scope := f.Namespace
		if scope == "" {
			scope = "cluster"
		}
		var tags []string
		if f.Escalated {
			tags = append(tags, "escalation")
		}
		if f.New != nil && *f.New && f.Suppressed == nil {
			tags = append(tags, "new")
		}
		if f.Suppressed != nil {
			tags = append(tags, "suppressed: "+f.Suppressed.Reason)
		}
		title := f.Title
		if len(tags) > 0 {
			title += " [" + strings.Join(tags, "] [") + "]"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", strings.ToUpper(f.Severity.String()), f.RuleID, f.Target, scope, title)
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
	s := r.Summary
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
	_, err := fmt.Fprintln(out, line+".")
	return err
}
