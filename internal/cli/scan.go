package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/leeclarkuk/Lift/internal/config"
	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/graph"
	"github.com/leeclarkuk/Lift/internal/output"
	"github.com/leeclarkuk/Lift/internal/rules"
	"github.com/leeclarkuk/Lift/internal/version"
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

// reportFile is one --report FORMAT=PATH.
type reportFile struct {
	format, path string
}

// parseReports reads --report values. A path may be used once, and not
// for a baseline file, so no output silently replaces another.
func parseReports(specs []string, baselines ...string) ([]reportFile, error) {
	var out []reportFile
	used := map[string]string{}
	for _, b := range baselines {
		if b != "" {
			used[filepath.Clean(b)] = "the baseline"
		}
	}
	for _, s := range specs {
		f, p, ok := strings.Cut(s, "=")
		if !ok || p == "" {
			return nil, fmt.Errorf("--report %q: want FORMAT=PATH, e.g. sarif=lift.sarif", s)
		}
		format, err := output.ParseFormat(f)
		if err != nil {
			return nil, fmt.Errorf("--report: %w", err)
		}
		if prev, ok := used[filepath.Clean(p)]; ok {
			return nil, fmt.Errorf("--report %s: %s is already used for %s", s, p, prev)
		}
		used[filepath.Clean(p)] = "the " + format + " report"
		out = append(out, reportFile{format, p})
	}
	return out, nil
}

func writeReportFile(rf reportFile, r *output.Report, opts output.Options) (err error) {
	fh, err := os.Create(rf.path)
	if err != nil {
		return fmt.Errorf("--report: %w", err)
	}
	defer func() {
		if cerr := fh.Close(); err == nil {
			err = cerr
		}
	}()
	return output.Write(fh, rf.format, r, opts)
}

func newScanCommand() *cobra.Command {
	var src sourceFlags
	var rf ruleFlags
	var format, failOn, baseline, writeBaseline string
	var reports []string
	var showSuppressed bool
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Check RBAC against Lift's risk rules",
		Long: "Evaluates every rule against the input and reports findings, worst first.\n\n" +
			"Formats: " + strings.Join(output.Formats, ", ") + ". --output picks the one printed;\n" +
			"--report FORMAT=PATH also writes others to files, so CI can print a table and\n" +
			"save SARIF in one run.\n\n" +
			"Exit codes: 0 no failing findings, 1 error, 2 findings at or above --fail-on\n" +
			"(only findings that are not suppressed, and new since --baseline when given).",
		Example: `  lift scan -f ./manifests
  lift scan -f ./manifests --fail-on high
  lift scan -f ./manifests --fail-on high --report sarif=lift.sarif --report junit=lift.xml
  lift scan -f ./manifests -o markdown >> "$GITHUB_STEP_SUMMARY"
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
			stdoutFormat, err := output.ParseFormat(format)
			if err != nil {
				return fmt.Errorf("--output: %w", err)
			}
			files, err := parseReports(reports, baseline, writeBaseline)
			if err != nil {
				return err
			}
			cfg, engine, err := rf.load()
			if err != nil {
				return err
			}
			snap, err := src.load(cmd.Context())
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
			report := &output.Report{Cluster: snap.Cluster, Findings: fs, Warnings: snap.Warnings,
				FailOn: threshold, Version: version.Version}
			for _, r := range engine.Rules() {
				report.Rules = append(report.Rules, output.Rule{ID: r.ID, Title: r.Title, Severity: r.Severity,
					Category: r.Category, Description: r.Description, Remediation: r.Remediation})
			}
			sort.Slice(report.Rules, func(i, j int) bool { return report.Rules[i].ID < report.Rules[j].ID })
			report.Warnings = append(report.Warnings, findings.Apply(fs, cfg.Suppressions, time.Now())...)

			if writeBaseline != "" {
				b := findings.NewBaseline(fs)
				if err := b.Save(writeBaseline); err != nil {
					return err
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "wrote %d findings to baseline %s\n", len(b.Findings), writeBaseline)
			}
			var resolved *int
			if baseline != "" {
				b, err := findings.LoadBaseline(baseline)
				if err != nil {
					return err
				}
				n := b.Mark(fs)
				resolved = &n
			}
			report.Summarize(resolved)

			opts := output.Options{ShowSuppressed: showSuppressed}
			sarif := stdoutFormat == output.SARIF
			for _, f := range files {
				sarif = sarif || f.format == output.SARIF
			}
			if n := report.Unlocated(); sarif && n > 0 {
				report.Warnings = append(report.Warnings, fmt.Sprintf(
					"%d findings have no manifest location (input not read from files) and are left out of SARIF", n))
			}
			for _, f := range files {
				if err := writeReportFile(f, report, opts); err != nil {
					return err
				}
			}
			if err := output.Write(cmd.OutOrStdout(), stdoutFormat, report, opts); err != nil {
				return err
			}
			for _, w := range report.Warnings {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w)
			}

			failing := 0
			for _, f := range fs {
				if report.Failing(f) {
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
			return nil
		},
	}
	src.register(cmd)
	rf.register(cmd)
	cmd.Flags().StringVarP(&format, "output", "o", output.Table, "output format: "+strings.Join(output.Formats, ", "))
	cmd.Flags().StringArrayVar(&reports, "report", nil, "also write a report to a file, as FORMAT=PATH (repeatable)")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit 2 if a finding has at least this severity (critical, high, medium, low, info)")
	cmd.Flags().StringVar(&baseline, "baseline", "", "baseline file: only findings not in it are new and can fail the scan")
	cmd.Flags().StringVar(&writeBaseline, "write-baseline", "", "record the current findings as a baseline file")
	cmd.Flags().BoolVar(&showSuppressed, "show-suppressed", false, "also list suppressed findings (table and markdown)")
	return cmd
}
