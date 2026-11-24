package cli

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/leeclarkuk/Lift/internal/rules"
)

func newRulesCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "List, test and check risk rules",
	}
	cmd.AddCommand(newRulesListCommand(), newRulesTestCommand(), newRulesLintCommand())
	return cmd
}

func newRulesListCommand() *cobra.Command {
	var rf ruleFlags
	var output string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the rules a scan would use, after config and overrides",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, e, err := rf.load()
			if err != nil {
				return err
			}
			rs := e.Rules()
			out := cmd.OutOrStdout()
			switch output {
			case "json":
				type item struct {
					ID          string `json:"id"`
					Title       string `json:"title"`
					Severity    string `json:"severity"`
					Category    string `json:"category,omitempty"`
					Target      string `json:"target"`
					Description string `json:"description,omitempty"`
					Remediation string `json:"remediation,omitempty"`
					Source      string `json:"source"`
				}
				items := make([]item, len(rs))
				for i, r := range rs {
					items[i] = item{r.ID, r.Title, r.Severity.String(), r.Category, r.Target, r.Description, r.Remediation, r.Source}
				}
				return writeJSON(out, items)
			case "table":
				tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tSEVERITY\tTARGET\tTITLE")
				for _, r := range rs {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.ID, r.Severity, r.Target, r.Title)
				}
				return tw.Flush()
			default:
				return fmt.Errorf("unknown --output %q (want table or json)", output)
			}
		},
	}
	rf.register(cmd)
	cmd.Flags().StringVarP(&output, "output", "o", "table", "output format: table, json")
	return cmd
}

func newRulesTestCommand() *cobra.Command {
	var rf ruleFlags
	var verbose bool
	cmd := &cobra.Command{
		Use:   "test [RULE_FILE...]",
		Short: "Run the inline tests in rule files",
		Long: "Runs each rule's inline tests: its manifests are scanned with that rule\n" +
			"alone, and the findings must equal the expected list exactly.\n\n" +
			"With no files, tests the rules a scan would use (built-in, config and --rules).",
		Example: `  lift rules test ./policy/rules.yaml
  lift rules test            # built-in and configured rules`,
		RunE: func(cmd *cobra.Command, args []string) error {
			var rs []rules.Rule
			if len(args) > 0 {
				for _, name := range []string{"config", "rules", "disable"} {
					if cmd.Flags().Changed(name) {
						return fmt.Errorf("--%s applies only when no rule files are given", name)
					}
				}
				var err error
				if rs, err = rules.LoadPaths(args); err != nil {
					return err
				}
			} else {
				_, e, err := rf.load()
				if err != nil {
					return err
				}
				rs = e.Rules()
			}
			results, err := rules.RunTests(rs)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			failed, untested := 0, 0
			tested := map[string]bool{}
			for _, r := range results {
				tested[r.Rule] = true
				switch {
				case r.Error != "":
					failed++
					fmt.Fprintf(out, "FAIL  %s / %s: %s\n", r.Rule, r.Test, r.Error)
				case !r.Passed:
					failed++
					fmt.Fprintf(out, "FAIL  %s / %s\n      want: %s\n      got:  %s\n", r.Rule, r.Test, list(r.Want), list(r.Got))
				case verbose:
					fmt.Fprintf(out, "ok    %s / %s\n", r.Rule, r.Test)
				}
			}
			for _, r := range rs {
				if !tested[r.ID] {
					untested++
					if verbose {
						fmt.Fprintf(out, "skip  %s (no tests)\n", r.ID)
					}
				}
			}
			fmt.Fprintf(out, "%d tests, %d failed; %d of %d rules have no tests\n", len(results), failed, untested, len(rs))
			if failed > 0 {
				return &ExitCodeError{Code: ExitError, Msg: fmt.Sprintf("%d rule tests failed", failed)}
			}
			return nil
		},
	}
	rf.register(cmd)
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "also list passing tests and untested rules")
	return cmd
}

func list(ss []string) string {
	if len(ss) == 0 {
		return "(none)"
	}
	return strings.Join(ss, ", ")
}

func newRulesLintCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "lint RULE_FILE...",
		Short: "Check rule files parse, validate and compile",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rs, err := rules.LoadPaths(args)
			if err != nil {
				return err
			}
			if _, err := rules.Compile(rs); err != nil {
				return err
			}
			untested := 0
			for _, r := range rs {
				if len(r.Tests) == 0 {
					untested++
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: rule %s (%s) has no tests\n", r.ID, r.Source)
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%d rules OK\n", len(rs))
			return nil
		},
	}
}
