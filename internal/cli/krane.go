package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"

	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/krane"
)

func newKraneCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "krane",
		Short: "Move from appvia/krane: its rules in Lift, and its whitelist as suppressions",
	}
	cmd.AddCommand(newKraneRulesCommand(), newKraneWhitelistCommand())
	return cmd
}

func newKraneRulesCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "rules",
		Short: "Show which Lift rules report what each Krane rule did",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "KRANE RULE\tLIFT RULES\tNOTE")
			for _, m := range krane.Rules {
				lift := strings.Join(m.Lift, ", ")
				if lift == "" {
					lift = "-"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\n", m.Krane, lift, m.Note)
			}
			return tw.Flush()
		},
	}
}

func newKraneWhitelistCommand() *cobra.Command {
	var cluster string
	cmd := &cobra.Command{
		Use:   "whitelist FILE",
		Short: "Convert a Krane whitelist (config/whitelist.yaml) into .lift.yaml suppressions",
		Long: "Prints the suppressions for a .lift.yaml that silence what the Krane whitelist did,\n" +
			"for Lift's built-in rules. Entries Lift cannot carry over are listed on stderr.\n" +
			"Use - to read stdin.\n\n" +
			"The output is a config of its own: scan with it (--config), or copy its entries\n" +
			"under suppressions: in an existing .lift.yaml.",
		Example: "  lift krane whitelist config/whitelist.yaml --cluster prod > krane-suppressions.yaml",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var raw []byte
			var err error
			if args[0] == "-" {
				raw, err = io.ReadAll(cmd.InOrStdin())
			} else {
				raw, err = os.ReadFile(args[0])
			}
			if err != nil {
				return err
			}
			sups, warnings, err := krane.Convert(raw, cluster)
			if err != nil {
				return fmt.Errorf("%s: %w", args[0], err)
			}
			for _, w := range warnings {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning:", w)
			}
			if sups == nil {
				sups = []findings.Suppression{}
			}
			b, err := yaml.Marshal(map[string]any{"suppressions": sups})
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "# Converted from the Krane whitelist %s (cluster %s) by lift krane whitelist.\n", args[0], cluster)
			fmt.Fprintln(out, "# To add them to an existing .lift.yaml, copy the entries under its suppressions:.")
			fmt.Fprintln(out, "# [GSU]*/NAME matches a User, Group or ServiceAccount (in any namespace) named NAME.")
			_, err = out.Write(b)
			return err
		},
	}
	cmd.Flags().StringVar(&cluster, "cluster", "default", "the cluster whose entries under cluster: to include")
	return cmd
}
