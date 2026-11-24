package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"

	"github.com/leeclarkuk/Lift/internal/ingest"
	"github.com/leeclarkuk/Lift/internal/model"
)

type sourceFlags struct {
	files            []string
	defaultNamespace string
	cluster          string
}

func (f *sourceFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringArrayVarP(&f.files, "filename", "f", nil,
		"manifest file or directory to read (repeatable; - for stdin)")
	cmd.Flags().StringVar(&f.defaultNamespace, "default-namespace", "default",
		"namespace assumed for namespaced objects that have none")
	cmd.Flags().StringVar(&f.cluster, "cluster", "",
		"label for this snapshot in output (default: the input paths)")
}

func (f *sourceFlags) load() (*model.Snapshot, error) {
	if len(f.files) == 0 {
		return nil, fmt.Errorf("no input: pass -f <path>")
	}
	cluster := f.cluster
	if cluster == "" {
		names := make([]string, len(f.files))
		for i, p := range f.files {
			names[i] = p
			if p == "-" {
				names[i] = "<stdin>"
			}
		}
		cluster = strings.Join(names, ",")
	}
	return ingest.LoadFiles(f.files, ingest.Options{DefaultNamespace: f.defaultNamespace, Cluster: cluster})
}

func newSnapshotCommand() *cobra.Command {
	var src sourceFlags
	var format string
	cmd := &cobra.Command{
		Use:   "snapshot",
		Short: "Show the normalised RBAC snapshot Lift builds from its input",
		Long: "Reads the input and prints what Lift understood from it: roles, bindings,\n" +
			"service accounts, workloads and any ingestion warnings. Useful for debugging input.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			snap, err := src.load()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			switch format {
			case "json":
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(snap)
			case "yaml":
				b, err := yaml.Marshal(snap)
				if err != nil {
					return err
				}
				_, err = out.Write(b)
				return err
			case "summary":
				tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
				fmt.Fprintf(tw, "Roles\t%d\n", len(snap.Roles))
				fmt.Fprintf(tw, "Bindings\t%d\n", len(snap.Bindings))
				fmt.Fprintf(tw, "ServiceAccounts\t%d\n", len(snap.ServiceAccounts))
				fmt.Fprintf(tw, "Workloads\t%d\n", len(snap.Workloads))
				fmt.Fprintf(tw, "Namespaces\t%d\n", len(snap.Namespaces))
				if err := tw.Flush(); err != nil {
					return err
				}
				for _, w := range snap.Warnings {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w)
				}
				return nil
			default:
				return fmt.Errorf("unknown --output %q (want summary, json or yaml)", format)
			}
		},
	}
	src.register(cmd)
	cmd.Flags().StringVarP(&format, "output", "o", "summary", "output format: summary, json, yaml")
	return cmd
}
