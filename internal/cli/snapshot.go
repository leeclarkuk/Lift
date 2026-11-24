package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"

	"github.com/leeclarkuk/Lift/internal/ingest"
	"github.com/leeclarkuk/Lift/internal/model"
)

// sourceFlags select the input: manifest files, Helm charts and
// kustomizations (any mix), or a live cluster. With none of the first
// three, the cluster in the current kubeconfig context is read.
type sourceFlags struct {
	files            []string
	charts           []string
	kustomizations   []string
	helm             ingest.HelmOptions
	live             ingest.LiveOptions
	defaultNamespace string
	cluster          string
	cmd              *cobra.Command
}

func (f *sourceFlags) register(cmd *cobra.Command) {
	f.cmd = cmd
	fl := cmd.Flags()
	fl.StringArrayVarP(&f.files, "filename", "f", nil,
		"manifest file or directory to read (repeatable; - for stdin)")
	fl.StringArrayVar(&f.charts, "helm", nil, "Helm chart to render with helm template: directory, package or repo/chart (repeatable)")
	fl.StringArrayVar(&f.helm.Values, "helm-values", nil, "values file for --helm charts (repeatable)")
	fl.StringArrayVar(&f.helm.Set, "helm-set", nil, "--set value for --helm charts (repeatable)")
	fl.StringVar(&f.helm.Release, "helm-release", "lift", "release name for --helm charts")
	fl.StringVar(&f.helm.Namespace, "helm-namespace", "default", "release namespace for --helm charts")
	fl.StringArrayVarP(&f.kustomizations, "kustomize", "k", nil, "kustomization directory to build (repeatable)")
	fl.StringVar(&f.live.Kubeconfig, "kubeconfig", "", "kubeconfig file for reading a live cluster (default: $KUBECONFIG or ~/.kube/config)")
	fl.StringVar(&f.live.Context, "context", "", "kubeconfig context to read (default: the current context)")
	fl.BoolVar(&f.live.InCluster, "in-cluster", false, "read the cluster this pod runs in, with its service account")
	fl.StringVar(&f.defaultNamespace, "default-namespace", "default",
		"namespace assumed for namespaced objects in -f and -k input that have none (--helm charts use --helm-namespace)")
	fl.StringVar(&f.cluster, "cluster", "",
		"label for this snapshot in output (default: the inputs, or the context name)")
}

// fromFiles reports whether any file-like input was given.
func (f *sourceFlags) fromFiles() bool {
	return len(f.files)+len(f.charts)+len(f.kustomizations) > 0
}

func (f *sourceFlags) load(ctx context.Context) (*model.Snapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	changed := func(names ...string) bool {
		for _, n := range names {
			if f.cmd != nil && f.cmd.Flags().Changed(n) {
				return true
			}
		}
		return false
	}
	if len(f.charts) == 0 && changed("helm-values", "helm-set", "helm-release", "helm-namespace") {
		return nil, fmt.Errorf("--helm-values, --helm-set, --helm-release and --helm-namespace need --helm")
	}
	liveFlags := changed("kubeconfig", "context") || f.live.InCluster
	opts := ingest.Options{DefaultNamespace: f.defaultNamespace, Cluster: f.cluster}
	if !f.fromFiles() {
		return ingest.LoadLive(ctx, f.live, opts)
	}
	if liveFlags {
		return nil, fmt.Errorf("read either a live cluster (--kubeconfig, --context, --in-cluster) or files (-f, --helm, --kustomize), not both")
	}
	if opts.Cluster == "" {
		var names []string
		for _, p := range f.files {
			if p == "-" {
				p = "<stdin>"
			}
			names = append(names, p)
		}
		for _, c := range f.charts {
			names = append(names, "helm:"+c)
		}
		for _, k := range f.kustomizations {
			names = append(names, "kustomize:"+k)
		}
		opts.Cluster = strings.Join(names, ",")
	}
	b := ingest.NewBuilder(opts)
	if len(f.files) > 0 {
		if err := b.AddPaths(f.files); err != nil {
			return nil, err
		}
	}
	for _, c := range f.charts {
		h := f.helm
		h.Chart = c
		if err := b.AddHelm(ctx, h); err != nil {
			return nil, err
		}
	}
	for _, k := range f.kustomizations {
		if err := b.AddKustomize(ctx, ingest.KustomizeOptions{Dir: k}); err != nil {
			return nil, err
		}
	}
	b.AddDefaultRoles()
	return b.Snapshot(), nil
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
			snap, err := src.load(cmd.Context())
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
