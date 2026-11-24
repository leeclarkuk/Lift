// Package cli builds Lift's command tree. It is shared by the `lift` binary
// and the `kubectl-lift` plugin.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/leeclarkuk/Lift/internal/version"
)

// Exit codes. Kept stable: CI pipelines depend on them.
const (
	ExitOK       = 0
	ExitError    = 1 // usage or runtime error
	ExitFindings = 2 // findings at or above --fail-on were reported
)

// NewRootCommand returns the root command. name is the program name shown
// in help: "lift", or "kubectl lift" for the kubectl plugin.
func NewRootCommand(name string, out, errOut io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:   strings.ReplaceAll(name, " ", "-"),
		Short: "Kubernetes RBAC and effective-access analyser",
		Long: "Lift analyses Kubernetes RBAC to find risky permissions and who can effectively do what.\n\n" +
			"Input is manifest files (-f), Helm charts (--helm), kustomizations (--kustomize),\n" +
			"or, when none is given, the cluster of the current kubeconfig context.",
		SilenceUsage:  true,
		SilenceErrors: true,
		Annotations:   map[string]string{cobra.CommandDisplayNameAnnotation: name},
	}
	root.SetOut(out)
	root.SetErr(errOut)
	root.AddCommand(newVersionCommand(), newSnapshotCommand(), newWhoCanCommand(), newCanCommand(), newExplainCommand(),
		newScanCommand(), newRulesCommand(), newServeCommand(), newKraneCommand())
	return root
}

// Main runs the command line and returns the process exit code.
func Main(name string, args []string, out, errOut io.Writer) int {
	root := NewRootCommand(name, out, errOut)
	root.SetArgs(args)
	if err := root.ExecuteContext(context.Background()); err != nil {
		var exit *ExitCodeError
		if errors.As(err, &exit) {
			fmt.Fprintln(errOut, exit.Msg)
			return exit.Code
		}
		fmt.Fprintln(errOut, "error:", err)
		return ExitError
	}
	return ExitOK
}

func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "lift %s (commit %s, built %s)\n", version.Version, version.Commit, version.Date)
		},
	}
}
