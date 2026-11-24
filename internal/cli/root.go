// Package cli builds Lift's command tree. It is shared by the `lift` binary
// and the `kubectl-lift` plugin.
package cli

import (
	"fmt"
	"io"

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
// in help ("lift" or "kubectl lift").
func NewRootCommand(name string, out, errOut io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:           name,
		Short:         "Kubernetes RBAC and effective-access analyser",
		Long:          "Lift analyses Kubernetes RBAC to find risky permissions and who can effectively do what.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(out)
	root.SetErr(errOut)
	root.AddCommand(newVersionCommand(), newSnapshotCommand(), newWhoCanCommand(), newCanCommand(), newExplainCommand(),
		newScanCommand(), newRulesCommand())
	return root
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
