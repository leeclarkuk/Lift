// Command lift is the Kubernetes RBAC and effective-access analyser.
package main

import (
	"fmt"
	"os"

	"github.com/leeclarkuk/Lift/internal/cli"
)

func main() {
	if err := cli.NewRootCommand("lift", os.Stdout, os.Stderr).Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(cli.ExitError)
	}
}
