// Command lift is the Kubernetes RBAC and effective-access analyser.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/leeclarkuk/Lift/internal/cli"
)

func main() {
	if err := cli.NewRootCommand("lift", os.Stdout, os.Stderr).Execute(); err != nil {
		var exit *cli.ExitCodeError
		if errors.As(err, &exit) {
			fmt.Fprintln(os.Stderr, exit.Msg)
			os.Exit(exit.Code)
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(cli.ExitError)
	}
}
