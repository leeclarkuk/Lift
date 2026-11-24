// Command lift is the Kubernetes RBAC and effective-access analyser.
package main

import (
	"os"

	"github.com/leeclarkuk/Lift/internal/cli"
)

func main() {
	os.Exit(cli.Main("lift", os.Args[1:], os.Stdout, os.Stderr))
}
