// Command kubectl-lift is Lift as a kubectl plugin: kubectl finds it on
// PATH and runs it for "kubectl lift ...". It reads the cluster of the
// current kubeconfig context unless given files.
package main

import (
	"os"

	"github.com/leeclarkuk/Lift/internal/cli"
)

func main() {
	os.Exit(cli.Main("kubectl lift", os.Args[1:], os.Stdout, os.Stderr))
}
