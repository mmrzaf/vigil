// Command vigil protects a few servers and explains what happens on them.
package main

import (
	"os"

	"github.com/mmrzaf/vigil/internal/cli"
)

func main() { os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
