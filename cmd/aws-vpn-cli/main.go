package main

import (
	"fmt"
	"os"

	"github.com/camescasse/aws-vpn-cli/internal/cli"
)

func main() {
	if err := cli.Run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %s\n", cli.FormatError(err))
		os.Exit(cli.ExitCode(err))
	}
}
