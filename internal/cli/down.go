package cli

import (
	"fmt"

	"github.com/camescasse/aws-vpn-cli/internal/ipc"
)

func (e *cliEnv) runDown(args []string) error {
	fs := e.newFlagSet("down", "Usage: aws-vpn-cli down [--socket <path>]")
	socketPath := fs.String("socket", "", "daemon Unix socket path")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usageErrorf("unexpected argument %q", fs.Arg(0))
	}

	client := ipc.NewClient(*socketPath)
	st, err := client.Disconnect(e.ctx)
	if err != nil {
		return err
	}

	if st.State == "" || st.State == ipc.StateDisconnected {
		fmt.Fprintln(e.stdout, "Disconnected.")
		return nil
	}
	fmt.Fprintf(e.stdout, "Disconnect requested (state: %s).\n", st.State)
	return nil
}
