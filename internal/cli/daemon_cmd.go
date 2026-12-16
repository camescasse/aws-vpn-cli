package cli

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/camescasse/aws-vpn-cli/internal/daemon"
	"github.com/camescasse/aws-vpn-cli/internal/ipc"
	"github.com/camescasse/aws-vpn-cli/internal/trust"
)

func (e *cliEnv) runDaemon(args []string) error {
	fs := e.newFlagSet("daemon", "Usage: aws-vpn-cli daemon [--socket <path>] [--socket-mode 0660] [--group <group>] [--allowed-uids <uid,...>] [--read-only-open] [--state-file <path>] [--trusted-profiles <path>] [--allow-untrusted-profiles] [--verbose]")
	socketPath := fs.String("socket", ipc.DefaultSocketPath(), "Unix domain socket path")
	socketModeStr := fs.String("socket-mode", "0660", "Unix socket file mode in octal (e.g. 0660 or 0666)")
	socketGroup := fs.String("group", "", "group ownership for the Unix socket (e.g. wheel or vpn)")
	allowedUIDsStr := fs.String("allowed-uids", "", "comma-separated UIDs allowed to invoke mutating IPC endpoints")
	readOnlyOpen := fs.Bool("read-only-open", false, "allow read-only status/events access for all local users while restricting mutations")
	statePath := fs.String("state-file", "", "crash-recovery state file path (default platform runtime path)")
	trustedProfiles := fs.String("trusted-profiles", "", "approved-profile list written by `aws-vpn-cli trust add` (default "+trust.DefaultPath+")")
	allowUntrusted := fs.Bool("allow-untrusted-profiles", false, "let users without root connect to profiles that no administrator approved")
	verbose := fs.Bool("verbose", false, "enable debug logging (includes OpenVPN wire details)")

	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usageErrorf("unexpected argument %q", fs.Arg(0))
	}

	socketModeExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "socket-mode" {
			socketModeExplicit = true
		}
	})

	var socketMode os.FileMode
	if socketModeExplicit || !*readOnlyOpen {
		parsedMode, err := parseOctalFileMode(*socketModeStr)
		if err != nil {
			return usageErrorf("invalid --socket-mode %q: %v", *socketModeStr, err)
		}
		socketMode = parsedMode
	}

	allowedUIDs, err := parseUIDList(*allowedUIDsStr)
	if err != nil {
		return usageErrorf("invalid --allowed-uids %q: %v", *allowedUIDsStr, err)
	}

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(e.stderr, &slog.HandlerOptions{
		Level: level,
	}))

	d, err := daemon.New(daemon.Options{
		SocketPath:   *socketPath,
		SocketMode:   socketMode,
		SocketGroup:  *socketGroup,
		AllowedUIDs:  allowedUIDs,
		ReadOnlyOpen: *readOnlyOpen,
		StatePath:    *statePath,
		Logger:       logger,

		TrustedProfilesPath:    *trustedProfiles,
		AllowUntrustedProfiles: *allowUntrusted,
	})
	if err != nil {
		return err
	}

	sigCtx, stop := signal.NotifyContext(e.ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	return d.Run(sigCtx)
}

func parseOctalFileMode(raw string) (os.FileMode, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("mode must not be empty")
	}
	s = strings.TrimPrefix(s, "0o")
	s = strings.TrimPrefix(s, "0O")
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, err
	}
	if v > 0o777 {
		return 0, fmt.Errorf("mode %#o out of permission bit range 0..0777", v)
	}
	return os.FileMode(v), nil
}

func parseUIDList(raw string) ([]int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	uids := make([]int, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		uid, err := strconv.Atoi(p)
		if err != nil || uid < 0 {
			return nil, fmt.Errorf("invalid UID %q", p)
		}
		uids = append(uids, uid)
	}
	return uids, nil
}
