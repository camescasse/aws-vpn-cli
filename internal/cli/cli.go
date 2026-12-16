// Package cli implements the aws-vpn-cli command-line interface, profile
// loader, Waybar watcher, daemon launcher, and system service manager.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/camescasse/aws-vpn-cli/internal/ipc"
	"github.com/camescasse/aws-vpn-cli/internal/version"
)

// UsageError indicates invalid CLI arguments or an unknown subcommand
// (corresponding to exit code 2).
type UsageError struct {
	Err error
}

func (e *UsageError) Error() string {
	return e.Err.Error()
}

func (e *UsageError) Unwrap() error {
	return e.Err
}

func usageErrorf(format string, args ...any) error {
	return &UsageError{Err: fmt.Errorf(format, args...)}
}

// ExitCode returns the conventional process exit code for err (0 for nil,
// 2 for usage/flag errors, 1 for runtime errors).
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var ue *UsageError
	if errors.As(err, &ue) {
		return 2
	}
	return 1
}

// FormatError returns a user-friendly error message with actionable hints for
// common failure modes such as an offline daemon or active-session conflict.
func FormatError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ipc.ErrDaemonNotRunning) {
		if runtime.GOOS == "darwin" {
			return fmt.Sprintf(
				"%v\n\nhint: start the daemon with:\n  sudo aws-vpn-cli service install\n  # or restart an installed service:\n  sudo launchctl kickstart -k system/dev.awsvpncli.daemon\n  # or run in the foreground:\n  sudo aws-vpn-cli daemon",
				err,
			)
		}
		return fmt.Sprintf(
			"%v\n\nhint: start the daemon with:\n  sudo systemctl start aws-vpn-cli.service\n  # or install and enable the systemd service:\n  sudo aws-vpn-cli service install\n  # or run in the foreground:\n  sudo aws-vpn-cli daemon",
			err,
		)
	}

	var httpErr ipc.HTTPStatusError
	if errors.As(err, &httpErr) {
		switch httpErr.Code {
		case ipc.ErrCodeAlreadyConnected:
			return fmt.Sprintf("%s\n\nhint: run `aws-vpn-cli down` first, or pass `--replace` to switch profiles", httpErr.Message)
		case ipc.ErrCodeForbidden:
			return fmt.Sprintf("permission denied: %s", httpErr.Message)
		case ipc.ErrCodeUntrustedProfile:
			return fmt.Sprintf("%s\n\nhint: the daemon only connects to profiles that an administrator approved; review the profile, then run `sudo aws-vpn-cli trust add <profile>`", httpErr.Message)
		default:
			if httpErr.Message != "" {
				return httpErr.Message
			}
		}
	}

	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) {
		return fmt.Sprintf("%v\n\nhint: check permissions or add your user to the daemon socket group (see `aws-vpn-cli service install --group <group>`)", err)
	}

	return err.Error()
}

type cliEnv struct {
	ctx    context.Context
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
}

// Run executes the aws-vpn-cli command with OS standard streams and signal
// handling.
func Run(args []string) error {
	return RunWithIO(args, os.Stdin, os.Stdout, os.Stderr)
}

// RunWithIO executes the aws-vpn-cli command with caller-supplied stdio
// streams and default SIGINT/SIGTERM cancellation.
func RunWithIO(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return RunWithContext(ctx, args, stdin, stdout, stderr)
}

// RunWithContext executes the aws-vpn-cli command with an explicit context and
// caller-supplied stdio streams.
func RunWithContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}

	env := &cliEnv{
		ctx:    ctx,
		stdin:  stdin,
		stdout: stdout,
		stderr: stderr,
	}

	if len(args) == 0 {
		printUsage(stderr)
		return usageErrorf("missing command")
	}

	cmd := args[0]
	rest := args[1:]

	var err error
	switch cmd {
	case "up":
		err = env.runUp(rest)
	case "down":
		err = env.runDown(rest)
	case "status":
		err = env.runStatus(rest)
	case "watch":
		err = env.runWatch(rest)
	case "profiles":
		err = env.runProfiles(rest)
	case "config":
		err = env.runConfig(rest)
	case "trust":
		err = env.runTrust(rest)
	case "daemon":
		err = env.runDaemon(rest)
	case "service":
		err = env.runService(rest)
	case "update":
		err = env.runUpdate(rest)
	case "probe":
		err = env.runProbe(rest)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "aws-vpn-cli %s\n", version.String())
		return nil
	case "help", "--help", "-h":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return usageErrorf("unknown command %q", cmd)
	}

	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `aws-vpn-cli %s — standalone AWS Client VPN CLI & daemon

Usage:
  aws-vpn-cli <command> [flags]

Commands:
  up <profile|path>    Connect to a VPN profile (opens browser for SAML / prompts for MFA)
  down                 Disconnect the active VPN session
  status               Show current VPN connection status
  watch                Stream live VPN status events (supports --waybar and --json)
  profiles             List available .ovpn profiles in ~/.vpn
  config               Show or update per-profile defaults (e.g. split-DNS domains)
  trust                Approve the profiles that users without root can connect to (needs sudo)
  daemon               Run the privileged VPN daemon (typically managed by systemd/launchd)
  service              Install, uninstall, or check the system daemon service
  update               Check for and apply verified GitHub release updates
  probe <profile|path> Test connectivity and handshake against an AWS Client VPN endpoint
  version              Print version information
  help                 Show this help message

Run "aws-vpn-cli <command> --help" for command-specific flags.
`, version.String())
}

// newFlagSet builds a FlagSet configured to write output to stderr and return
// errors instead of exiting the process.
func (e *cliEnv) newFlagSet(name string, usageText string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	if usageText != "" {
		fs.Usage = func() {
			fmt.Fprintln(e.stderr, usageText)
			fs.PrintDefaults()
		}
	}
	return fs
}

// parseInterspersedFlags parses args allowing flags to appear either before or
// after positional arguments (e.g. `aws-vpn-cli up manta --replace`).
func parseInterspersedFlags(fs *flag.FlagSet, args []string) error {
	reordered := reorderFlags(fs, args)
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return flag.ErrHelp
		}
		return &UsageError{Err: err}
	}
	return nil
}

type boolFlagger interface {
	IsBoolFlag() bool
}

func reorderFlags(fs *flag.FlagSet, args []string) []string {
	var flags []string
	var positional []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional = append(positional, arg)
			continue
		}

		trimmed := strings.TrimPrefix(arg, "-")
		trimmed = strings.TrimPrefix(trimmed, "-")
		if strings.Contains(trimmed, "=") {
			flags = append(flags, arg)
			continue
		}

		f := fs.Lookup(trimmed)
		if f == nil {
			flags = append(flags, arg)
			continue
		}
		if bf, ok := f.Value.(boolFlagger); ok && bf.IsBoolFlag() {
			flags = append(flags, arg)
			continue
		}
		flags = append(flags, arg)
		if i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}

	return append(flags, positional...)
}

// stringSliceFlag collects repeatable flag values (also accepting comma-separated values).
type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}
