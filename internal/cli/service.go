package cli

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	systemdUnitName      = "aws-vpn-cli.service"
	systemdUnitPath      = "/etc/systemd/system/aws-vpn-cli.service"
	systemdTmpfilesPath  = "/etc/tmpfiles.d/aws-vpn-cli.conf"
	launchdLabel         = "dev.awsvpncli.daemon"
	launchdPlistPath     = "/Library/LaunchDaemons/dev.awsvpncli.daemon.plist"
	defaultServiceBinary = "/usr/local/bin/aws-vpn-cli"
)

// RenderSystemdUnit renders the systemd service unit file for aws-vpn-cli,
// pointing ExecStart to binaryPath and optionally adding --group <group>.
func RenderSystemdUnit(binaryPath, group string) string {
	bin := strings.TrimSpace(binaryPath)
	if bin == "" {
		bin = defaultServiceBinary
	}
	execStart := formatSystemdArg(bin) + " daemon"
	if g := strings.TrimSpace(group); g != "" {
		execStart += " --group " + formatSystemdArg(g)
	}

	return fmt.Sprintf(`[Unit]
Description=AWS Client VPN Daemon (aws-vpn-cli)
Documentation=https://github.com/camescasse/aws-vpn-cli
After=network-online.target
After=systemd-resolved.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=3s

RuntimeDirectory=aws-vpn-cli
RuntimeDirectoryMode=0755

# Least-privilege capabilities required for TUN, routing/netlink, DNS, and socket/profile access.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER
AmbientCapabilities=
NoNewPrivileges=yes

# Filesystem & kernel hardening.
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=/run/aws-vpn-cli /etc
PrivateTmp=yes
ProtectControlGroups=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
`, execStart)
}

// RenderSystemdTmpfiles renders the tmpfiles.d configuration for /run/aws-vpn-cli.
func RenderSystemdTmpfiles() string {
	return "# Runtime directory for the aws-vpn-cli daemon Unix domain socket and state.\n" +
		"d /run/aws-vpn-cli 0755 root root -\n"
}

// RenderLaunchdPlist renders the macOS LaunchDaemon plist for aws-vpn-cli,
// pointing ProgramArguments to binaryPath and optionally adding --group <group>.
func RenderLaunchdPlist(binaryPath, group string) string {
	bin := strings.TrimSpace(binaryPath)
	if bin == "" {
		bin = defaultServiceBinary
	}

	var argsBuf strings.Builder
	fmt.Fprintf(&argsBuf, "\t\t<string>%s</string>\n", xmlEscapeString(bin))
	fmt.Fprintf(&argsBuf, "\t\t<string>daemon</string>\n")
	if g := strings.TrimSpace(group); g != "" {
		fmt.Fprintf(&argsBuf, "\t\t<string>--group</string>\n")
		fmt.Fprintf(&argsBuf, "\t\t<string>%s</string>\n", xmlEscapeString(g))
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
%s	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>5</integer>
	<key>ProcessType</key>
	<string>Standard</string>
	<key>StandardOutPath</key>
	<string>/var/log/aws-vpn-cli.log</string>
	<key>StandardErrorPath</key>
	<string>/var/log/aws-vpn-cli.log</string>
</dict>
</plist>
`, launchdLabel, argsBuf.String())
}

func formatSystemdArg(s string) string {
	if !strings.ContainsAny(s, " \t\"\\") {
		return s
	}
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + replacer.Replace(s) + `"`
}

func xmlEscapeString(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func (e *cliEnv) runService(args []string) error {
	fs := e.newFlagSet("service", "Usage: aws-vpn-cli service <install|uninstall|status> [--binary <path>] [--group <group>]")
	binaryPath := fs.String("binary", "", "path to aws-vpn-cli binary (defaults to current executable)")
	group := fs.String("group", "", "socket group passed to daemon via --group")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageErrorf("usage: aws-vpn-cli service <install|uninstall|status> [--binary <path>] [--group <group>]")
	}

	action := fs.Arg(0)
	switch action {
	case "install":
		return e.serviceInstall(*binaryPath, *group)
	case "uninstall":
		return e.serviceUninstall()
	case "status":
		return e.serviceStatus()
	default:
		return usageErrorf("unknown service action %q (expected install, uninstall, or status)", action)
	}
}

func (e *cliEnv) serviceInstall(binaryPath, group string) error {
	if os.Geteuid() != 0 {
		return errors.New("service install requires root privileges (re-run with sudo)")
	}

	resolvedBin, err := resolveServiceBinary(binaryPath)
	if err != nil {
		return err
	}
	if strings.ContainsAny(resolvedBin, "\r\n") {
		return fmt.Errorf("invalid binary path %q", resolvedBin)
	}
	group = strings.TrimSpace(group)
	if strings.ContainsAny(group, "\r\n") {
		return fmt.Errorf("invalid group name %q", group)
	}

	switch runtime.GOOS {
	case "linux":
		if err := os.MkdirAll(filepath.Dir(systemdUnitPath), 0o755); err != nil {
			return fmt.Errorf("create systemd unit directory: %w", err)
		}
		if err := os.WriteFile(systemdUnitPath, []byte(RenderSystemdUnit(resolvedBin, group)), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", systemdUnitPath, err)
		}
		if err := os.MkdirAll(filepath.Dir(systemdTmpfilesPath), 0o755); err != nil {
			return fmt.Errorf("create tmpfiles.d directory: %w", err)
		}
		if err := os.WriteFile(systemdTmpfilesPath, []byte(RenderSystemdTmpfiles()), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", systemdTmpfilesPath, err)
		}

		if err := e.runCommand("systemd-tmpfiles", "--create", systemdTmpfilesPath); err != nil {
			return err
		}
		if err := e.runCommand("systemctl", "daemon-reload"); err != nil {
			return err
		}
		if err := e.runCommand("systemctl", "enable", "--now", systemdUnitName); err != nil {
			return err
		}

		fmt.Fprintf(e.stdout, "Installed and started %s (binary: %s).\n", systemdUnitName, resolvedBin)
		if group != "" {
			fmt.Fprintf(e.stdout, "Daemon socket group set to %q. Ensure your user is a member of %q.\n", group, group)
		}
		return nil

	case "darwin":
		if err := os.MkdirAll(filepath.Dir(launchdPlistPath), 0o755); err != nil {
			return fmt.Errorf("create LaunchDaemons directory: %w", err)
		}
		if err := os.MkdirAll("/var/run/aws-vpn-cli", 0o755); err != nil {
			return fmt.Errorf("create /var/run/aws-vpn-cli: %w", err)
		}
		if err := os.WriteFile(launchdPlistPath, []byte(RenderLaunchdPlist(resolvedBin, group)), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", launchdPlistPath, err)
		}

		// Best-effort bootout of any previously loaded daemon instance.
		_ = exec.CommandContext(e.ctx, "launchctl", "bootout", "system/"+launchdLabel).Run()
		if err := e.runCommand("launchctl", "bootstrap", "system", launchdPlistPath); err != nil {
			return err
		}
		if err := e.runCommand("launchctl", "enable", "system/"+launchdLabel); err != nil {
			return err
		}
		if err := e.runCommand("launchctl", "kickstart", "-k", "system/"+launchdLabel); err != nil {
			return err
		}

		fmt.Fprintf(e.stdout, "Installed and started %s (binary: %s).\n", launchdLabel, resolvedBin)
		if group != "" {
			fmt.Fprintf(e.stdout, "Daemon socket group set to %q. Ensure your user is a member of %q.\n", group, group)
		}
		return nil

	default:
		return fmt.Errorf("service install is not supported on %s", runtime.GOOS)
	}
}

func (e *cliEnv) serviceUninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("service uninstall requires root privileges (re-run with sudo)")
	}

	switch runtime.GOOS {
	case "linux":
		// Best-effort disable/stop even if the unit is not currently active.
		_ = exec.CommandContext(e.ctx, "systemctl", "disable", "--now", systemdUnitName).Run()
		if err := os.Remove(systemdUnitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", systemdUnitPath, err)
		}
		if err := os.Remove(systemdTmpfilesPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", systemdTmpfilesPath, err)
		}
		if err := e.runCommand("systemctl", "daemon-reload"); err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "Uninstalled %s.\n", systemdUnitName)
		return nil

	case "darwin":
		_ = exec.CommandContext(e.ctx, "launchctl", "bootout", "system/"+launchdLabel).Run()
		if err := os.Remove(launchdPlistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", launchdPlistPath, err)
		}
		fmt.Fprintf(e.stdout, "Uninstalled %s.\n", launchdLabel)
		return nil

	default:
		return fmt.Errorf("service uninstall is not supported on %s", runtime.GOOS)
	}
}

func (e *cliEnv) serviceStatus() error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		cmd = exec.CommandContext(e.ctx, "systemctl", "status", "--no-pager", systemdUnitName)
	case "darwin":
		cmd = exec.CommandContext(e.ctx, "launchctl", "print", "system/"+launchdLabel)
	default:
		return fmt.Errorf("service status is not supported on %s", runtime.GOOS)
	}

	cmd.Stdout = e.stdout
	cmd.Stderr = e.stderr
	if err := cmd.Run(); err != nil {
		// systemctl status exits 3/4 when inactive/not-found after printing
		// diagnostic status output; return the error cleanly.
		return err
	}
	return nil
}

func (e *cliEnv) runCommand(name string, args ...string) error {
	cmd := exec.CommandContext(e.ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		trimmed := strings.TrimSpace(string(out))
		if trimmed != "" {
			return fmt.Errorf("%s %s failed: %w: %s", name, strings.Join(args, " "), err, trimmed)
		}
		return fmt.Errorf("%s %s failed: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func resolveServiceBinary(explicit string) (string, error) {
	path := strings.TrimSpace(explicit)
	if path == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("determine executable path: %w", err)
		}
		path = exe
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve binary path %q: %w", path, err)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("stat binary %s: %w", abs, err)
	}
	if fi.IsDir() {
		return "", fmt.Errorf("binary path %s is a directory", abs)
	}
	return abs, nil
}
