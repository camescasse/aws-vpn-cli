package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/camescasse/aws-vpn-cli/internal/ipc"
)

// nowFn is overridable in unit tests for deterministic uptime formatting.
var nowFn = time.Now

func (e *cliEnv) runStatus(args []string) error {
	fs := e.newFlagSet("status", "Usage: aws-vpn-cli status [--json] [--socket <path>]")
	jsonOut := fs.Bool("json", false, "output raw status as JSON")
	socketPath := fs.String("socket", "", "daemon Unix socket path")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usageErrorf("unexpected argument %q", fs.Arg(0))
	}

	client := ipc.NewClient(*socketPath)
	st, err := client.Status(e.ctx)
	if err != nil {
		return err
	}

	if *jsonOut {
		enc := json.NewEncoder(e.stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}

	writeStatusHuman(e.stdout, st, nowFn())
	return nil
}

func writeStatusHuman(w io.Writer, st ipc.Status, now time.Time) {
	state := string(st.State)
	if state == "" {
		state = string(ipc.StateDisconnected)
	}
	fmt.Fprintf(w, "State:      %s\n", state)
	if st.Profile != "" {
		fmt.Fprintf(w, "Profile:    %s\n", st.Profile)
	}
	if st.AuthMode != "" {
		fmt.Fprintf(w, "Auth Mode:  %s\n", st.AuthMode)
	}
	if srv := formatServerEndpoint(st); srv != "" {
		fmt.Fprintf(w, "Server:     %s\n", srv)
	}
	if st.TunnelIP != "" {
		fmt.Fprintf(w, "Tunnel IP:  %s\n", st.TunnelIP)
	}
	if st.TunnelIPv6 != "" {
		fmt.Fprintf(w, "Tunnel IP6: %s\n", st.TunnelIPv6)
	}
	if st.TunnelMode != "" {
		fmt.Fprintf(w, "Mode:       %s\n", st.TunnelMode)
	}
	if st.TunIface != "" {
		fmt.Fprintf(w, "Interface:  %s\n", st.TunIface)
	}
	if len(st.Routes) > 0 {
		fmt.Fprintf(w, "Routes:     %s\n", formatRoutesList(st.Routes, 8))
	}
	if len(st.DNSServers) > 0 || len(st.DNSDomains) > 0 {
		dnsStr := strings.Join(st.DNSServers, ", ")
		if len(st.DNSDomains) > 0 {
			if dnsStr != "" {
				dnsStr += fmt.Sprintf(" (domains: %s)", strings.Join(st.DNSDomains, ", "))
			} else {
				dnsStr = fmt.Sprintf("domains: %s", strings.Join(st.DNSDomains, ", "))
			}
		}
		fmt.Fprintf(w, "DNS:        %s\n", dnsStr)
	}
	if st.ConnectedSince != nil && !st.ConnectedSince.IsZero() {
		fmt.Fprintf(w, "Uptime:     %s\n", FormatDuration(now.Sub(*st.ConnectedSince)))
	}
	if st.State == ipc.StateConnected || st.RxBytes > 0 || st.TxBytes > 0 {
		fmt.Fprintf(w, "Traffic:    %s rx / %s tx\n", FormatBytes(st.RxBytes), FormatBytes(st.TxBytes))
	}
	if st.AuthURL != "" {
		fmt.Fprintf(w, "Auth URL:   %s\n", st.AuthURL)
	}
	if st.ChallengePrompt != "" {
		fmt.Fprintf(w, "Prompt:     %s\n", st.ChallengePrompt)
	}
	for _, b := range st.Banners {
		if strings.TrimSpace(b) != "" {
			fmt.Fprintf(w, "Banner:     %s\n", b)
		}
	}
	if st.KillSwitchActive {
		fmt.Fprintln(w, "Kill Switch: active (VPN routes are blocked; run `aws-vpn-cli down` to release them)")
	}
	if st.LastError != "" {
		fmt.Fprintf(w, "Last Error: %s\n", st.LastError)
	}
}

func formatServerEndpoint(st ipc.Status) string {
	if st.ServerIP == "" {
		return ""
	}
	addr := st.ServerIP
	if st.ServerPort > 0 {
		addr = net.JoinHostPort(st.ServerIP, strconv.Itoa(int(st.ServerPort)))
	}
	if st.Proto != "" {
		return fmt.Sprintf("%s (%s)", addr, st.Proto)
	}
	return addr
}

func formatRoutesList(routes []string, maxShow int) string {
	if len(routes) <= maxShow || maxShow <= 0 {
		return strings.Join(routes, ", ")
	}
	shown := strings.Join(routes[:maxShow], ", ")
	return fmt.Sprintf("%s (+%d more)", shown, len(routes)-maxShow)
}

// FormatBytes formats a byte count using binary IEC units (B, KiB, MiB, GiB, TiB).
func FormatBytes(b uint64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
		tib = 1024 * gib
	)
	switch {
	case b < kib:
		return fmt.Sprintf("%d B", b)
	case b < mib:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(kib))
	case b < gib:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(mib))
	case b < tib:
		return fmt.Sprintf("%.2f GiB", float64(b)/float64(gib))
	default:
		return fmt.Sprintf("%.2f TiB", float64(b)/float64(tib))
	}
}

// FormatDuration formats an elapsed duration in compact human-readable form
// (e.g. "45s", "12m05s", "3h04m10s", "2d05h30m").
func FormatDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	totalSec := int64(d / time.Second)
	days := totalSec / 86400
	hours := (totalSec % 86400) / 3600
	mins := (totalSec % 3600) / 60
	secs := totalSec % 60

	switch {
	case days > 0:
		return fmt.Sprintf("%dd%02dh%02dm", days, hours, mins)
	case hours > 0:
		return fmt.Sprintf("%dh%02dm%02ds", hours, mins, secs)
	case mins > 0:
		return fmt.Sprintf("%dm%02ds", mins, secs)
	default:
		return fmt.Sprintf("%ds", secs)
	}
}
