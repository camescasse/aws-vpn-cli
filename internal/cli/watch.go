package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/camescasse/aws-vpn-cli/internal/ipc"
)

// Backoff bounds for `watch` reconnection when the daemon is offline or restarts.
// Overridable in unit tests.
var (
	watchBackoffInitial = 1 * time.Second
	watchBackoffMax     = 5 * time.Second
)

// WaybarOutput is the JSON schema expected by Waybar's `custom/*` modules with
// `"return-type": "json"`.
type WaybarOutput struct {
	Text       string `json:"text"`
	Alt        string `json:"alt"`
	Tooltip    string `json:"tooltip"`
	Class      string `json:"class"`
	Percentage int    `json:"percentage"`
}

// FormatWaybar formats a daemon Status snapshot (or offline condition) into a
// Waybar custom-module JSON object with crisp text, CSS class, and multi-line
// tooltip.
func FormatWaybar(st ipc.Status, offline bool) WaybarOutput {
	if offline {
		return WaybarOutput{
			Text:       "VPN offline",
			Alt:        "offline",
			Tooltip:    "aws-vpn-cli daemon is not running\nWaiting to reconnect...",
			Class:      "offline",
			Percentage: 0,
		}
	}

	now := nowFn()
	profile := strings.TrimSpace(st.Profile)

	switch st.State {
	case ipc.StateConnected:
		isFull := strings.EqualFold(st.TunnelMode, "full")
		class := "connected"
		modeLabel := "split"
		if isFull {
			class = "connected-full"
			modeLabel = "full"
		} else if st.TunnelMode != "" {
			modeLabel = st.TunnelMode
		}

		text := "VPN"
		if profile != "" {
			text = "VPN " + profile
		}
		if isFull {
			text += " (full)"
		}

		var tip []string
		if profile != "" {
			tip = append(tip, fmt.Sprintf("Profile: %s", profile))
		}
		tip = append(tip, fmt.Sprintf("State: connected (%s tunnel)", modeLabel))
		if st.TunnelIP != "" {
			ipLine := st.TunnelIP
			if st.TunnelIPv6 != "" {
				ipLine += " / " + st.TunnelIPv6
			}
			tip = append(tip, fmt.Sprintf("Tunnel IP: %s", ipLine))
		} else if st.TunnelIPv6 != "" {
			tip = append(tip, fmt.Sprintf("Tunnel IPv6: %s", st.TunnelIPv6))
		}
		if srv := formatServerEndpoint(st); srv != "" {
			tip = append(tip, fmt.Sprintf("Server: %s", srv))
		}
		if st.TunIface != "" {
			tip = append(tip, fmt.Sprintf("Interface: %s", st.TunIface))
		}
		if st.ConnectedSince != nil && !st.ConnectedSince.IsZero() {
			tip = append(tip, fmt.Sprintf("Uptime: %s", FormatDuration(now.Sub(*st.ConnectedSince))))
		}
		tip = append(tip, fmt.Sprintf("Traffic: ↓ %s / ↑ %s", FormatBytes(st.RxBytes), FormatBytes(st.TxBytes)))
		if len(st.Routes) > 0 {
			tip = append(tip, fmt.Sprintf("Routes: %d", len(st.Routes)))
		}
		if len(st.DNSServers) > 0 {
			tip = append(tip, fmt.Sprintf("DNS: %s", strings.Join(st.DNSServers, ", ")))
		}

		return WaybarOutput{
			Text:       text,
			Alt:        class,
			Tooltip:    strings.Join(tip, "\n"),
			Class:      class,
			Percentage: 100,
		}

	case ipc.StateAwaitingAuth, ipc.StateAwaitingCredentials:
		text := "VPN auth"
		if profile != "" {
			text = fmt.Sprintf("VPN %s (auth)", profile)
		}

		var tip []string
		if profile != "" {
			tip = append(tip, fmt.Sprintf("Profile: %s", profile))
		}
		if st.State == ipc.StateAwaitingAuth {
			tip = append(tip, "State: awaiting browser authentication")
			if st.AuthURL != "" {
				tip = append(tip, "Complete SAML sign-in in your browser")
				tip = append(tip, st.AuthURL)
			}
		} else {
			tip = append(tip, "State: awaiting credentials")
			if st.ChallengePrompt != "" {
				tip = append(tip, fmt.Sprintf("Prompt: %s", st.ChallengePrompt))
			}
		}
		if st.LastError != "" {
			tip = append(tip, fmt.Sprintf("Last error: %s", st.LastError))
		}

		return WaybarOutput{
			Text:       text,
			Alt:        "awaiting-auth",
			Tooltip:    strings.Join(tip, "\n"),
			Class:      "awaiting-auth",
			Percentage: 50,
		}

	case ipc.StateReconnecting:
		text := "VPN reconnecting"
		if profile != "" {
			text = fmt.Sprintf("VPN %s (reconnecting)", profile)
		}

		var tip []string
		if profile != "" {
			tip = append(tip, fmt.Sprintf("Profile: %s", profile))
		}
		tip = append(tip, "State: reconnecting")
		if srv := formatServerEndpoint(st); srv != "" {
			tip = append(tip, fmt.Sprintf("Server: %s", srv))
		}
		if st.LastError != "" {
			tip = append(tip, fmt.Sprintf("Last error: %s", st.LastError))
		}

		return WaybarOutput{
			Text:       text,
			Alt:        "reconnecting",
			Tooltip:    strings.Join(tip, "\n"),
			Class:      "reconnecting",
			Percentage: 50,
		}

	case ipc.StateConnecting, ipc.StateAuthenticating, ipc.StateConfiguring, ipc.StateDisconnecting:
		text := "VPN " + string(st.State)
		if profile != "" {
			text = fmt.Sprintf("VPN %s (%s)", profile, st.State)
		}

		var tip []string
		if profile != "" {
			tip = append(tip, fmt.Sprintf("Profile: %s", profile))
		}
		tip = append(tip, fmt.Sprintf("State: %s", st.State))
		if srv := formatServerEndpoint(st); srv != "" {
			tip = append(tip, fmt.Sprintf("Server: %s", srv))
		}
		if st.LastError != "" {
			tip = append(tip, fmt.Sprintf("Last error: %s", st.LastError))
		}

		return WaybarOutput{
			Text:       text,
			Alt:        "connecting",
			Tooltip:    strings.Join(tip, "\n"),
			Class:      "connecting",
			Percentage: 50,
		}

	default:
		var tip []string
		tip = append(tip, "VPN disconnected")
		if st.LastError != "" {
			tip = append(tip, fmt.Sprintf("Last error: %s", st.LastError))
		}
		return WaybarOutput{
			Text:       "VPN off",
			Alt:        "disconnected",
			Tooltip:    strings.Join(tip, "\n"),
			Class:      "disconnected",
			Percentage: 0,
		}
	}
}

func (e *cliEnv) runWatch(args []string) error {
	fs := e.newFlagSet("watch", "Usage: aws-vpn-cli watch [--waybar] [--json] [--stats-interval 2s] [--socket <path>]")
	waybar := fs.Bool("waybar", false, "emit Waybar custom-module JSON lines with automatic reconnect")
	jsonOut := fs.Bool("json", false, "emit raw daemon Status NDJSON lines")
	statsInterval := fs.Duration("stats-interval", ipc.DefaultStatsInterval, "periodic traffic stats tick interval (0 disables)")
	socketPath := fs.String("socket", "", "daemon Unix socket path")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usageErrorf("unexpected argument %q", fs.Arg(0))
	}
	if *waybar && *jsonOut {
		return usageErrorf("--waybar and --json cannot be used together")
	}
	if *statsInterval < 0 {
		return usageErrorf("invalid --stats-interval %s (must be >= 0)", *statsInterval)
	}

	watchOpts := ipc.WatchOptions{
		Format:        ipc.FormatNDJSON,
		StatsInterval: *statsInterval,
		DisableStats:  *statsInterval == 0,
	}

	client := ipc.NewClient(*socketPath)
	backoff := watchBackoffInitial
	emittedOffline := false

	for {
		err := client.WatchEvents(e.ctx, watchOpts, func(st ipc.Status) error {
			backoff = watchBackoffInitial
			emittedOffline = false

			switch {
			case *waybar:
				return writeJSONLine(e.stdout, FormatWaybar(st, false))
			case *jsonOut:
				return writeJSONLine(e.stdout, st)
			default:
				return writeLineFlushed(e.stdout, formatWatchHumanLine(st))
			}
		})

		if e.ctx.Err() != nil {
			return nil
		}

		// Daemon is offline or restarted; notify listener once and retry with
		// bounded exponential backoff so Waybar stays alive across restarts.
		if !emittedOffline {
			emittedOffline = true
			switch {
			case *waybar:
				if writeErr := writeJSONLine(e.stdout, FormatWaybar(ipc.Status{}, true)); writeErr != nil {
					return writeErr
				}
			case *jsonOut:
				// In raw JSON mode, log offline notice to stderr so stdout
				// strictly remains valid ipc.Status objects.
				fmt.Fprintf(e.stderr, "daemon offline (%v); reconnecting...\n", err)
			default:
				if writeErr := writeLineFlushed(e.stdout, fmt.Sprintf("[%s] offline (waiting for daemon...)", nowFn().Format("15:04:05"))); writeErr != nil {
					return writeErr
				}
			}
		}

		client.CloseIdleConnections()

		timer := time.NewTimer(backoff)
		select {
		case <-e.ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}

		backoff *= 2
		if backoff > watchBackoffMax {
			backoff = watchBackoffMax
		}
	}
}

func formatWatchHumanLine(st ipc.Status) string {
	ts := st.Timestamp
	if ts.IsZero() {
		ts = nowFn()
	}
	parts := []string{
		fmt.Sprintf("[%s]", ts.Local().Format("15:04:05")),
		string(st.State),
	}
	if st.Profile != "" {
		parts = append(parts, "profile="+st.Profile)
	}
	if st.TunnelIP != "" {
		parts = append(parts, "ip="+st.TunnelIP)
	}
	if st.TunnelMode != "" {
		parts = append(parts, "mode="+st.TunnelMode)
	}
	if st.State == ipc.StateConnected {
		parts = append(parts, fmt.Sprintf("rx=%s tx=%s", FormatBytes(st.RxBytes), FormatBytes(st.TxBytes)))
	}
	if st.AuthURL != "" {
		parts = append(parts, "auth_url="+st.AuthURL)
	}
	if st.LastError != "" {
		parts = append(parts, fmt.Sprintf("error=%q", st.LastError))
	}
	return strings.Join(parts, " ")
}

type flusher interface {
	Flush() error
}

func writeJSONLine(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if _, err := w.Write(data); err != nil {
		return err
	}
	if f, ok := w.(flusher); ok {
		return f.Flush()
	}
	return nil
}

func writeLineFlushed(w io.Writer, line string) error {
	if _, err := io.WriteString(w, line+"\n"); err != nil {
		return err
	}
	if f, ok := w.(flusher); ok {
		return f.Flush()
	}
	return nil
}
