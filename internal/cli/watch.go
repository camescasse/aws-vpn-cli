package cli

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/url"
	"strconv"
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
// `"return-type": "json"`. Tooltip contains Pango markup.
type WaybarOutput struct {
	Text       string `json:"text"`
	Alt        string `json:"alt"`
	Tooltip    string `json:"tooltip"`
	Class      string `json:"class"`
	Percentage int    `json:"percentage"`
}

// waybarLabelWidth is the column width of the tooltip row labels.
const waybarLabelWidth = 9

// waybarTooltip builds a Waybar tooltip in Pango markup: one heading line,
// then rows with a dimmed label and a value. Waybar reads the tooltip of a
// custom module as markup, thus all dynamic text is escaped.
type waybarTooltip struct {
	lines []string
}

func newWaybarTooltip(profile, state string) *waybarTooltip {
	name := profile
	if name == "" {
		name = "VPN"
	}
	heading := fmt.Sprintf("<b>%s</b>  %s", html.EscapeString(name), html.EscapeString(state))
	return &waybarTooltip{lines: []string{heading}}
}

// row adds a label and a value. An empty value adds nothing.
func (t *waybarTooltip) row(label, value string) {
	if value == "" {
		return
	}
	t.lines = append(t.lines, fmt.Sprintf(`<span alpha="60%%">%-*s</span>%s`,
		waybarLabelWidth, label, html.EscapeString(value)))
}

// note adds one line of plain text.
func (t *waybarTooltip) note(line string) {
	t.lines = append(t.lines, html.EscapeString(line))
}

func (t *waybarTooltip) String() string {
	return strings.Join(t.lines, "\n")
}

// authURLHost returns only the host of a sign-in URL. A full SAML URL is
// too long for a tooltip.
func authURLHost(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

// FormatWaybar formats a daemon Status snapshot (or offline condition) into a
// Waybar custom-module JSON object with a short text, a CSS class, and a
// Pango-markup tooltip.
func FormatWaybar(st ipc.Status, offline bool) WaybarOutput {
	if offline {
		tip := newWaybarTooltip("", "daemon offline")
		tip.note("aws-vpn-cli daemon is not running")
		return WaybarOutput{
			Text:       "VPN offline",
			Alt:        "offline",
			Tooltip:    tip.String(),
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

		tip := newWaybarTooltip(profile, fmt.Sprintf("connected · %s tunnel", modeLabel))
		tip.row("Tunnel", st.TunnelIP)
		tip.row("IPv6", st.TunnelIPv6)
		tip.row("Server", formatServerEndpoint(st))
		tip.row("Iface", st.TunIface)
		if st.ConnectedSince != nil && !st.ConnectedSince.IsZero() {
			tip.row("Uptime", FormatDuration(now.Sub(*st.ConnectedSince)))
		}
		tip.row("Traffic", fmt.Sprintf("↓ %s  ↑ %s", FormatBytes(st.RxBytes), FormatBytes(st.TxBytes)))
		if len(st.Routes) > 0 {
			tip.row("Routes", strconv.Itoa(len(st.Routes)))
		}
		tip.row("DNS", strings.Join(st.DNSServers, ", "))

		return WaybarOutput{
			Text:       text,
			Alt:        class,
			Tooltip:    tip.String(),
			Class:      class,
			Percentage: 100,
		}

	case ipc.StateAwaitingAuth, ipc.StateAwaitingCredentials:
		text := "VPN auth"
		if profile != "" {
			text = fmt.Sprintf("VPN %s (auth)", profile)
		}

		var tip *waybarTooltip
		if st.State == ipc.StateAwaitingAuth {
			tip = newWaybarTooltip(profile, "sign-in required")
			if host := authURLHost(st.AuthURL); host != "" {
				tip.row("Sign-in", host)
			} else {
				tip.note("Complete the sign-in in your browser")
			}
		} else {
			tip = newWaybarTooltip(profile, "credentials required")
			tip.row("Prompt", st.ChallengePrompt)
		}
		tip.row("Error", st.LastError)

		return WaybarOutput{
			Text:       text,
			Alt:        "awaiting-auth",
			Tooltip:    tip.String(),
			Class:      "awaiting-auth",
			Percentage: 50,
		}

	case ipc.StateReconnecting:
		text := "VPN reconnecting"
		if profile != "" {
			text = fmt.Sprintf("VPN %s (reconnecting)", profile)
		}

		tip := newWaybarTooltip(profile, "reconnecting")
		tip.row("Server", formatServerEndpoint(st))
		tip.row("Error", st.LastError)

		return WaybarOutput{
			Text:       text,
			Alt:        "reconnecting",
			Tooltip:    tip.String(),
			Class:      "reconnecting",
			Percentage: 50,
		}

	case ipc.StateConnecting, ipc.StateAuthenticating, ipc.StateConfiguring, ipc.StateDisconnecting:
		text := "VPN " + string(st.State)
		if profile != "" {
			text = fmt.Sprintf("VPN %s (%s)", profile, st.State)
		}

		tip := newWaybarTooltip(profile, string(st.State))
		tip.row("Server", formatServerEndpoint(st))
		tip.row("Error", st.LastError)

		return WaybarOutput{
			Text:       text,
			Alt:        "connecting",
			Tooltip:    tip.String(),
			Class:      "connecting",
			Percentage: 50,
		}

	default:
		tip := newWaybarTooltip("", "disconnected")
		tip.row("Error", st.LastError)
		return WaybarOutput{
			Text:       "VPN off",
			Alt:        "disconnected",
			Tooltip:    tip.String(),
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
