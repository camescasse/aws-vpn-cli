package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/camescasse/aws-vpn-cli/internal/ipc"
)

func (e *cliEnv) runUp(args []string) error {
	fs := e.newFlagSet("up", "Usage: aws-vpn-cli up <profile-or-path> [--detach] [--replace] [--no-browser] [--no-dns] [--no-kill-switch] [--saml-port 35001] [--dns-domain <d> ...] [--timeout 120s] [--socket <path>]")
	detach := fs.Bool("detach", false, "start connection in daemon and exit immediately without waiting")
	replace := fs.Bool("replace", false, "replace an existing active VPN session")
	noBrowser := fs.Bool("no-browser", false, "do not automatically launch a browser for SAML authentication")
	noDNS := fs.Bool("no-dns", false, "skip applying VPN-pushed DNS servers")
	noKillSwitch := fs.Bool("no-kill-switch", false, "do not keep VPN routes blocked when the tunnel stops unexpectedly")
	samlPort := fs.Uint("saml-port", 35001, "local loopback port for AWS SAML ACS callback")
	timeout := fs.Duration("timeout", 120*time.Second, "connection and authentication timeout")
	socketPath := fs.String("socket", "", "daemon Unix socket path")
	var dnsDomains stringSliceFlag
	fs.Var(&dnsDomains, "dns-domain", "split-DNS domain routed to VPN DNS (repeatable or comma-separated)")

	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageErrorf("usage: aws-vpn-cli up <profile-or-path> [flags]")
	}

	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	profileName, inlinedConfig, parsedCfg, _, err := loadProfileConfigFull(fs.Arg(0))
	if err != nil {
		return err
	}

	// Merge saved per-profile defaults (~/.config/aws-vpn-cli/config.json) when
	// the corresponding CLI flag was not explicitly passed.
	effSAMLPort := *samlPort
	effTimeout := *timeout
	effNoDNS := *noDNS
	effNoKillSwitch := *noKillSwitch
	effDNSDomains := normalizeProfileDomains([]string(dnsDomains))

	if userCfg, cfgErr := LoadUserConfig(""); cfgErr == nil {
		if pc, ok := userCfg.Profiles[profileName]; ok {
			if !visited["dns-domain"] && len(pc.DNSDomains) > 0 {
				effDNSDomains = normalizeProfileDomains(pc.DNSDomains)
			}
			if !visited["no-dns"] {
				effNoDNS = pc.NoDNS
			}
			if !visited["no-kill-switch"] {
				effNoKillSwitch = pc.NoKillSwitch
			}
			if !visited["saml-port"] && pc.SAMLPort > 0 {
				effSAMLPort = uint(pc.SAMLPort)
			}
			if !visited["timeout"] && pc.TimeoutSec > 0 {
				effTimeout = time.Duration(pc.TimeoutSec) * time.Second
			}
		}
	} else {
		fmt.Fprintf(e.stderr, "warning: could not load user config: %v\n", cfgErr)
	}

	if effSAMLPort == 0 || effSAMLPort > 65535 {
		return usageErrorf("invalid --saml-port %d (must be 1..65535)", effSAMLPort)
	}
	if effTimeout <= 0 {
		return usageErrorf("invalid --timeout %s (must be positive)", effTimeout)
	}

	upCtx, cancel := context.WithTimeout(e.ctx, effTimeout)
	defer cancel()

	client := ipc.NewClient(*socketPath)
	req := ipc.ConnectRequest{
		Profile: profileName,
		Config:  inlinedConfig,
		Options: ipc.ConnectOptions{
			SAMLPort:   uint16(effSAMLPort),
			TimeoutSec: int(math.Ceil(effTimeout.Seconds())),
			Replace:    *replace,
			DNSDomains: effDNSDomains,
			NoDNS:      effNoDNS,

			NoKillSwitch: effNoKillSwitch,
		},
	}

	if *detach {
		resp, err := client.Connect(upCtx, req)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "Connection started for %q (session %s, state: %s).\n",
			profileName, resp.SessionID, resp.Status.State)
		if parsedCfg.AuthFederate {
			fmt.Fprintln(e.stderr, "warning: this profile uses SAML authentication; --detach will not open a browser automatically unless a UI watcher handles awaiting_auth (run `aws-vpn-cli status` to view the auth URL)")
		} else if parsedCfg.AuthUserPass {
			fmt.Fprintln(e.stderr, "note: this profile uses username/password authentication; supply credentials via a UI client or reconnect without --detach")
		}
		return nil
	}

	// Subscribe to daemon events BEFORE issuing POST /v1/connect so no fast
	// state transitions (e.g. awaiting_auth, connected, or immediate errors)
	// can ever be missed.
	watchCtx, watchCancel := context.WithCancel(upCtx)
	defer watchCancel()

	eventsCh := make(chan ipc.Status, 64)
	watchErrCh := make(chan error, 1)
	firstEventCh := make(chan struct{})
	var firstEventOnce sync.Once

	go func() {
		err := client.WatchEvents(watchCtx, ipc.WatchOptions{
			Format:       ipc.FormatNDJSON,
			DisableStats: true,
		}, func(st ipc.Status) error {
			firstEventOnce.Do(func() { close(firstEventCh) })
			select {
			case eventsCh <- st:
				return nil
			case <-watchCtx.Done():
				return watchCtx.Err()
			}
		})
		watchErrCh <- err
	}()

	// Wait briefly for the event stream to attach (initial snapshot received)
	// or fail fast (e.g. daemon not running) before calling Connect.
	readyTimer := time.NewTimer(250 * time.Millisecond)
	select {
	case <-firstEventCh:
		readyTimer.Stop()
	case wErr := <-watchErrCh:
		readyTimer.Stop()
		if wErr != nil {
			return wErr
		}
		return errors.New("daemon closed event stream unexpectedly")
	case <-readyTimer.C:
	case <-upCtx.Done():
		readyTimer.Stop()
		return upContextError(upCtx, *timeout)
	}

	resp, err := client.Connect(upCtx, req)
	if err != nil {
		return err
	}

	sessionID := resp.SessionID
	tracker := &upSessionTracker{
		env:          e,
		client:       client,
		profileName:  profileName,
		sessionID:    sessionID,
		noBrowser:    *noBrowser,
		stdinReader:  bufio.NewReader(e.stdin),
		shownBanners: make(map[string]bool),
		minSeq:       resp.Status.Seq,
	}

	initial := resp.Status
	if initial.SessionID == "" {
		initial.SessionID = sessionID
	}
	if done, err := tracker.handle(upCtx, initial); done || err != nil {
		return err
	}

	for {
		select {
		case ev := <-eventsCh:
			done, err := tracker.handle(upCtx, ev)
			if err != nil {
				return err
			}
			if done {
				return nil
			}
		case wErr := <-watchErrCh:
			// Drain any remaining buffered events before treating stream EOF as failure.
			for {
				select {
				case ev := <-eventsCh:
					done, err := tracker.handle(upCtx, ev)
					if err != nil {
						return err
					}
					if done {
						return nil
					}
				default:
					if upCtx.Err() != nil {
						return upContextError(upCtx, *timeout)
					}
					if wErr != nil {
						return fmt.Errorf("lost connection to daemon while connecting: %w", wErr)
					}
					return errors.New("daemon closed event stream while connecting")
				}
			}
		case <-upCtx.Done():
			return upContextError(upCtx, *timeout)
		}
	}
}

func upContextError(ctx context.Context, timeout time.Duration) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("connection timed out after %s", timeout)
	}
	return ctx.Err()
}

type upSessionTracker struct {
	env         *cliEnv
	client      *ipc.Client
	profileName string
	sessionID   string
	noBrowser   bool
	stdinReader *bufio.Reader

	minSeq        uint64
	lastSeq       uint64
	lastState     ipc.State
	openedAuthURL string
	promptedKey   string
	shownBanners  map[string]bool
}

func (t *upSessionTracker) handle(ctx context.Context, ev ipc.Status) (done bool, err error) {
	// Deduplicate stale/repeated snapshots by sequence number.
	if ev.Seq > 0 && ev.Seq <= t.lastSeq {
		return false, nil
	}

	// Filter events to our session.
	if t.sessionID != "" {
		switch {
		case ev.SessionID == t.sessionID:
			// Direct match for our session.
		case ev.SessionID == "" && ev.State == ipc.StateDisconnected && (t.minSeq == 0 || ev.Seq > t.minSeq):
			// Daemon cleared SessionID upon failing/disconnecting our session.
		case ev.SessionID != "" && ev.SessionID != t.sessionID && (t.minSeq == 0 || ev.Seq > t.minSeq):
			return false, fmt.Errorf("session %s was replaced by another connection (%s)", t.sessionID, ev.SessionID)
		default:
			// Pre-connect snapshot from before our Connect call; ignore.
			return false, nil
		}
	}

	if ev.Seq > t.lastSeq {
		t.lastSeq = ev.Seq
	}

	// Print any server banners once.
	for _, b := range ev.Banners {
		trimmed := strings.TrimSpace(b)
		if trimmed == "" || t.shownBanners[trimmed] {
			continue
		}
		t.shownBanners[trimmed] = true
		fmt.Fprintf(t.env.stdout, "Banner: %s\n", trimmed)
	}

	if ev.State != ipc.StateAwaitingCredentials {
		t.promptedKey = ""
	}

	switch ev.State {
	case ipc.StateConnecting:
		if t.lastState != ev.State {
			fmt.Fprintf(t.env.stdout, "Connecting to %s...\n", t.profileName)
		}

	case ipc.StateAwaitingAuth:
		if ev.AuthURL != "" && ev.AuthURL != t.openedAuthURL {
			t.openedAuthURL = ev.AuthURL
			fmt.Fprintf(t.env.stdout, "Authentication URL: %s\n", ev.AuthURL)
			if !t.noBrowser {
				if err := OpenBrowser(ev.AuthURL); err != nil {
					fmt.Fprintf(t.env.stderr, "warning: could not launch browser (%v); open the URL above manually\n", err)
				} else {
					fmt.Fprintln(t.env.stdout, "Opened browser for SAML authentication. Waiting for completion...")
				}
			} else {
				fmt.Fprintln(t.env.stdout, "Open the URL above in your browser to complete authentication.")
			}
		}

	case ipc.StateAwaitingCredentials:
		promptKey := fmt.Sprintf("%s|%v", ev.ChallengePrompt, ev.ChallengeEcho)
		if t.promptedKey != promptKey {
			t.promptedKey = promptKey
			if err := t.promptAndSubmitCredentials(ctx, ev); err != nil {
				return false, err
			}
		}

	case ipc.StateAuthenticating:
		if t.lastState != ev.State {
			fmt.Fprintln(t.env.stdout, "Authenticating...")
		}

	case ipc.StateConfiguring:
		if t.lastState != ev.State {
			fmt.Fprintln(t.env.stdout, "Configuring tunnel interface, routes, and DNS...")
		}

	case ipc.StateReconnecting:
		if t.lastState != ev.State {
			fmt.Fprintln(t.env.stdout, "Reconnecting...")
		}

	case ipc.StateConnected:
		t.printConnectedSummary(ev)
		return true, nil

	case ipc.StateDisconnected:
		if ev.LastError != "" {
			return false, fmt.Errorf("connection failed: %s", ev.LastError)
		}
		return false, errors.New("connection ended before reaching connected state")
	}

	t.lastState = ev.State
	return false, nil
}

func (t *upSessionTracker) promptAndSubmitCredentials(ctx context.Context, ev ipc.Status) error {
	req := ipc.AuthRequest{
		SessionID: t.sessionID,
	}

	prompt := strings.TrimSpace(ev.ChallengePrompt)
	if prompt == "" {
		// Initial Active Directory / auth-user-pass credentials.
		user, err := readPromptLine(t.stdinReader, t.env.stdin, t.env.stdout, "Username: ", true)
		if err != nil {
			return fmt.Errorf("read username: %w", err)
		}
		pass, err := readPromptLine(t.stdinReader, t.env.stdin, t.env.stdout, "Password: ", false)
		if err != nil {
			return fmt.Errorf("read password: %w", err)
		}
		req.Username = user
		req.Password = pass
	} else {
		// Interactive MFA challenge or private-key passphrase prompt.
		displayPrompt := prompt
		if !strings.HasSuffix(displayPrompt, ":") && !strings.HasSuffix(displayPrompt, ": ") {
			displayPrompt += ": "
		} else if strings.HasSuffix(displayPrompt, ":") {
			displayPrompt += " "
		}

		val, err := readPromptLine(t.stdinReader, t.env.stdin, t.env.stdout, displayPrompt, ev.ChallengeEcho)
		if err != nil {
			return fmt.Errorf("read challenge response: %w", err)
		}
		if strings.Contains(strings.ToLower(prompt), "passphrase") {
			req.KeyPassphrase = val
			req.Password = val
		} else {
			req.Password = val
		}
	}

	if err := t.client.SubmitAuth(ctx, req); err != nil {
		return fmt.Errorf("submit credentials: %w", err)
	}
	return nil
}

func (t *upSessionTracker) printConnectedSummary(st ipc.Status) {
	profile := st.Profile
	if profile == "" {
		profile = t.profileName
	}
	fmt.Fprintf(t.env.stdout, "Connected to %s.\n", profile)
	if st.TunnelIP != "" {
		fmt.Fprintf(t.env.stdout, "  Tunnel IP:  %s\n", st.TunnelIP)
	}
	if st.TunnelIPv6 != "" {
		fmt.Fprintf(t.env.stdout, "  Tunnel IP6: %s\n", st.TunnelIPv6)
	}
	if st.TunnelMode != "" {
		fmt.Fprintf(t.env.stdout, "  Mode:       %s\n", st.TunnelMode)
	}
	if st.TunIface != "" {
		fmt.Fprintf(t.env.stdout, "  Interface:  %s\n", st.TunIface)
	}
	if srv := formatServerEndpoint(st); srv != "" {
		fmt.Fprintf(t.env.stdout, "  Server:     %s\n", srv)
	}
	if len(st.Routes) > 0 {
		fmt.Fprintf(t.env.stdout, "  Routes:     %s\n", formatRoutesList(st.Routes, 6))
	}
	if len(st.DNSServers) > 0 {
		dns := strings.Join(st.DNSServers, ", ")
		if len(st.DNSDomains) > 0 {
			dns += fmt.Sprintf(" (domains: %s)", strings.Join(st.DNSDomains, ", "))
		}
		fmt.Fprintf(t.env.stdout, "  DNS:        %s\n", dns)
	}
}

func readPromptLine(r *bufio.Reader, rawIn io.Reader, out io.Writer, prompt string, echo bool) (string, error) {
	fmt.Fprint(out, prompt)
	if !echo {
		if f, ok := rawIn.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			pw, err := term.ReadPassword(int(f.Fd()))
			fmt.Fprintln(out)
			if err != nil {
				return "", err
			}
			return strings.TrimRight(string(pw), "\r\n"), nil
		}
	}
	line, err := r.ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || len(line) == 0) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
