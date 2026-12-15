package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/camescasse/aws-vpn-cli/internal/ovpn"
	"github.com/camescasse/aws-vpn-cli/internal/version"
)

func (e *cliEnv) runProbe(args []string) error {
	fs := e.newFlagSet("probe", "Usage: aws-vpn-cli probe <profile-or-path> [--timeout 20s] [--saml-port 35001]")
	timeout := fs.Duration("timeout", 20*time.Second, "handshake timeout")
	samlPort := fs.Uint("saml-port", 35001, "SAML ACS loopback port")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageErrorf("usage: aws-vpn-cli probe <profile-or-path> [--timeout 20s] [--saml-port 35001]")
	}
	if *samlPort == 0 || *samlPort > 65535 {
		return usageErrorf("invalid --saml-port %d (must be 1..65535)", *samlPort)
	}
	if *timeout <= 0 {
		return usageErrorf("invalid --timeout %s (must be positive)", *timeout)
	}

	_, _, cfg, profilePath, err := loadProfileConfigFull(fs.Arg(0))
	if err != nil {
		return err
	}

	fmt.Fprintf(e.stdout, "Profile:   %s\n", profilePath)
	fmt.Fprintf(e.stdout, "Auth mode: %s\n", cfg.EffectiveAuthMode())
	fmt.Fprintf(e.stdout, "Remote:    %s:%d (%s, random-hostname=%v)\n",
		cfg.Remotes[0].Host, cfg.Remotes[0].Port, cfg.Remotes[0].Proto, cfg.RemoteRandomHostname)
	fmt.Fprintf(e.stdout, "Ciphers:   %s\n", strings.Join(cfg.AllowedCiphers(), ":"))

	probeCtx, cancel := context.WithTimeout(e.ctx, *timeout)
	defer cancel()

	var samlChallenge *ovpn.Challenge
	errProbeStopped := errors.New("probe captured SAML challenge")

	client, err := ovpn.NewClient(ovpn.ClientOptions{
		Config:        cfg,
		SAMLPort:      uint16(*samlPort),
		Version:       version.Version,
		HandshakeWait: *timeout,
		AuthHandler: &probeAuthHandler{
			onSAML: func(ch *ovpn.Challenge) error {
				samlChallenge = ch
				return errProbeStopped
			},
		},
		OnStateChange: func(stage string) {
			fmt.Fprintf(e.stdout, "State:     %s\n", stage)
		},
		OnBanner: func(msg string) {
			fmt.Fprintf(e.stdout, "Banner:    %s\n", msg)
		},
	})
	if err != nil {
		return err
	}
	defer client.Close()

	push, err := client.Connect(probeCtx)
	ep := client.Endpoint()
	if ep.AddrPort.IsValid() {
		fmt.Fprintf(e.stdout, "Resolved:  %s -> %s (%s)\n", ep.QueryHost, ep.AddrPort, ep.Proto)
	}

	if errors.Is(err, errProbeStopped) && samlChallenge != nil {
		fmt.Fprintf(e.stdout, "\nHandshake #1 succeeded! AWS SAML CRV1 challenge received:\n")
		fmt.Fprintf(e.stdout, "  Flags:    %s\n", samlChallenge.Flags)
		fmt.Fprintf(e.stdout, "  StateID:  %s\n", samlChallenge.StateID)
		fmt.Fprintf(e.stdout, "  Auth URL: %s\n", samlChallenge.Text)
		return nil
	}
	if err != nil {
		return err
	}

	fmt.Fprintf(e.stdout, "\nConnected! Push reply received:\n")
	fmt.Fprintf(e.stdout, "  Topology:    %s\n", push.Topology)
	fmt.Fprintf(e.stdout, "  Tunnel mode: %s\n", push.TunnelMode())
	if push.IPv4Prefix.IsValid() {
		fmt.Fprintf(e.stdout, "  IPv4:        %s\n", push.IPv4Prefix)
	}
	if push.IPv6Prefix.IsValid() {
		fmt.Fprintf(e.stdout, "  IPv6:        %s\n", push.IPv6Prefix)
	}
	fmt.Fprintf(e.stdout, "  Cipher:      %s (peer-id=%v:%d)\n", push.Cipher, push.HasPeerID, push.PeerID)
	fmt.Fprintf(e.stdout, "  Routes:      %d IPv4, %d IPv6\n", len(push.RoutesV4), len(push.RoutesV6))
	fmt.Fprintf(e.stdout, "  DNS:         %v (domains=%v)\n", push.DNSServers, push.DNSDomains)
	return nil
}

type probeAuthHandler struct {
	onSAML func(ch *ovpn.Challenge) error
}

func (p *probeAuthHandler) HandleSAML(_ context.Context, ch *ovpn.Challenge) (string, error) {
	return "", p.onSAML(ch)
}

func (p *probeAuthHandler) HandleCredentials(_ context.Context, ch *ovpn.Challenge) (ovpn.Credentials, error) {
	if ch != nil {
		return ovpn.Credentials{}, fmt.Errorf("interactive MFA challenge received: %s", ch.Text)
	}
	return ovpn.Credentials{}, errors.New("profile requires interactive username/password (not supported by non-interactive probe)")
}
