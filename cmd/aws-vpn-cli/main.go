package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/camescasse/aws-vpn-cli/internal/ovpn"
	"github.com/camescasse/aws-vpn-cli/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Printf("aws-vpn-cli %s\n", version.String())
	case "probe":
		if err := runProbe(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `aws-vpn-cli %s — standalone AWS Client VPN CLI & daemon

Usage:
  aws-vpn-cli probe <profile-or-path> [--timeout 15s]
  aws-vpn-cli version
`, version.String())
}

func runProbe(args []string) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	timeout := fs.Duration("timeout", 20*time.Second, "handshake timeout")
	samlPort := fs.Uint("saml-port", 35001, "SAML ACS loopback port")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: aws-vpn-cli probe <profile-or-path>")
	}

	profilePath, err := resolveProfilePath(fs.Arg(0))
	if err != nil {
		return err
	}
	rawBytes, err := os.ReadFile(profilePath)
	if err != nil {
		return fmt.Errorf("read profile %s: %w", profilePath, err)
	}
	inlined, err := ovpn.InlineExternalFiles(string(rawBytes), filepath.Dir(profilePath))
	if err != nil {
		return fmt.Errorf("inline external files: %w", err)
	}
	cfg, err := ovpn.ParseConfig(inlined)
	if err != nil {
		return fmt.Errorf("parse config: %w", err)
	}

	fmt.Printf("Profile:   %s\n", profilePath)
	fmt.Printf("Auth mode: %s\n", cfg.EffectiveAuthMode())
	fmt.Printf("Remote:    %s:%d (%s, random-hostname=%v)\n",
		cfg.Remotes[0].Host, cfg.Remotes[0].Port, cfg.Remotes[0].Proto, cfg.RemoteRandomHostname)
	fmt.Printf("Ciphers:   %s\n", strings.Join(cfg.AllowedCiphers(), ":"))

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ctx, timeoutCancel := context.WithTimeout(ctx, *timeout)
	defer timeoutCancel()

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
			fmt.Printf("State:     %s\n", stage)
		},
		OnBanner: func(msg string) {
			fmt.Printf("Banner:    %s\n", msg)
		},
	})
	if err != nil {
		return err
	}
	defer client.Close()

	push, err := client.Connect(ctx)
	ep := client.Endpoint()
	if ep.AddrPort.IsValid() {
		fmt.Printf("Resolved:  %s -> %s (%s)\n", ep.QueryHost, ep.AddrPort, ep.Proto)
	}

	if errors.Is(err, errProbeStopped) && samlChallenge != nil {
		fmt.Printf("\nHandshake #1 succeeded! AWS SAML CRV1 challenge received:\n")
		fmt.Printf("  Flags:    %s\n", samlChallenge.Flags)
		fmt.Printf("  StateID:  %s\n", samlChallenge.StateID)
		fmt.Printf("  Auth URL: %s\n", samlChallenge.Text)
		return nil
	}
	if err != nil {
		return err
	}

	fmt.Printf("\nConnected! Push reply received:\n")
	fmt.Printf("  Topology:    %s\n", push.Topology)
	fmt.Printf("  Tunnel mode: %s\n", push.TunnelMode())
	if push.IPv4Prefix.IsValid() {
		fmt.Printf("  IPv4:        %s\n", push.IPv4Prefix)
	}
	if push.IPv6Prefix.IsValid() {
		fmt.Printf("  IPv6:        %s\n", push.IPv6Prefix)
	}
	fmt.Printf("  Cipher:      %s (peer-id=%v:%d)\n", push.Cipher, push.HasPeerID, push.PeerID)
	fmt.Printf("  Routes:      %d IPv4, %d IPv6\n", len(push.RoutesV4), len(push.RoutesV6))
	fmt.Printf("  DNS:         %v (domains=%v)\n", push.DNSServers, push.DNSDomains)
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

func resolveProfilePath(arg string) (string, error) {
	if strings.ContainsRune(arg, os.PathSeparator) || strings.HasSuffix(arg, ".ovpn") {
		if strings.HasPrefix(arg, "~/") {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			return filepath.Join(home, arg[2:]), nil
		}
		return arg, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".vpn", arg+".ovpn"), nil
}
