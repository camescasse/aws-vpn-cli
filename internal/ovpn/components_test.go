package ovpn

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// ============================================================================
// 1. Config Parsing (config.go)
// ============================================================================

const (
	testDummyCAPEM   = "-----BEGIN CERTIFICATE-----\nMIIB+DUMMYCA\n-----END CERTIFICATE-----\n"
	testDummyCertPEM = "-----BEGIN CERTIFICATE-----\nMIIB+DUMMYCERT\n-----END CERTIFICATE-----\n"
	testDummyKeyPEM  = "-----BEGIN PRIVATE KEY-----\nMIIB+DUMMYKEY\n-----END PRIVATE KEY-----\n"
)

func TestParseConfig_AWSSAMLProfile(t *testing.T) {
	raw := `
# AWS Client VPN SAML profile
client
dev tun
proto udp
remote cvpn-endpoint-0123456789abcdef0.prod.clientvpn.us-east-1.amazonaws.com 443
remote-random-hostname
resolv-retry infinite
nobind
remote-cert-tls server
cipher AES-256-GCM
verb 3
auth-federate
auth-retry interact
reneg-sec 0
verify-x509-name cvpn-endpoint-0123456789abcdef0.prod.clientvpn.us-east-1.amazonaws.com name
<ca>
` + testDummyCAPEM + `</ca>
`

	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}

	if cfg.Proto != ProtoUDP {
		t.Errorf("Proto = %q, want %q", cfg.Proto, ProtoUDP)
	}
	if len(cfg.Remotes) != 1 {
		t.Fatalf("len(Remotes) = %d, want 1", len(cfg.Remotes))
	}
	wantRemote := Remote{
		Host:  "cvpn-endpoint-0123456789abcdef0.prod.clientvpn.us-east-1.amazonaws.com",
		Port:  443,
		Proto: ProtoUDP,
	}
	if cfg.Remotes[0] != wantRemote {
		t.Errorf("Remotes[0] = %+v, want %+v", cfg.Remotes[0], wantRemote)
	}
	if !cfg.RemoteRandomHostname {
		t.Error("RemoteRandomHostname = false, want true")
	}
	if cfg.RemoteCertTLS != "server" {
		t.Errorf("RemoteCertTLS = %q, want %q", cfg.RemoteCertTLS, "server")
	}
	if cfg.VerifyX509 == nil || cfg.VerifyX509.Mode != X509VerifyName ||
		cfg.VerifyX509.Name != "cvpn-endpoint-0123456789abcdef0.prod.clientvpn.us-east-1.amazonaws.com" {
		t.Errorf("VerifyX509 = %+v, unexpected", cfg.VerifyX509)
	}
	if !cfg.AuthFederate {
		t.Error("AuthFederate = false, want true")
	}
	if cfg.EffectiveAuthMode() != AuthModeSAML {
		t.Errorf("EffectiveAuthMode() = %q, want %q", cfg.EffectiveAuthMode(), AuthModeSAML)
	}
	if cfg.RenegSec != 0 {
		t.Errorf("RenegSec = %d, want 0", cfg.RenegSec)
	}
	if cfg.TunMTU != 1500 || cfg.MSSFix != 1450 {
		t.Errorf("TunMTU=%d MSSFix=%d, want 1500/1450", cfg.TunMTU, cfg.MSSFix)
	}
	if string(cfg.CAPEM) != testDummyCAPEM {
		t.Errorf("CAPEM mismatch:\ngot:  %q\nwant: %q", string(cfg.CAPEM), testDummyCAPEM)
	}
	if got := cfg.AllowedCiphers(); !reflect.DeepEqual(got, []string{"AES-256-GCM"}) {
		t.Errorf("AllowedCiphers() = %v, want [AES-256-GCM]", got)
	}
}

func TestParseConfig_AuthModesAndRenegSecDefaults(t *testing.T) {
	caBlock := "<ca>\n" + testDummyCAPEM + "</ca>\n"
	mtlsBlocks := "<cert>\n" + testDummyCertPEM + "</cert>\n<key>\n" + testDummyKeyPEM + "</key>\n"

	tests := []struct {
		name         string
		raw          string
		wantMode     AuthMode
		wantRenegSec int
	}{
		{
			name:         "SAML default reneg-sec 0",
			raw:          "remote vpn.example.com 443\nauth-federate\n" + caBlock,
			wantMode:     AuthModeSAML,
			wantRenegSec: 0,
		},
		{
			name:         "SAML explicit reneg-sec preserved",
			raw:          "remote vpn.example.com 443\nauth-federate\nreneg-sec 1800\n" + caBlock,
			wantMode:     AuthModeSAML,
			wantRenegSec: 1800,
		},
		{
			name:         "Mutual TLS default reneg-sec 3600",
			raw:          "remote vpn.example.com 443\n" + caBlock + mtlsBlocks,
			wantMode:     AuthModeMutualTLS,
			wantRenegSec: 3600,
		},
		{
			name:         "AD auth-user-pass default reneg-sec 3600",
			raw:          "remote vpn.example.com 443\nauth-user-pass\n" + caBlock,
			wantMode:     AuthModeUserPass,
			wantRenegSec: 3600,
		},
		{
			name:         "Combined Mutual TLS + SAML default reneg-sec 0",
			raw:          "remote vpn.example.com 443\nauth-federate\n" + caBlock + mtlsBlocks,
			wantMode:     AuthModeMutualSAML,
			wantRenegSec: 0,
		},
		{
			name:         "Combined Mutual TLS + AD default reneg-sec 3600",
			raw:          "remote vpn.example.com 443\nauth-user-pass\n" + caBlock + mtlsBlocks,
			wantMode:     AuthModeMutualUser,
			wantRenegSec: 3600,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseConfig(tc.raw)
			if err != nil {
				t.Fatalf("ParseConfig failed: %v", err)
			}
			if got := cfg.EffectiveAuthMode(); got != tc.wantMode {
				t.Errorf("EffectiveAuthMode() = %q, want %q", got, tc.wantMode)
			}
			if cfg.RenegSec != tc.wantRenegSec {
				t.Errorf("RenegSec = %d, want %d", cfg.RenegSec, tc.wantRenegSec)
			}
		})
	}
}

func TestParseConfig_ProtosAndRemotesAndOptions(t *testing.T) {
	caBlock := "<ca>\n" + testDummyCAPEM + "</ca>\n"

	protoCases := []struct {
		rawProto  string
		wantProto Proto
		wantTCP   bool
		wantNet   string
		wantIPNet string
	}{
		{"udp", ProtoUDP, false, "udp", "ip"},
		{"udp4", ProtoUDP4, false, "udp4", "ip4"},
		{"udp6", ProtoUDP6, false, "udp6", "ip6"},
		{"tcp", ProtoTCP, true, "tcp", "ip"},
		{"tcp-client", ProtoTCP, true, "tcp", "ip"},
		{"tcp4", ProtoTCP4, true, "tcp4", "ip4"},
		{"tcp4-client", ProtoTCP4, true, "tcp4", "ip4"},
		{"tcp6", ProtoTCP6, true, "tcp6", "ip6"},
		{"tcp6-client", ProtoTCP6, true, "tcp6", "ip6"},
	}

	for _, pc := range protoCases {
		t.Run("proto_"+pc.rawProto, func(t *testing.T) {
			raw := fmt.Sprintf("proto %s\nremote vpn.example.com 443\nauth-federate\n%s", pc.rawProto, caBlock)
			cfg, err := ParseConfig(raw)
			if err != nil {
				t.Fatalf("ParseConfig(%s) failed: %v", pc.rawProto, err)
			}
			if cfg.Proto != pc.wantProto {
				t.Errorf("Proto = %q, want %q", cfg.Proto, pc.wantProto)
			}
			if cfg.Proto.IsTCP() != pc.wantTCP || cfg.Proto.IsUDP() == pc.wantTCP {
				t.Errorf("IsTCP=%v IsUDP=%v, want IsTCP=%v", cfg.Proto.IsTCP(), cfg.Proto.IsUDP(), pc.wantTCP)
			}
			if cfg.Proto.Network() != pc.wantNet {
				t.Errorf("Network() = %q, want %q", cfg.Proto.Network(), pc.wantNet)
			}
			if cfg.Proto.IPNetwork() != pc.wantIPNet {
				t.Errorf("IPNetwork() = %q, want %q", cfg.Proto.IPNetwork(), pc.wantIPNet)
			}
			if cfg.Remotes[0].Proto != pc.wantProto {
				t.Errorf("Remotes[0].Proto = %q, want %q", cfg.Remotes[0].Proto, pc.wantProto)
			}
		})
	}

	t.Run("multiple_remotes_and_options", func(t *testing.T) {
		raw := `
port 443
proto udp4
remote vpn1.example.com
remote vpn2.example.com 1194
remote vpn3.example.com 8443 tcp-client
remote-random
data-ciphers CHACHA20-POLY1305:AES-128-GCM:AES-256-CBC:AES-128-GCM
cipher AES-256-GCM
keepalive 15 60
tun-mtu 1400
mssfix 1360
topology p2p
explicit-exit-notify 2
comp-lzo no
compress stub-v2
auth-user-pass
` + caBlock

		cfg, err := ParseConfig(raw)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		wantRemotes := []Remote{
			{Host: "vpn1.example.com", Port: 443, Proto: ProtoUDP4},
			{Host: "vpn2.example.com", Port: 1194, Proto: ProtoUDP4},
			{Host: "vpn3.example.com", Port: 8443, Proto: ProtoTCP},
		}
		if !reflect.DeepEqual(cfg.Remotes, wantRemotes) {
			t.Errorf("Remotes = %+v, want %+v", cfg.Remotes, wantRemotes)
		}
		if !cfg.RemoteRandom {
			t.Error("RemoteRandom = false, want true")
		}
		wantCiphers := []string{"CHACHA20-POLY1305", "AES-128-GCM", "AES-256-GCM"}
		if got := cfg.AllowedCiphers(); !reflect.DeepEqual(got, wantCiphers) {
			t.Errorf("AllowedCiphers() = %v, want %v", got, wantCiphers)
		}
		if cfg.Ping != 15 || cfg.PingRestart != 60 {
			t.Errorf("Ping=%d PingRestart=%d, want 15/60", cfg.Ping, cfg.PingRestart)
		}
		if cfg.TunMTU != 1400 {
			t.Errorf("TunMTU = %d, want 1400", cfg.TunMTU)
		}
		if cfg.MSSFix != 1360 {
			t.Errorf("MSSFix = %d, want 1360", cfg.MSSFix)
		}
		if cfg.Topology != "p2p" {
			t.Errorf("Topology = %q, want p2p", cfg.Topology)
		}
		if cfg.ExplicitExit != 2 {
			t.Errorf("ExplicitExit = %d, want 2", cfg.ExplicitExit)
		}
	})

	t.Run("verify_x509_name_variants", func(t *testing.T) {
		vCases := []struct {
			directive string
			wantName  string
			wantMode  X509VerifyMode
		}{
			{
				directive: `verify-x509-name "C=US, O=Acme Corp, CN=vpn.example.com"`,
				wantName:  "C=US, O=Acme Corp, CN=vpn.example.com",
				wantMode:  X509VerifySubject,
			},
			{
				directive: `verify-x509-name 'C=US, O=Acme "Quoted" Inc, CN=vpn.example.com' subject # trailing comment`,
				wantName:  `C=US, O=Acme "Quoted" Inc, CN=vpn.example.com`,
				wantMode:  X509VerifySubject,
			},
			{
				directive: `verify-x509-name "vpn.example.com" name ; semicolon comment`,
				wantName:  "vpn.example.com",
				wantMode:  X509VerifyName,
			},
			{
				directive: `verify-x509-name cvpn-endpoint- name-prefix`,
				wantName:  "cvpn-endpoint-",
				wantMode:  X509VerifyNamePrefix,
			},
			{
				directive: `verify-x509-name "C=US, O=Acme \"Escaped\", CN=srv" subject`,
				wantName:  `C=US, O=Acme "Escaped", CN=srv`,
				wantMode:  X509VerifySubject,
			},
		}
		for _, vc := range vCases {
			raw := "remote vpn.example.com 443\nauth-federate\n" + vc.directive + "\n" + caBlock
			cfg, err := ParseConfig(raw)
			if err != nil {
				t.Fatalf("ParseConfig(%s) failed: %v", vc.directive, err)
			}
			if cfg.VerifyX509 == nil {
				t.Fatalf("VerifyX509 is nil for %s", vc.directive)
			}
			if cfg.VerifyX509.Name != vc.wantName || cfg.VerifyX509.Mode != vc.wantMode {
				t.Errorf("VerifyX509 = %+v, want {Name:%q Mode:%q}", *cfg.VerifyX509, vc.wantName, vc.wantMode)
			}
		}
	})

	t.Run("mssfix_bare_and_zero_and_default_ciphers", func(t *testing.T) {
		raw := "remote vpn.example.com 443\nauth-federate\nmssfix 0\n" + caBlock
		cfg, err := ParseConfig(raw)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		if cfg.MSSFix != 0 {
			t.Errorf("MSSFix = %d, want 0", cfg.MSSFix)
		}
		wantDefaults := []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"}
		if got := cfg.AllowedCiphers(); !reflect.DeepEqual(got, wantDefaults) {
			t.Errorf("default AllowedCiphers() = %v, want %v", got, wantDefaults)
		}

		rawBare := "remote vpn.example.com 443\nauth-federate\nmssfix 0\nmssfix\n" + caBlock
		cfg2, err := ParseConfig(rawBare)
		if err != nil {
			t.Fatalf("ParseConfig(bare mssfix) failed: %v", err)
		}
		if cfg2.MSSFix != 1450 {
			t.Errorf("bare mssfix = %d, want 1450", cfg2.MSSFix)
		}
	})
}

func TestInlineExternalFiles(t *testing.T) {
	dir := t.TempDir()
	certsDir := filepath.Join(dir, "certs")
	if err := os.MkdirAll(certsDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), []byte(testDummyCAPEM), 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	if err := os.WriteFile(filepath.Join(certsDir, "client.crt"), []byte(testDummyCertPEM), 0o600); err != nil {
		t.Fatalf("write client.crt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(certsDir, "client.key"), []byte(testDummyKeyPEM), 0o600); err != nil {
		t.Fatalf("write client.key: %v", err)
	}

	raw := `
# Profile referencing external files
client
dev tun
proto udp
remote vpn.example.com 443
ca ca.pem
cert certs/client.crt
key "certs/client.key"
`
	inlined, err := InlineExternalFiles(raw, dir)
	if err != nil {
		t.Fatalf("InlineExternalFiles failed: %v", err)
	}
	if !strings.Contains(inlined, "<ca>") || !strings.Contains(inlined, "<cert>") || !strings.Contains(inlined, "<key>") {
		t.Fatalf("expected inlined PEM blocks, got:\n%s", inlined)
	}

	cfg, err := ParseConfig(inlined)
	if err != nil {
		t.Fatalf("ParseConfig on inlined profile failed: %v", err)
	}
	if cfg.EffectiveAuthMode() != AuthModeMutualTLS {
		t.Errorf("EffectiveAuthMode() = %q, want %q", cfg.EffectiveAuthMode(), AuthModeMutualTLS)
	}
	if string(cfg.CAPEM) != testDummyCAPEM {
		t.Errorf("CAPEM mismatch: %q", string(cfg.CAPEM))
	}
	if string(cfg.CertPEM) != testDummyCertPEM {
		t.Errorf("CertPEM mismatch: %q", string(cfg.CertPEM))
	}
	if string(cfg.KeyPEM) != testDummyKeyPEM {
		t.Errorf("KeyPEM mismatch: %q", string(cfg.KeyPEM))
	}

	// Missing external file must fail.
	if _, err := InlineExternalFiles("ca nonexistent.pem\n", dir); err == nil {
		t.Error("InlineExternalFiles expected error for missing file, got nil")
	}
}

func TestParseConfig_SecurityAndErrors(t *testing.T) {
	baseValid := "remote vpn.example.com 443\nauth-federate\n<ca>\n" + testDummyCAPEM + "</ca>\n"

	tests := []struct {
		name    string
		raw     string
		wantSub string
	}{
		{"forbidden up", "up /tmp/evil.sh\n" + baseValid, "disallowed"},
		{"forbidden down", "down /tmp/evil.sh\n" + baseValid, "disallowed"},
		{"forbidden route-up", "route-up /tmp/evil.sh\n" + baseValid, "disallowed"},
		{"forbidden route-pre-down", "route-pre-down /tmp/evil.sh\n" + baseValid, "disallowed"},
		{"forbidden plugin", "plugin /tmp/evil.so\n" + baseValid, "disallowed"},
		{"forbidden tls-verify", "tls-verify /tmp/evil.sh\n" + baseValid, "disallowed"},
		{"reject tls-auth directive", "tls-auth ta.key 1\n" + baseValid, "tls-auth"},
		{"reject tls-crypt directive", "tls-crypt tc.key\n" + baseValid, "tls-crypt"},
		{"reject inline tls-auth", "<tls-auth>\nfoo\n</tls-auth>\n" + baseValid, "tls-auth"},
		{"reject inline tls-crypt", "<tls-crypt>\nfoo\n</tls-crypt>\n" + baseValid, "tls-crypt"},
		{"reject dev tap", "dev tap\n" + baseValid, "TAP"},
		{"reject dev tap0", "dev tap0\n" + baseValid, "TAP"},
		{"reject dev-type tap", "dev-type tap\n" + baseValid, "TAP"},
		{"reject comp-lzo yes", "comp-lzo yes\n" + baseValid, "compression"},
		{"reject compress lz4", "compress lz4-v2\n" + baseValid, "compression"},
		{"missing ca", "remote vpn.example.com 443\nauth-federate\n", "<ca>"},
		{"cert without key", "remote vpn.example.com 443\n<ca>\n" + testDummyCAPEM + "</ca>\n<cert>\n" + testDummyCertPEM + "</cert>\n", "both <cert> and <key>"},
		{"key without cert", "remote vpn.example.com 443\n<ca>\n" + testDummyCAPEM + "</ca>\n<key>\n" + testDummyKeyPEM + "</key>\n", "both <cert> and <key>"},
		{"no auth method", "remote vpn.example.com 443\n<ca>\n" + testDummyCAPEM + "</ca>\n", "no authentication method"},
		{"unsupported cipher CBC", "cipher AES-256-CBC\n" + baseValid, "unsupported cipher"},
		{"external ca file", "remote vpn.example.com 443\nauth-federate\nca ca.pem\n", "inlined"},
		{"external cert file", "cert client.crt\n" + baseValid, "inlined"},
		{"external key file", "key client.key\n" + baseValid, "inlined"},
		{"unterminated inline ca", "remote vpn.example.com 443\nauth-federate\n<ca>\n" + testDummyCAPEM, "unterminated"},
		{"unsupported inline block", "<secret>\nabc\n</secret>\n" + baseValid, "unsupported inline block"},
		{"no remote", "auth-federate\n<ca>\n" + testDummyCAPEM + "</ca>\n", "no remote"},
		{"unterminated quote", "verify-x509-name \"unclosed\n" + baseValid, "unterminated quote"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConfig(tc.raw)
			if err == nil {
				t.Fatalf("ParseConfig succeeded, expected error containing %q", tc.wantSub)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantSub)) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}

// ============================================================================
// 2. Transport (transport.go)
// ============================================================================

type fakeResolver struct {
	mu      sync.Mutex
	calls   []resolverCall
	results []netip.Addr
	err     error
}

type resolverCall struct {
	network string
	host    string
}

func (f *fakeResolver) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, resolverCall{network: network, host: host})
	if f.err != nil {
		return nil, f.err
	}
	out := make([]netip.Addr, len(f.results))
	copy(out, f.results)
	return out, nil
}

func TestResolveRemote(t *testing.T) {
	ctx := context.Background()

	t.Run("IPv4_literal_no_random_prefix", func(t *testing.T) {
		res := &fakeResolver{err: errors.New("resolver must not be called for IP literal")}
		ep, err := ResolveRemote(ctx, Remote{Host: "198.51.100.10", Port: 443, Proto: ProtoUDP}, true, res)
		if err != nil {
			t.Fatalf("ResolveRemote failed: %v", err)
		}
		if len(res.calls) != 0 {
			t.Errorf("resolver called %d times, want 0", len(res.calls))
		}
		if ep.Hostname != "198.51.100.10" || ep.QueryHost != "198.51.100.10" {
			t.Errorf("Hostname=%q QueryHost=%q, want 198.51.100.10", ep.Hostname, ep.QueryHost)
		}
		if ep.AddrPort != netip.MustParseAddrPort("198.51.100.10:443") {
			t.Errorf("AddrPort = %v, want 198.51.100.10:443", ep.AddrPort)
		}
	})

	t.Run("IPv6_literal_no_random_prefix", func(t *testing.T) {
		res := &fakeResolver{err: errors.New("resolver must not be called for IP literal")}
		ep, err := ResolveRemote(ctx, Remote{Host: "2001:db8::1", Port: 443, Proto: ProtoTCP6}, true, res)
		if err != nil {
			t.Fatalf("ResolveRemote failed: %v", err)
		}
		if len(res.calls) != 0 {
			t.Errorf("resolver called %d times, want 0", len(res.calls))
		}
		if ep.QueryHost != "2001:db8::1" || ep.AddrPort != netip.MustParseAddrPort("[2001:db8::1]:443") {
			t.Errorf("unexpected endpoint: %+v", ep)
		}
	})

	t.Run("DNS_with_remote_random_hostname", func(t *testing.T) {
		res := &fakeResolver{results: []netip.Addr{netip.MustParseAddr("198.51.100.20")}}
		r := Remote{Host: "cvpn.example.amazonaws.com", Port: 443, Proto: ProtoUDP}

		ep1, err := ResolveRemote(ctx, r, true, res)
		if err != nil {
			t.Fatalf("ResolveRemote(1) failed: %v", err)
		}
		ep2, err := ResolveRemote(ctx, r, true, res)
		if err != nil {
			t.Fatalf("ResolveRemote(2) failed: %v", err)
		}

		for i, ep := range []ResolvedEndpoint{ep1, ep2} {
			if ep.Hostname != r.Host {
				t.Errorf("ep%d.Hostname = %q, want %q", i+1, ep.Hostname, r.Host)
			}
			suffix := "." + r.Host
			if !strings.HasSuffix(ep.QueryHost, suffix) {
				t.Fatalf("ep%d.QueryHost = %q, missing suffix %q", i+1, ep.QueryHost, suffix)
			}
			prefix := strings.TrimSuffix(ep.QueryHost, suffix)
			if len(prefix) != 24 {
				t.Errorf("ep%d prefix len = %d (%q), want 24 hex chars", i+1, len(prefix), prefix)
			}
			if _, err := hex.DecodeString(prefix); err != nil {
				t.Errorf("ep%d prefix %q is not valid hex: %v", i+1, prefix, err)
			}
		}
		if ep1.QueryHost == ep2.QueryHost {
			t.Errorf("expected two distinct random hostname prefixes, both got %q", ep1.QueryHost)
		}
		if len(res.calls) != 2 || res.calls[0].host != ep1.QueryHost || res.calls[0].network != "ip" {
			t.Errorf("unexpected resolver calls: %+v", res.calls)
		}
	})

	t.Run("IPv4_preference_for_generic_udp_and_tcp", func(t *testing.T) {
		for _, proto := range []Proto{ProtoUDP, ProtoTCP} {
			res := &fakeResolver{
				results: []netip.Addr{
					netip.MustParseAddr("2001:db8::99"),
					netip.MustParseAddr("198.51.100.42"),
				},
			}
			ep, err := ResolveRemote(ctx, Remote{Host: "dual.example.com", Port: 443, Proto: proto}, false, res)
			if err != nil {
				t.Fatalf("ResolveRemote(%s) failed: %v", proto, err)
			}
			if ep.AddrPort.Addr() != netip.MustParseAddr("198.51.100.42") {
				t.Errorf("proto=%s chose %v, want IPv4 198.51.100.42", proto, ep.AddrPort.Addr())
			}
		}

		// Falls back to IPv6 when only IPv6 is returned.
		resV6Only := &fakeResolver{results: []netip.Addr{netip.MustParseAddr("2001:db8::77")}}
		ep, err := ResolveRemote(ctx, Remote{Host: "v6only.example.com", Port: 443, Proto: ProtoUDP}, false, resV6Only)
		if err != nil {
			t.Fatalf("ResolveRemote(v6only) failed: %v", err)
		}
		if ep.AddrPort.Addr() != netip.MustParseAddr("2001:db8::77") {
			t.Errorf("chose %v, want 2001:db8::77", ep.AddrPort.Addr())
		}
	})

	t.Run("forced_udp6_and_tcp6", func(t *testing.T) {
		for _, proto := range []Proto{ProtoUDP6, ProtoTCP6} {
			res := &fakeResolver{results: []netip.Addr{netip.MustParseAddr("2001:db8::5")}}
			ep, err := ResolveRemote(ctx, Remote{Host: "v6.example.com", Port: 443, Proto: proto}, false, res)
			if err != nil {
				t.Fatalf("ResolveRemote(%s) failed: %v", proto, err)
			}
			if len(res.calls) != 1 || res.calls[0].network != "ip6" {
				t.Errorf("proto=%s resolver network = %+v, want ip6", proto, res.calls)
			}
			if ep.AddrPort != netip.MustParseAddrPort("[2001:db8::5]:443") {
				t.Errorf("AddrPort = %v, want [2001:db8::5]:443", ep.AddrPort)
			}
		}
	})

	t.Run("proto_IP_mismatch_errors", func(t *testing.T) {
		mismatches := []Remote{
			{Host: "2001:db8::1", Port: 443, Proto: ProtoUDP4},
			{Host: "2001:db8::1", Port: 443, Proto: ProtoTCP4},
			{Host: "198.51.100.1", Port: 443, Proto: ProtoUDP6},
			{Host: "198.51.100.1", Port: 443, Proto: ProtoTCP6},
		}
		for _, r := range mismatches {
			if _, err := ResolveRemote(ctx, r, false, &fakeResolver{}); err == nil {
				t.Errorf("expected mismatch error for %+v, got nil", r)
			}
		}
	})

	t.Run("resolver_errors_and_empty", func(t *testing.T) {
		if _, err := ResolveRemote(ctx, Remote{Host: "fail.example.com"}, false, &fakeResolver{err: errors.New("nxdomain")}); err == nil {
			t.Error("expected resolver error, got nil")
		}
		if _, err := ResolveRemote(ctx, Remote{Host: "empty.example.com"}, false, &fakeResolver{}); err == nil {
			t.Error("expected empty-address error, got nil")
		}
	})
}

func TestSelectRemotes(t *testing.T) {
	cfg := &Config{
		Remotes: []Remote{
			{Host: "a.example.com", Port: 443},
			{Host: "b.example.com", Port: 443},
			{Host: "c.example.com", Port: 443},
		},
	}

	got := SelectRemotes(cfg)
	if !reflect.DeepEqual(got, cfg.Remotes) {
		t.Fatalf("SelectRemotes(ordered) = %+v, want %+v", got, cfg.Remotes)
	}
	got[0].Host = "mutated"
	if cfg.Remotes[0].Host != "a.example.com" {
		t.Error("SelectRemotes did not return an independent copy")
	}

	cfg.RemoteRandom = true
	shuffled := SelectRemotes(cfg)
	if len(shuffled) != len(cfg.Remotes) {
		t.Fatalf("len(shuffled) = %d, want %d", len(shuffled), len(cfg.Remotes))
	}
	seen := make(map[string]bool)
	for _, r := range shuffled {
		seen[r.Host] = true
	}
	for _, r := range cfg.Remotes {
		if !seen[r.Host] {
			t.Errorf("shuffled remotes missing %q", r.Host)
		}
	}
}

func TestTCPTransport_Framing(t *testing.T) {
	ep := netip.MustParseAddrPort("127.0.0.1:443")

	t.Run("2byte_big_endian_wire_format_and_roundtrip", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		tr1 := NewTCPTransport(c1, ep, ProtoTCP)
		if tr1.RemoteAddr() != ep || tr1.Proto() != ProtoTCP {
			t.Errorf("metadata mismatch: addr=%v proto=%v", tr1.RemoteAddr(), tr1.Proto())
		}

		payload := []byte("hello-openvpn-tcp-frame")
		errCh := make(chan error, 1)
		go func() {
			errCh <- tr1.WritePacket(payload)
		}()

		rawWire := make([]byte, 2+len(payload))
		if _, err := io.ReadFull(c2, rawWire); err != nil {
			t.Fatalf("read raw wire: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("WritePacket failed: %v", err)
		}

		gotLen := binary.BigEndian.Uint16(rawWire[:2])
		if int(gotLen) != len(payload) {
			t.Errorf("wire length prefix = %d, want %d", gotLen, len(payload))
		}
		if !bytes.Equal(rawWire[2:], payload) {
			t.Errorf("wire payload = %q, want %q", rawWire[2:], payload)
		}
	})

	t.Run("back_to_back_packets", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		writer := NewTCPTransport(c1, ep, ProtoTCP)
		reader := NewTCPTransport(c2, ep, ProtoTCP)

		packets := [][]byte{
			[]byte("packet-1"),
			bytes.Repeat([]byte{0xAB}, 1500),
			{0x01},
			[]byte("final-packet-4"),
		}

		errCh := make(chan error, 1)
		go func() {
			for _, p := range packets {
				if err := writer.WritePacket(p); err != nil {
					errCh <- err
					return
				}
			}
			errCh <- nil
		}()

		buf := make([]byte, 4096)
		for i, want := range packets {
			n, err := reader.ReadPacket(buf)
			if err != nil {
				t.Fatalf("ReadPacket[%d] failed: %v", i, err)
			}
			if !bytes.Equal(buf[:n], want) {
				t.Errorf("packet[%d] mismatch: len %d vs %d", i, n, len(want))
			}
		}
		if err := <-errCh; err != nil {
			t.Fatalf("writer failed: %v", err)
		}
	})

	t.Run("zero_length_errors", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		tr := NewTCPTransport(c2, ep, ProtoTCP)
		if err := tr.WritePacket(nil); err == nil {
			t.Error("WritePacket(nil) expected error, got nil")
		}
		if err := tr.WritePacket([]byte{}); err == nil {
			t.Error("WritePacket(empty) expected error, got nil")
		}
		if err := tr.WritePacket(make([]byte, 0x10000)); err == nil {
			t.Error("WritePacket(65536) expected error, got nil")
		}

		go func() {
			_, _ = c1.Write([]byte{0x00, 0x00})
		}()
		buf := make([]byte, 64)
		if _, err := tr.ReadPacket(buf); err == nil {
			t.Error("ReadPacket on zero-length frame expected error, got nil")
		}
	})

	t.Run("oversized_packet_drains_and_preserves_alignment", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		writer := NewTCPTransport(c1, ep, ProtoTCP)
		reader := NewTCPTransport(c2, ep, ProtoTCP)

		oversized := bytes.Repeat([]byte{0xEE}, 120)
		followUp := []byte("aligned-next")

		errCh := make(chan error, 1)
		go func() {
			if err := writer.WritePacket(oversized); err != nil {
				errCh <- err
				return
			}
			errCh <- writer.WritePacket(followUp)
		}()

		smallBuf := make([]byte, 32)
		if _, err := reader.ReadPacket(smallBuf); err == nil {
			t.Fatal("expected oversized packet error, got nil")
		}

		n, err := reader.ReadPacket(smallBuf)
		if err != nil {
			t.Fatalf("follow-up ReadPacket failed after drain: %v", err)
		}
		if !bytes.Equal(smallBuf[:n], followUp) {
			t.Errorf("follow-up packet = %q, want %q", smallBuf[:n], followUp)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("writer failed: %v", err)
		}
	})
}

// ============================================================================
// 3. Wire Framing (packet.go)
// ============================================================================

func TestPeekHeader(t *testing.T) {
	if op, kid, ok := PeekHeader(nil); ok || op != 0 || kid != 0 {
		t.Errorf("PeekHeader(nil) = (%d, %d, %v), want (0, 0, false)", op, kid, ok)
	}
	if op, kid, ok := PeekHeader([]byte{}); ok || op != 0 || kid != 0 {
		t.Errorf("PeekHeader(empty) = (%d, %d, %v), want (0, 0, false)", op, kid, ok)
	}

	cases := []struct {
		opcode uint8
		keyID  uint8
	}{
		{0, 0},
		{OpcodeControlHardResetClientV2, 0},
		{OpcodeControlV1, 3},
		{OpcodeAckV1, 7},
		{OpcodeDataV1, 1},
		{OpcodeDataV2, 6},
		{31, 7},
	}
	for _, tc := range cases {
		raw := []byte{(tc.opcode << 3) | tc.keyID, 0xFF}
		op, kid, ok := PeekHeader(raw)
		if !ok || op != tc.opcode || kid != tc.keyID {
			t.Errorf("PeekHeader(0x%02x) = (%d, %d, %v), want (%d, %d, true)", raw[0], op, kid, ok, tc.opcode, tc.keyID)
		}
	}
}

func TestNewSessionID(t *testing.T) {
	var zero SessionID
	if !zero.IsZero() {
		t.Error("zero SessionID reported IsZero() == false")
	}
	s1, err := NewSessionID()
	if err != nil {
		t.Fatalf("NewSessionID(1) failed: %v", err)
	}
	s2, err := NewSessionID()
	if err != nil {
		t.Fatalf("NewSessionID(2) failed: %v", err)
	}
	if s1.IsZero() || s2.IsZero() {
		t.Error("NewSessionID returned zero SessionID")
	}
	if s1 == s2 {
		t.Error("two consecutive NewSessionID calls returned identical IDs")
	}
}

func TestControlPacket_RoundTrip(t *testing.T) {
	localSID := SessionID{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	remoteSID := SessionID{0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18}

	tests := []struct {
		name    string
		pkt     ControlPacket
		wantLen int
	}{
		{
			name: "HARD_RESET_CLIENT_V2",
			pkt: ControlPacket{
				Opcode:          OpcodeControlHardResetClientV2,
				KeyID:           0,
				SessionID:       localSID,
				MessagePacketID: 0,
			},
			wantLen: 1 + 8 + 1 + 4,
		},
		{
			name: "P_CONTROL_V1_with_multiple_piggybacked_ACKs",
			pkt: ControlPacket{
				Opcode:          OpcodeControlV1,
				KeyID:           2,
				SessionID:       localSID,
				AckPacketIDs:    []uint32{0, 1, 42},
				RemoteSessionID: remoteSID,
				MessagePacketID: 7,
				Payload:         []byte("tls-handshake-record-bytes"),
			},
			wantLen: 1 + 8 + 1 + 3*4 + 8 + 4 + len("tls-handshake-record-bytes"),
		},
		{
			name: "P_ACK_V1",
			pkt: ControlPacket{
				Opcode:          OpcodeAckV1,
				KeyID:           4,
				SessionID:       localSID,
				AckPacketIDs:    []uint32{10, 11},
				RemoteSessionID: remoteSID,
			},
			wantLen: 1 + 8 + 1 + 2*4 + 8,
		},
		{
			name: "SOFT_RESET_V1",
			pkt: ControlPacket{
				Opcode:          OpcodeControlSoftResetV1,
				KeyID:           5,
				SessionID:       localSID,
				AckPacketIDs:    []uint32{0},
				RemoteSessionID: remoteSID,
				MessagePacketID: 0,
			},
			wantLen: 1 + 8 + 1 + 4 + 8 + 4,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := tc.pkt.Marshal()
			if err != nil {
				t.Fatalf("Marshal failed: %v", err)
			}
			if len(wire) != tc.wantLen {
				t.Fatalf("len(wire) = %d, want %d", len(wire), tc.wantLen)
			}
			op, kid, ok := PeekHeader(wire)
			if !ok || op != tc.pkt.Opcode || kid != tc.pkt.KeyID {
				t.Errorf("PeekHeader = (%d, %d, %v), want (%d, %d, true)", op, kid, ok, tc.pkt.Opcode, tc.pkt.KeyID)
			}

			parsed, err := ParseControlPacket(wire)
			if err != nil {
				t.Fatalf("ParseControlPacket failed: %v", err)
			}
			if !reflect.DeepEqual(*parsed, tc.pkt) {
				t.Errorf("round-trip mismatch:\ngot:  %+v\nwant: %+v", *parsed, tc.pkt)
			}
		})
	}
}

func TestControlPacket_InvalidAndTruncated(t *testing.T) {
	sid := SessionID{1, 2, 3, 4, 5, 6, 7, 8}

	// Marshal validation errors.
	marshalBad := []struct {
		name string
		pkt  ControlPacket
	}{
		{"data_v1_opcode", ControlPacket{Opcode: OpcodeDataV1, SessionID: sid}},
		{"data_v2_opcode", ControlPacket{Opcode: OpcodeDataV2, SessionID: sid}},
		{"opcode_gt_31", ControlPacket{Opcode: 32, SessionID: sid}},
		{"key_id_gt_7", ControlPacket{Opcode: OpcodeControlV1, KeyID: 8, SessionID: sid}},
		{"too_many_acks", ControlPacket{Opcode: OpcodeAckV1, SessionID: sid, AckPacketIDs: make([]uint32, 256)}},
	}
	for _, tc := range marshalBad {
		t.Run("marshal_"+tc.name, func(t *testing.T) {
			if _, err := tc.pkt.Marshal(); err == nil {
				t.Errorf("Marshal(%s) succeeded, want error", tc.name)
			}
		})
	}

	// ParseControlPacket errors.
	parseBad := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"too_short_9B", make([]byte, 9)},
		{"data_v1_packet", append([]byte{OpcodeDataV1 << 3}, make([]byte, 20)...)},
		{"data_v2_packet", append([]byte{OpcodeDataV2 << 3}, make([]byte, 20)...)},
		{
			name: "truncated_ack_ids",
			raw:  []byte{OpcodeAckV1 << 3, 1, 2, 3, 4, 5, 6, 7, 8, 2, 0, 0, 0, 1},
		},
		{
			name: "truncated_remote_sid",
			raw:  []byte{OpcodeAckV1 << 3, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 0, 0, 1, 0xAA, 0xBB},
		},
		{
			name: "missing_message_packet_id",
			raw:  []byte{OpcodeControlV1 << 3, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x01, 0x02},
		},
	}
	for _, tc := range parseBad {
		t.Run("parse_"+tc.name, func(t *testing.T) {
			if _, err := ParseControlPacket(tc.raw); err == nil {
				t.Errorf("ParseControlPacket(%s) succeeded, want error", tc.name)
			}
		})
	}
}

// ============================================================================
// 4. Reliable Channel (reliable.go)
// ============================================================================

type capturedPacketSink struct {
	mu      sync.Mutex
	packets []*ControlPacket
}

func (s *capturedPacketSink) write(raw []byte) error {
	pkt, err := ParseControlPacket(raw)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.packets = append(s.packets, pkt)
	s.mu.Unlock()
	return nil
}

func (s *capturedPacketSink) snapshot() []*ControlPacket {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*ControlPacket, len(s.packets))
	copy(out, s.packets)
	return out
}

func (s *capturedPacketSink) countByOpcode(op uint8) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, p := range s.packets {
		if p.Opcode == op {
			n++
		}
	}
	return n
}

func (s *capturedPacketSink) ackCountFor(pktID uint32) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, p := range s.packets {
		for _, id := range p.AckPacketIDs {
			if id == pktID {
				n++
			}
		}
	}
	return n
}

func TestReliableChannel_OutOfOrderReassembly(t *testing.T) {
	localSID := SessionID{1, 1, 1, 1, 1, 1, 1, 1}
	remoteSID := SessionID{2, 2, 2, 2, 2, 2, 2, 2}
	foreignSID := SessionID{9, 9, 9, 9, 9, 9, 9, 9}
	sink := &capturedPacketSink{}

	rc := NewReliableChannel(ReliableOptions{
		KeyID:       0,
		LocalSID:    localSID,
		WritePacket: sink.write,
	})
	defer rc.Close()

	if err := rc.SendReset(OpcodeControlHardResetClientV2); err != nil {
		t.Fatalf("SendReset failed: %v", err)
	}

	// Deliver server packets completely out of order: 3, 1, 2, then 0 (server reset).
	incoming := []*ControlPacket{
		{Opcode: OpcodeControlV1, KeyID: 0, SessionID: remoteSID, MessagePacketID: 3, Payload: []byte("CCC")},
		{Opcode: OpcodeControlV1, KeyID: 0, SessionID: remoteSID, MessagePacketID: 1, Payload: []byte("AAA")},
		// Foreign session packet should be ignored safely.
		{Opcode: OpcodeControlV1, KeyID: 0, SessionID: foreignSID, MessagePacketID: 2, Payload: []byte("BAD")},
		{Opcode: OpcodeControlV1, KeyID: 0, SessionID: remoteSID, MessagePacketID: 2, Payload: []byte("BBB")},
		{
			Opcode:          OpcodeControlHardResetServerV2,
			KeyID:           0,
			SessionID:       remoteSID,
			AckPacketIDs:    []uint32{0},
			RemoteSessionID: localSID,
			MessagePacketID: 0,
		},
	}

	for _, pkt := range incoming {
		if err := rc.HandlePacket(pkt); err != nil {
			t.Fatalf("HandlePacket(id=%d) failed: %v", pkt.MessagePacketID, err)
		}
	}

	gotSID, err := rc.WaitReset(time.Second)
	if err != nil {
		t.Fatalf("WaitReset failed: %v", err)
	}
	if gotSID != remoteSID || rc.RemoteSessionID() != remoteSID {
		t.Errorf("RemoteSessionID = %v, want %v", gotSID, remoteSID)
	}

	buf := make([]byte, 9)
	if _, err := io.ReadFull(rc, buf); err != nil {
		t.Fatalf("ReadFull failed: %v", err)
	}
	if string(buf) != "AAABBBCCC" {
		t.Errorf("reassembled stream = %q, want %q", string(buf), "AAABBBCCC")
	}

	// Verify every incoming server packet ID (0..3) was ACKed.
	for id := uint32(0); id <= 3; id++ {
		if sink.ackCountFor(id) == 0 {
			t.Errorf("server packet ID %d was never ACKed", id)
		}
	}
}

func TestReliableChannel_DuplicatePackets(t *testing.T) {
	localSID := SessionID{3, 3, 3, 3, 3, 3, 3, 3}
	remoteSID := SessionID{4, 4, 4, 4, 4, 4, 4, 4}
	sink := &capturedPacketSink{}

	rc := NewReliableChannel(ReliableOptions{
		KeyID:       0,
		LocalSID:    localSID,
		RemoteSID:   remoteSID,
		WritePacket: sink.write,
	})
	defer rc.Close()

	// Deliver server reset (ID 0), then ID 1 twice, then ID 3 twice, then ID 2.
	pkts := []*ControlPacket{
		{Opcode: OpcodeControlHardResetServerV2, SessionID: remoteSID, MessagePacketID: 0},
		{Opcode: OpcodeControlV1, SessionID: remoteSID, MessagePacketID: 1, Payload: []byte("hello")},
		{Opcode: OpcodeControlV1, SessionID: remoteSID, MessagePacketID: 1, Payload: []byte("hello")}, // duplicate already-delivered
		{Opcode: OpcodeControlV1, SessionID: remoteSID, MessagePacketID: 3, Payload: []byte("!")},
		{Opcode: OpcodeControlV1, SessionID: remoteSID, MessagePacketID: 3, Payload: []byte("!")}, // duplicate buffered future
		{Opcode: OpcodeControlV1, SessionID: remoteSID, MessagePacketID: 2, Payload: []byte(" world")},
	}
	for _, p := range pkts {
		if err := rc.HandlePacket(p); err != nil {
			t.Fatalf("HandlePacket(id=%d) failed: %v", p.MessagePacketID, err)
		}
	}

	if got := sink.ackCountFor(1); got < 2 {
		t.Errorf("ACK count for duplicate packet ID 1 = %d, want >= 2", got)
	}
	if got := sink.ackCountFor(3); got < 2 {
		t.Errorf("ACK count for duplicate packet ID 3 = %d, want >= 2", got)
	}

	want := "hello world!"
	got := make([]byte, len(want))
	if _, err := io.ReadFull(rc, got); err != nil {
		t.Fatalf("ReadFull failed: %v", err)
	}
	if string(got) != want {
		t.Errorf("stream = %q, want %q", string(got), want)
	}

	// Ensure no duplicate trailing bytes were delivered.
	_ = rc.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	extra := make([]byte, 16)
	n, err := rc.Read(extra)
	if n != 0 || err == nil {
		t.Errorf("expected read timeout with 0 extra bytes, got n=%d err=%v data=%q", n, err, extra[:n])
	}
}

func TestReliableChannel_SendWindowAndLargePayload(t *testing.T) {
	localSID := SessionID{5, 5, 5, 5, 5, 5, 5, 5}
	remoteSID := SessionID{6, 6, 6, 6, 6, 6, 6, 6}
	sink := &capturedPacketSink{}

	rc := NewReliableChannel(ReliableOptions{
		KeyID:       0,
		LocalSID:    localSID,
		WritePacket: sink.write,
	})
	defer rc.Close()

	if err := rc.SendReset(OpcodeControlHardResetClientV2); err != nil {
		t.Fatalf("SendReset failed: %v", err)
	}
	// Server responds to reset and ACKs packet 0, freeing the full 8-packet send window.
	if err := rc.HandlePacket(&ControlPacket{
		Opcode:          OpcodeControlHardResetServerV2,
		KeyID:           0,
		SessionID:       remoteSID,
		AckPacketIDs:    []uint32{0},
		RemoteSessionID: localSID,
		MessagePacketID: 0,
	}); err != nil {
		t.Fatalf("HandlePacket(reset) failed: %v", err)
	}

	// Write a >12 KiB payload simulating a large SAML assertion (12,500 bytes -> 13 chunks).
	const payloadSize = 12500
	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte((i*31 + 7) & 0xFF)
	}

	n, err := rc.Write(payload)
	if err != nil || n != payloadSize {
		t.Fatalf("Write(%d) = (%d, %v), want (%d, nil)", payloadSize, n, err, payloadSize)
	}

	// Only MaxInFlightControl (8) chunks should be on the wire initially.
	if got := sink.countByOpcode(OpcodeControlV1); got != MaxInFlightControl {
		t.Fatalf("initial in-flight P_CONTROL_V1 count = %d, want %d", got, MaxInFlightControl)
	}
	if !rc.HasUnacked() {
		t.Error("HasUnacked() = false, want true")
	}

	// ACK packets 1..4 -> 4 pending chunks (9..12) must be promoted immediately.
	if err := rc.HandlePacket(&ControlPacket{
		Opcode:          OpcodeAckV1,
		KeyID:           0,
		SessionID:       remoteSID,
		AckPacketIDs:    []uint32{1, 2, 3, 4},
		RemoteSessionID: localSID,
	}); err != nil {
		t.Fatalf("HandlePacket(ACK 1..4) failed: %v", err)
	}
	if got := sink.countByOpcode(OpcodeControlV1); got != 12 {
		t.Fatalf("after ACK 1..4, P_CONTROL_V1 count = %d, want 12", got)
	}

	// ACK packets 5..8 -> final chunk (13) must be promoted.
	if err := rc.HandlePacket(&ControlPacket{
		Opcode:          OpcodeAckV1,
		KeyID:           0,
		SessionID:       remoteSID,
		AckPacketIDs:    []uint32{5, 6, 7, 8},
		RemoteSessionID: localSID,
	}); err != nil {
		t.Fatalf("HandlePacket(ACK 5..8) failed: %v", err)
	}
	if got := sink.countByOpcode(OpcodeControlV1); got != 13 {
		t.Fatalf("after ACK 5..8, P_CONTROL_V1 count = %d, want 13", got)
	}

	// ACK remaining packets 9..13 -> nothing left unacked.
	if err := rc.HandlePacket(&ControlPacket{
		Opcode:          OpcodeAckV1,
		KeyID:           0,
		SessionID:       remoteSID,
		AckPacketIDs:    []uint32{9, 10, 11, 12, 13},
		RemoteSessionID: localSID,
	}); err != nil {
		t.Fatalf("HandlePacket(ACK 9..13) failed: %v", err)
	}
	if rc.HasUnacked() {
		t.Error("HasUnacked() = true after all ACKs, want false")
	}

	// Verify chunk sizing (<= MaxControlPayload) and exact reassembly by packet ID.
	byID := make(map[uint32][]byte)
	for _, p := range sink.snapshot() {
		if p.Opcode != OpcodeControlV1 {
			continue
		}
		if len(p.Payload) > MaxControlPayload {
			t.Errorf("packet %d payload len %d > MaxControlPayload (%d)", p.MessagePacketID, len(p.Payload), MaxControlPayload)
		}
		byID[p.MessagePacketID] = p.Payload
	}
	var reassembled bytes.Buffer
	for id := uint32(1); id <= 13; id++ {
		chunk, ok := byID[id]
		if !ok {
			t.Fatalf("missing transmitted chunk packet ID %d", id)
		}
		reassembled.Write(chunk)
	}
	if !bytes.Equal(reassembled.Bytes(), payload) {
		t.Errorf("reassembled large payload mismatch (got %d bytes, want %d bytes)", reassembled.Len(), len(payload))
	}
}

func TestReliableChannel_TickBackoffAndMaxAttempts(t *testing.T) {
	localSID := SessionID{7, 7, 7, 7, 7, 7, 7, 7}
	sink := &capturedPacketSink{}

	rc := NewReliableChannel(ReliableOptions{
		KeyID:          0,
		LocalSID:       localSID,
		WritePacket:    sink.write,
		BaseRetransmit: 1 * time.Second,
		MaxRetransmit:  4 * time.Second,
		MaxAttempts:    4,
	})
	defer rc.Close()

	if err := rc.SendReset(OpcodeControlHardResetClientV2); err != nil {
		t.Fatalf("SendReset failed: %v", err)
	}
	if got := sink.countByOpcode(OpcodeControlHardResetClientV2); got != 1 {
		t.Fatalf("initial tx count = %d, want 1", got)
	}

	// Virtual clock anchored right after initial transmission.
	// Backoff schedule:
	//   tx #1 at t0 (retryIn=1s, attempts=1)
	//   tx #2 at t0+1s (retryIn->2s, attempts=2)
	//   tx #3 at t0+3s (retryIn->4s, attempts=3)
	//   tx #4 at t0+7s (retryIn->4s capped, attempts=4)
	//   fail  at t0+11s (attempts==4 >= MaxAttempts)
	t0 := time.Now()

	steps := []struct {
		offset  time.Duration
		wantTx  int
		wantErr bool
	}{
		{500 * time.Millisecond, 1, false},
		{1 * time.Second, 2, false},
		{2500 * time.Millisecond, 2, false},
		{3 * time.Second, 3, false},
		{6500 * time.Millisecond, 3, false},
		{7 * time.Second, 4, false},
		{10500 * time.Millisecond, 4, false},
		{11 * time.Second, 4, true},
	}

	for i, step := range steps {
		err := rc.Tick(t0.Add(step.offset))
		if step.wantErr {
			if err == nil {
				t.Fatalf("step %d (offset %v): expected max-attempt error, got nil", i, step.offset)
			}
			if !strings.Contains(err.Error(), "exceeded 4 retransmit attempts") {
				t.Errorf("step %d error = %q, want exceeded attempts message", i, err.Error())
			}
		} else if err != nil {
			t.Fatalf("step %d (offset %v): unexpected error: %v", i, step.offset, err)
		}
		if got := sink.countByOpcode(OpcodeControlHardResetClientV2); got != step.wantTx {
			t.Errorf("step %d (offset %v): tx count = %d, want %d", i, step.offset, got, step.wantTx)
		}
	}

	// Channel should be closed with the timeout error.
	if _, err := rc.Read(make([]byte, 8)); err == nil || !strings.Contains(err.Error(), "exceeded 4 retransmit attempts") {
		t.Errorf("Read after max-attempts failure returned %v, want max-attempts error", err)
	}
	if _, err := rc.WaitReset(100 * time.Millisecond); err == nil || !strings.Contains(err.Error(), "exceeded 4 retransmit attempts") {
		t.Errorf("WaitReset after max-attempts failure returned %v, want max-attempts error", err)
	}
}

// ============================================================================
// 5. TLS Verification (tls.go)
// ============================================================================

type testPKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  []byte
}

func newTestPKI(t *testing.T, cn string) *testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Test CA"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	return &testPKI{
		caCert: cert,
		caKey:  key,
		caPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

func (p *testPKI) issueLeaf(t *testing.T, serial int64, subj pkix.Name, ku x509.KeyUsage, ekus []x509.ExtKeyUsage) (der []byte, certPEM, keyPEM []byte, ecDER []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               subj,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              ku,
		ExtKeyUsage:           ekus,
		BasicConstraintsValid: true,
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	ecDER, err = x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})
	return der, certPEM, keyPEM, ecDER
}

func TestBuildTLSConfig_ServerVerificationAndX509Name(t *testing.T) {
	pki := newTestPKI(t, "Root VPN CA")
	untrustedPKI := newTestPKI(t, "Untrusted CA")

	serverSubj := pkix.Name{
		Country:            []string{"US"},
		Province:           []string{"WA"},
		Locality:           []string{"Seattle"},
		Organization:       []string{"Acme"},
		OrganizationalUnit: []string{"VPN"},
		CommonName:         "cvpn-endpoint-abc.prod.clientvpn.us-east-1.amazonaws.com",
	}
	serverDER, serverCertPEM, serverKeyPEM, _ := pki.issueLeaf(
		t, 10, serverSubj,
		x509.KeyUsageDigitalSignature,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	)
	serverParsed, err := x509.ParseCertificate(serverDER)
	if err != nil {
		t.Fatalf("parse server cert: %v", err)
	}

	clientOnlyDER, _, _, _ := pki.issueLeaf(
		t, 11, pkix.Name{CommonName: "client-only.example.com"},
		x509.KeyUsageDigitalSignature,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	)
	badKeyUsageDER, _, _, _ := pki.issueLeaf(
		t, 12, pkix.Name{CommonName: "bad-ku.example.com"},
		x509.KeyUsageCRLSign,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	)
	untrustedServerDER, _, _, _ := untrustedPKI.issueLeaf(
		t, 13, serverSubj,
		x509.KeyUsageDigitalSignature,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	)

	t.Run("invalid_CA_PEM_rejected", func(t *testing.T) {
		if _, err := BuildTLSConfig(&Config{CAPEM: []byte("not-a-pem")}, ""); err == nil {
			t.Error("BuildTLSConfig expected error for invalid CA PEM, got nil")
		}
	})

	t.Run("remote_cert_tls_server_and_CA_checks", func(t *testing.T) {
		tlsCfg, err := BuildTLSConfig(&Config{
			CAPEM:         pki.caPEM,
			RemoteCertTLS: "server",
		}, "")
		if err != nil {
			t.Fatalf("BuildTLSConfig failed: %v", err)
		}

		// Valid ServerAuth cert passes.
		if err := tlsCfg.VerifyPeerCertificate([][]byte{serverDER}, nil); err != nil {
			t.Errorf("valid ServerAuth cert rejected: %v", err)
		}
		// ClientAuth-only cert rejected by remote-cert-tls server.
		if err := tlsCfg.VerifyPeerCertificate([][]byte{clientOnlyDER}, nil); err == nil {
			t.Error("ClientAuth-only cert accepted despite remote-cert-tls server")
		}
		// Incompatible KeyUsage rejected by remote-cert-tls server.
		if err := tlsCfg.VerifyPeerCertificate([][]byte{badKeyUsageDER}, nil); err == nil {
			t.Error("ServerAuth cert with invalid KeyUsage accepted despite remote-cert-tls server")
		}
		// Untrusted CA cert rejected.
		if err := tlsCfg.VerifyPeerCertificate([][]byte{untrustedServerDER}, nil); err == nil {
			t.Error("cert signed by untrusted CA was accepted")
		}
		// Empty certificate chain rejected.
		if err := tlsCfg.VerifyPeerCertificate(nil, nil); err == nil {
			t.Error("empty cert chain was accepted")
		}
	})

	t.Run("verify_x509_name_modes", func(t *testing.T) {
		commaSubj := "C=US, ST=WA, L=Seattle, O=Acme, OU=VPN, CN=" + serverSubj.CommonName
		slashSubj := "/C=US/ST=WA/L=Seattle/O=Acme/OU=VPN/CN=" + serverSubj.CommonName
		rfc2253Subj := serverParsed.Subject.String()

		cases := []struct {
			name    string
			rule    *VerifyX509Name
			wantErr bool
		}{
			{"name_pass", &VerifyX509Name{Name: serverSubj.CommonName, Mode: X509VerifyName}, false},
			{"name_fail", &VerifyX509Name{Name: "other.example.com", Mode: X509VerifyName}, true},
			{"name_prefix_pass", &VerifyX509Name{Name: "cvpn-endpoint-abc.", Mode: X509VerifyNamePrefix}, false},
			{"name_prefix_fail", &VerifyX509Name{Name: "cvpn-endpoint-xyz.", Mode: X509VerifyNamePrefix}, true},
			{"subject_comma_pass", &VerifyX509Name{Name: commaSubj, Mode: X509VerifySubject}, false},
			{"subject_slash_pass", &VerifyX509Name{Name: slashSubj, Mode: X509VerifySubject}, false},
			{"subject_rfc2253_pass", &VerifyX509Name{Name: rfc2253Subj, Mode: X509VerifySubject}, false},
			{"subject_fail", &VerifyX509Name{Name: "C=US, O=WrongOrg, CN=wrong", Mode: X509VerifySubject}, true},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tlsCfg, err := BuildTLSConfig(&Config{
					CAPEM:         pki.caPEM,
					RemoteCertTLS: "server",
					VerifyX509:    tc.rule,
				}, "")
				if err != nil {
					t.Fatalf("BuildTLSConfig failed: %v", err)
				}
				err = tlsCfg.VerifyPeerCertificate([][]byte{serverDER}, nil)
				if tc.wantErr && err == nil {
					t.Errorf("expected verification error for rule %+v, got nil", *tc.rule)
				}
				if !tc.wantErr && err != nil {
					t.Errorf("unexpected verification error for rule %+v: %v", *tc.rule, err)
				}
			})
		}
	})

	t.Run("client_mTLS_unencrypted_and_encrypted_keys", func(t *testing.T) {
		_, clientCertPEM, clientKeyPEM, clientECDER := pki.issueLeaf(
			t, 20, pkix.Name{CommonName: "alice@example.com"},
			x509.KeyUsageDigitalSignature,
			[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		)

		// Unencrypted mTLS key loads cleanly.
		tlsCfg, err := BuildTLSConfig(&Config{
			CAPEM:   pki.caPEM,
			CertPEM: clientCertPEM,
			KeyPEM:  clientKeyPEM,
		}, "")
		if err != nil {
			t.Fatalf("BuildTLSConfig(unencrypted mTLS) failed: %v", err)
		}
		if len(tlsCfg.Certificates) != 1 {
			t.Fatalf("len(Certificates) = %d, want 1", len(tlsCfg.Certificates))
		}

		// Legacy RFC 1423 encrypted PEM private key.
		const passphrase = "super-secret-key-passphrase"
		//nolint:staticcheck // Intentionally testing RFC 1423 legacy encrypted PEM support in tls.go.
		encBlock, err := x509.EncryptPEMBlock(rand.Reader, "EC PRIVATE KEY", clientECDER, []byte(passphrase), x509.PEMCipherAES256)
		if err != nil {
			t.Fatalf("EncryptPEMBlock failed: %v", err)
		}
		encKeyPEM := pem.EncodeToMemory(encBlock)

		// Without passphrase -> ErrKeyPassphraseRequired.
		_, err = BuildTLSConfig(&Config{
			CAPEM:   pki.caPEM,
			CertPEM: clientCertPEM,
			KeyPEM:  encKeyPEM,
		}, "")
		if !errors.Is(err, ErrKeyPassphraseRequired) {
			t.Errorf("encrypted key without passphrase: err = %v, want ErrKeyPassphraseRequired", err)
		}

		// Wrong passphrase -> decryption error (not ErrKeyPassphraseRequired).
		_, err = BuildTLSConfig(&Config{
			CAPEM:   pki.caPEM,
			CertPEM: clientCertPEM,
			KeyPEM:  encKeyPEM,
		}, "wrong-passphrase")
		if err == nil || errors.Is(err, ErrKeyPassphraseRequired) {
			t.Errorf("encrypted key with wrong passphrase: err = %v, want decrypt error", err)
		}

		// Correct passphrase -> succeeds and can complete an actual mTLS handshake.
		clientTLS, err := BuildTLSConfig(&Config{
			CAPEM:         pki.caPEM,
			CertPEM:       clientCertPEM,
			KeyPEM:        encKeyPEM,
			RemoteCertTLS: "server",
			VerifyX509:    &VerifyX509Name{Name: serverSubj.CommonName, Mode: X509VerifyName},
		}, passphrase)
		if err != nil {
			t.Fatalf("BuildTLSConfig(encrypted key with passphrase) failed: %v", err)
		}
		if len(clientTLS.Certificates) != 1 {
			t.Fatalf("len(Certificates) = %d, want 1", len(clientTLS.Certificates))
		}

		// PKCS#8 ENCRYPTED PRIVATE KEY without passphrase -> ErrKeyPassphraseRequired.
		pkcs8Dummy := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("dummy")})
		if _, err := BuildTLSConfig(&Config{
			CAPEM:   pki.caPEM,
			CertPEM: clientCertPEM,
			KeyPEM:  pkcs8Dummy,
		}, ""); !errors.Is(err, ErrKeyPassphraseRequired) {
			t.Errorf("PKCS#8 encrypted key without passphrase: err = %v, want ErrKeyPassphraseRequired", err)
		}

		// End-to-end TLS handshake over net.Pipe confirming mTLS client auth & server verification.
		srvCert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
		if err != nil {
			t.Fatalf("load server keypair: %v", err)
		}
		clientRoots := x509.NewCertPool()
		clientRoots.AppendCertsFromPEM(pki.caPEM)
		srvTLS := &tls.Config{
			Certificates: []tls.Certificate{srvCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    clientRoots,
		}

		cConn, sConn := net.Pipe()
		defer cConn.Close()
		defer sConn.Close()

		srvErrCh := make(chan error, 1)
		go func() {
			st := tls.Server(sConn, srvTLS)
			srvErrCh <- st.Handshake()
		}()
		ct := tls.Client(cConn, clientTLS)
		if err := ct.Handshake(); err != nil {
			t.Fatalf("client mTLS handshake failed: %v", err)
		}
		if err := <-srvErrCh; err != nil {
			t.Fatalf("server mTLS handshake failed: %v", err)
		}
	})
}

// ============================================================================
// 6. Key Method 2 (keymethod2.go)
// ============================================================================

func TestKeyMethod2_ClientAndServerWireRoundTrip(t *testing.T) {
	t.Run("client_marshal_roundtrip_with_12KiB_password", func(t *testing.T) {
		ks, err := NewKeySourceClient()
		if err != nil {
			t.Fatalf("NewKeySourceClient failed: %v", err)
		}
		options := "V4,dev-type tun,link-mtu 1550,tun-mtu 1500,proto UDPv4,cipher AES-256-GCM,auth [null-digest],keysize 256,key-method 2,tls-client"
		username := "N/A"
		password := "CRV1::STATE123::" + strings.Repeat("SAML", 3072) // > 12 KiB
		peerInfo := "IV_VER=2.6.0\nIV_NCP=2\n"

		wire, err := MarshalKeyMethod2Client(ks, options, username, password, peerInfo)
		if err != nil {
			t.Fatalf("MarshalKeyMethod2Client failed: %v", err)
		}

		r := bytes.NewReader(wire)
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			t.Fatalf("read header: %v", err)
		}
		if hdr != [5]byte{0, 0, 0, 0, keyMethod2} {
			t.Fatalf("header = %x, want 0000000002", hdr)
		}

		var gotPM [48]byte
		var gotR1, gotR2 [32]byte
		if _, err := io.ReadFull(r, gotPM[:]); err != nil {
			t.Fatalf("read pre_master: %v", err)
		}
		if _, err := io.ReadFull(r, gotR1[:]); err != nil {
			t.Fatalf("read random1: %v", err)
		}
		if _, err := io.ReadFull(r, gotR2[:]); err != nil {
			t.Fatalf("read random2: %v", err)
		}
		if gotPM != ks.PreMaster || gotR1 != ks.Random1 || gotR2 != ks.Random2 {
			t.Error("client random material mismatch after wire round-trip")
		}

		gotOpts, err := readOVPNString(r)
		if err != nil {
			t.Fatalf("read options: %v", err)
		}
		gotUser, err := readOVPNString(r)
		if err != nil {
			t.Fatalf("read username: %v", err)
		}
		gotPass, err := readOVPNString(r)
		if err != nil {
			t.Fatalf("read password: %v", err)
		}
		gotPeer, err := readOVPNString(r)
		if err != nil {
			t.Fatalf("read peer_info: %v", err)
		}
		if r.Len() != 0 {
			t.Errorf("unexpected %d trailing bytes", r.Len())
		}

		if gotOpts != options {
			t.Errorf("options = %q, want %q", gotOpts, options)
		}
		if gotUser != username {
			t.Errorf("username = %q, want %q", gotUser, username)
		}
		if gotPass != password {
			t.Errorf("password mismatch (got len %d, want len %d)", len(gotPass), len(password))
		}
		if gotPeer != peerInfo {
			t.Errorf("peerInfo = %q, want %q", gotPeer, peerInfo)
		}

		// Oversized string (> 65534 bytes) must return an error.
		if _, err := MarshalKeyMethod2Client(ks, options, username, strings.Repeat("A", 0xFFFF), peerInfo); err == nil {
			t.Error("expected error for string exceeding uint16 max, got nil")
		}
	})

	t.Run("server_read_roundtrip_and_errors", func(t *testing.T) {
		var srv KeySourceServer
		for i := range srv.Random1 {
			srv.Random1[i] = byte(i + 1)
			srv.Random2[i] = byte(255 - i)
		}
		srv.Options = "V4,dev-type tun,cipher AES-256-GCM,key-method 2,tls-server"
		srv.PeerInfo = "IV_VER=2.6.0\n"

		var buf bytes.Buffer
		buf.Write([]byte{0, 0, 0, 0, keyMethod2})
		buf.Write(srv.Random1[:])
		buf.Write(srv.Random2[:])
		_ = writeOVPNString(&buf, srv.Options)
		_ = writeOVPNString(&buf, "") // empty server username
		_ = writeOVPNString(&buf, "") // empty server password
		_ = writeOVPNString(&buf, srv.PeerInfo)

		got, err := ReadKeyMethod2Server(&buf)
		if err != nil {
			t.Fatalf("ReadKeyMethod2Server failed: %v", err)
		}
		if !reflect.DeepEqual(*got, srv) {
			t.Errorf("ReadKeyMethod2Server mismatch:\ngot:  %+v\nwant: %+v", *got, srv)
		}

		// Unsupported key method rejected.
		badMethod := bytes.NewReader([]byte{0, 0, 0, 0, 1})
		if _, err := ReadKeyMethod2Server(badMethod); err == nil {
			t.Error("expected error for unsupported server key method 1")
		}

		// Missing NUL terminator rejected.
		var badStr bytes.Buffer
		badStr.Write([]byte{0, 0, 0, 0, keyMethod2})
		badStr.Write(srv.Random1[:])
		badStr.Write(srv.Random2[:])
		badStr.Write([]byte{0, 3, 'a', 'b', 'c'}) // no NUL terminator
		if _, err := ReadKeyMethod2Server(&badStr); err == nil {
			t.Error("expected error for OpenVPN string missing NUL terminator")
		}
	})

	t.Run("aws_extended_key_method_2_wire_format", func(t *testing.T) {
		ks, err := NewKeySourceClient()
		if err != nil {
			t.Fatalf("NewKeySourceClient: %v", err)
		}
		options := "V4,dev-type tun,cipher AES-256-GCM,key-method 2,tls-client"
		// Exceeds uint16 max (65535) to verify 4-byte uint32 AWS framing supports huge SAML assertions.
		bigSAML := "CRV1::sid-123::" + strings.Repeat("SAML", 18000)
		peerInfo := "IV_VER=2.6.0\n"

		raw, err := MarshalKeyMethod2ClientAWS(ks, options, "N/A", bigSAML, peerInfo)
		if err != nil {
			t.Fatalf("MarshalKeyMethod2ClientAWS failed: %v", err)
		}

		// Bytes [0:4] must equal total message length in little-endian (matching AWS OpenVPN ssl.c memcpy).
		gotLen := binary.LittleEndian.Uint32(raw[0:4])
		if int(gotLen) != len(raw) {
			t.Fatalf("header LE length = %d, want %d", gotLen, len(raw))
		}
		if raw[4] != keyMethod2 {
			t.Fatalf("key_method = %d, want 2", raw[4])
		}

		r := bytes.NewReader(raw[5+48+32+32:])
		gotOpts, err := readOVPNString32(r)
		if err != nil || gotOpts != options {
			t.Fatalf("options = (%q, %v), want %q", gotOpts, err, options)
		}
		gotUser, err := readOVPNString32(r)
		if err != nil || gotUser != "N/A" {
			t.Fatalf("user = (%q, %v), want N/A", gotUser, err)
		}
		gotPass, err := readOVPNString32(r)
		if err != nil || gotPass != bigSAML {
			t.Fatalf("password mismatch (got len %d, err=%v; want len %d)", len(gotPass), err, len(bigSAML))
		}
		gotPeer, err := readOVPNString32(r)
		if err != nil || gotPeer != peerInfo {
			t.Fatalf("peerInfo = (%q, %v), want %q", gotPeer, err, peerInfo)
		}
		if r.Len() != 0 {
			t.Errorf("unexpected %d trailing bytes", r.Len())
		}
	})
}

func TestDeriveKeysPRF(t *testing.T) {
	var clientKS KeySourceClient
	var serverKS KeySourceServer
	for i := range clientKS.PreMaster {
		clientKS.PreMaster[i] = byte(i + 1)
	}
	for i := range clientKS.Random1 {
		clientKS.Random1[i] = byte(0x10 + i)
		clientKS.Random2[i] = byte(0x40 + i)
		serverKS.Random1[i] = byte(0x70 + i)
		serverKS.Random2[i] = byte(0xA0 + i)
	}
	clientSID := SessionID{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	serverSID := SessionID{0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8}

	km1 := DeriveKeysPRF(clientKS, serverKS, clientSID, serverSID)
	km2 := DeriveKeysPRF(clientKS, serverKS, clientSID, serverSID)

	if km1 != km2 {
		t.Fatal("DeriveKeysPRF is not deterministic")
	}

	var zero64 [64]byte
	if km1.EncryptCipherKey == zero64 || km1.EncryptHMACKey == zero64 ||
		km1.DecryptCipherKey == zero64 || km1.DecryptHMACKey == zero64 {
		t.Error("DeriveKeysPRF produced an all-zero key component")
	}
	if km1.EncryptCipherKey == km1.DecryptCipherKey || km1.EncryptHMACKey == km1.DecryptHMACKey {
		t.Error("DeriveKeysPRF produced duplicate encrypt/decrypt key halves")
	}

	// Verify sensitivity to every seed and session ID input.
	mutations := []struct {
		name string
		fn   func() KeyMaterial
	}{
		{"PreMaster", func() KeyMaterial {
			c := clientKS
			c.PreMaster[0] ^= 0x01
			return DeriveKeysPRF(c, serverKS, clientSID, serverSID)
		}},
		{"ClientRandom1", func() KeyMaterial {
			c := clientKS
			c.Random1[15] ^= 0x80
			return DeriveKeysPRF(c, serverKS, clientSID, serverSID)
		}},
		{"ClientRandom2", func() KeyMaterial {
			c := clientKS
			c.Random2[31] ^= 0x01
			return DeriveKeysPRF(c, serverKS, clientSID, serverSID)
		}},
		{"ServerRandom1", func() KeyMaterial {
			s := serverKS
			s.Random1[0] ^= 0x01
			return DeriveKeysPRF(clientKS, s, clientSID, serverSID)
		}},
		{"ServerRandom2", func() KeyMaterial {
			s := serverKS
			s.Random2[31] ^= 0x01
			return DeriveKeysPRF(clientKS, s, clientSID, serverSID)
		}},
		{"ClientSID", func() KeyMaterial {
			cs := clientSID
			cs[7] ^= 0x01
			return DeriveKeysPRF(clientKS, serverKS, cs, serverSID)
		}},
		{"ServerSID", func() KeyMaterial {
			ss := serverSID
			ss[0] ^= 0x01
			return DeriveKeysPRF(clientKS, serverKS, clientSID, ss)
		}},
	}

	for _, m := range mutations {
		if got := m.fn(); got == km1 {
			t.Errorf("DeriveKeysPRF output did not change when %s was mutated", m.name)
		}
	}
}

func TestBuildLocalOptionsAndPeerInfo(t *testing.T) {
	cfg := &Config{
		DataCiphers: []string{"AES-128-GCM", "AES-256-GCM"},
		TunMTU:      1420,
	}
	epV4UDP := ResolvedEndpoint{AddrPort: netip.MustParseAddrPort("198.51.100.1:443"), Proto: ProtoUDP}
	opts := BuildLocalOptions(cfg, epV4UDP)
	for _, sub := range []string{"tun-mtu 1420", "proto UDPv4", "cipher AES-128-GCM", "keysize 128", "key-method 2"} {
		if !strings.Contains(opts, sub) {
			t.Errorf("BuildLocalOptions(UDPv4) = %q, missing %q", opts, sub)
		}
	}

	epV6TCP := ResolvedEndpoint{AddrPort: netip.MustParseAddrPort("[2001:db8::1]:443"), Proto: ProtoTCP6}
	opts6 := BuildLocalOptions(cfg, epV6TCP)
	if !strings.Contains(opts6, "proto TCPv6_CLIENT") {
		t.Errorf("BuildLocalOptions(TCPv6) = %q, missing TCPv6_CLIENT", opts6)
	}

	pi := BuildPeerInfo(cfg, "1.2.3")
	for _, sub := range []string{"IV_VER=2.6.0\n", "IV_NCP=2\n", "IV_CIPHERS=AES-128-GCM:AES-256-GCM\n", "IV_PROTO=", "IV_GUI_VER=aws-vpn-cli_1.2.3\n"} {
		if !strings.Contains(pi, sub) {
			t.Errorf("BuildPeerInfo = %q, missing %q", pi, sub)
		}
	}
}

// ============================================================================
// 7. AEAD Data Channel (datachannel.go)
// ============================================================================

func testAsymmetricKeyMaterial() (clientKM, serverKM KeyMaterial) {
	for i := 0; i < 64; i++ {
		clientKM.EncryptCipherKey[i] = byte(0x10 + i)
		clientKM.EncryptHMACKey[i] = byte(0x50 + i)
		clientKM.DecryptCipherKey[i] = byte(0x90 + i)
		clientKM.DecryptHMACKey[i] = byte(0xD0 + i)
	}
	serverKM.EncryptCipherKey = clientKM.DecryptCipherKey
	serverKM.EncryptHMACKey = clientKM.DecryptHMACKey
	serverKM.DecryptCipherKey = clientKM.EncryptCipherKey
	serverKM.DecryptHMACKey = clientKM.EncryptHMACKey
	return clientKM, serverKM
}

func makeReferenceAEAD(t *testing.T, cipherName string, rawKey []byte) cipher.AEAD {
	t.Helper()
	switch cipherName {
	case "AES-256-GCM":
		b, err := aes.NewCipher(rawKey[:32])
		if err != nil {
			t.Fatal(err)
		}
		a, err := cipher.NewGCM(b)
		if err != nil {
			t.Fatal(err)
		}
		return a
	case "AES-128-GCM":
		b, err := aes.NewCipher(rawKey[:16])
		if err != nil {
			t.Fatal(err)
		}
		a, err := cipher.NewGCM(b)
		if err != nil {
			t.Fatal(err)
		}
		return a
	case "CHACHA20-POLY1305":
		a, err := chacha20poly1305.New(rawKey[:32])
		if err != nil {
			t.Fatal(err)
		}
		return a
	default:
		t.Fatalf("unexpected cipher %q", cipherName)
		return nil
	}
}

func TestDataChannel_CiphersAndWireOrder(t *testing.T) {
	clientKM, serverKM := testAsymmetricKeyMaterial()
	ciphers := []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"}
	modes := []struct {
		name      string
		usePeerID bool
		peerID    uint32
		opcode    uint8
		hdrLen    int
	}{
		{"P_DATA_V2", true, 0x00123456, OpcodeDataV2, 4},
		{"P_DATA_V1", false, 0, OpcodeDataV1, 1},
	}

	const keyID = uint8(3)

	for _, cname := range ciphers {
		for _, mode := range modes {
			t.Run(cname+"_"+mode.name, func(t *testing.T) {
				ck, err := NewDataChannelKey(keyID, cname, clientKM, mode.usePeerID, mode.peerID)
				if err != nil {
					t.Fatalf("NewDataChannelKey(client) failed: %v", err)
				}
				sk, err := NewDataChannelKey(keyID, cname, serverKM, mode.usePeerID, mode.peerID)
				if err != nil {
					t.Fatalf("NewDataChannelKey(server) failed: %v", err)
				}
				if ck.KeyID() != keyID || ck.CipherName() != cname {
					t.Errorf("KeyID=%d CipherName=%q, want %d/%q", ck.KeyID(), ck.CipherName(), keyID, cname)
				}

				refAEAD := makeReferenceAEAD(t, cname, clientKM.EncryptCipherKey[:])
				payloads := [][]byte{
					[]byte("IPv4-or-IPv6-tunnel-payload-0123456789"),
					{}, // empty plaintext
					bytes.Repeat([]byte{0x42}, 1400),
				}

				for idx, pt := range payloads {
					expectedPID := uint32(idx + 1)
					sealed, err := ck.Encrypt(nil, pt)
					if err != nil {
						t.Fatalf("Encrypt[%d] failed: %v", idx, err)
					}

					wantLen := mode.hdrLen + 4 + aeadTagSize + len(pt)
					if len(sealed) != wantLen {
						t.Fatalf("sealed len = %d, want %d", len(sealed), wantLen)
					}

					// Verify header bytes.
					if wantHdr0 := (mode.opcode << 3) | keyID; sealed[0] != wantHdr0 {
						t.Errorf("header[0] = 0x%02x, want 0x%02x", sealed[0], wantHdr0)
					}
					if mode.usePeerID {
						gotPeerID := uint32(sealed[1])<<16 | uint32(sealed[2])<<8 | uint32(sealed[3])
						if gotPeerID != mode.peerID {
							t.Errorf("peerID = 0x%06x, want 0x%06x", gotPeerID, mode.peerID)
						}
					}

					// Verify packet_id.
					gotPID := binary.BigEndian.Uint32(sealed[mode.hdrLen : mode.hdrLen+4])
					if gotPID != expectedPID {
						t.Errorf("packet_id = %d, want %d", gotPID, expectedPID)
					}

					// Independently compute AEAD output to verify OpenVPN wire order:
					// [header][packet_id][tag 16B][ciphertext] (tag BEFORE ciphertext).
					var nonce [12]byte
					copy(nonce[0:4], sealed[mode.hdrLen:mode.hdrLen+4])
					copy(nonce[4:12], clientKM.EncryptHMACKey[:8])
					var aad []byte
					if mode.usePeerID {
						aad = sealed[:8]
					} else {
						aad = sealed[1:5]
					}
					refCTAndTag := refAEAD.Seal(nil, nonce[:], pt, aad)
					wantCT := refCTAndTag[:len(pt)]
					wantTag := refCTAndTag[len(pt):]

					gotTag := sealed[mode.hdrLen+4 : mode.hdrLen+4+aeadTagSize]
					gotCT := sealed[mode.hdrLen+4+aeadTagSize:]
					if !bytes.Equal(gotTag, wantTag) {
						t.Errorf("wire tag mismatch:\ngot:  %x\nwant: %x", gotTag, wantTag)
					}
					if !bytes.Equal(gotCT, wantCT) {
						t.Errorf("wire ciphertext mismatch:\ngot:  %x\nwant: %x", gotCT, wantCT)
					}

					// Decrypt with peer key and verify exact plaintext recovery.
					decrypted, err := sk.Decrypt(nil, sealed)
					if err != nil {
						t.Fatalf("Decrypt[%d] failed: %v", idx, err)
					}
					if !bytes.Equal(decrypted, pt) {
						t.Errorf("decrypted payload mismatch at idx=%d", idx)
					}
				}
			})
		}
	}

	if _, err := NewDataChannelKey(0, "AES-256-CBC", clientKM, true, 1); err == nil {
		t.Error("expected error for unsupported cipher AES-256-CBC")
	}
}

func TestDataChannel_TamperRejection(t *testing.T) {
	clientKM, serverKM := testAsymmetricKeyMaterial()
	ck, err := NewDataChannelKey(2, "AES-256-GCM", clientKM, true, 0x00ABCDEF)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := NewDataChannelKey(2, "AES-256-GCM", serverKM, true, 0x00ABCDEF)
	if err != nil {
		t.Fatal(err)
	}

	plaintext := []byte("sensitive-ip-packet-payload")
	orig, err := ck.Encrypt(nil, plaintext)
	if err != nil {
		t.Fatal(err)
	}

	clone := func(b []byte) []byte {
		c := make([]byte, len(b))
		copy(c, b)
		return c
	}

	tamperCases := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"peer_id_byte1", func(b []byte) []byte { b[1] ^= 0x01; return b }},
		{"peer_id_byte2", func(b []byte) []byte { b[2] ^= 0x80; return b }},
		{"peer_id_byte3", func(b []byte) []byte { b[3] ^= 0x01; return b }},
		{"opcode_v2_to_v1", func(b []byte) []byte { b[0] = (OpcodeDataV1 << 3) | (b[0] & 0x07); return b }},
		{"wrong_key_id", func(b []byte) []byte { b[0] ^= 0x01; return b }},
		{"packet_id", func(b []byte) []byte { b[7] ^= 0x01; return b }},
		{"tag_first_byte", func(b []byte) []byte { b[8] ^= 0x01; return b }},
		{"tag_last_byte", func(b []byte) []byte { b[23] ^= 0x80; return b }},
		{"ciphertext_first_byte", func(b []byte) []byte { b[24] ^= 0x01; return b }},
		{"ciphertext_last_byte", func(b []byte) []byte { b[len(b)-1] ^= 0x01; return b }},
		{"truncated", func(b []byte) []byte { return b[:20] }},
		{"empty", func([]byte) []byte { return nil }},
	}

	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			mut := tc.mutate(clone(orig))
			if _, err := sk.Decrypt(nil, mut); err == nil {
				t.Errorf("tampered packet (%s) decrypted without error", tc.name)
			}
		})
	}

	// Failed decrypts must NOT have polluted the anti-replay window; original must still succeed.
	got, err := sk.Decrypt(nil, orig)
	if err != nil {
		t.Fatalf("untampered packet failed after tamper attempts: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("decrypted = %q, want %q", got, plaintext)
	}

	// Verify P_DATA_V1 tamper rejection (packet_id, tag, ciphertext).
	ckV1, err := NewDataChannelKey(1, "AES-128-GCM", clientKM, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	skV1, err := NewDataChannelKey(1, "AES-128-GCM", serverKM, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	origV1, err := ckV1.Encrypt(nil, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	v1Mutates := []struct {
		name string
		idx  int
	}{
		{"v1_packet_id", 4},
		{"v1_tag", 5},
		{"v1_ciphertext", len(origV1) - 1},
	}
	for _, tc := range v1Mutates {
		t.Run(tc.name, func(t *testing.T) {
			mut := clone(origV1)
			mut[tc.idx] ^= 0x01
			if _, err := skV1.Decrypt(nil, mut); err == nil {
				t.Errorf("tampered P_DATA_V1 packet (%s) decrypted without error", tc.name)
			}
		})
	}
	if got, err := skV1.Decrypt(nil, origV1); err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("untampered P_DATA_V1 decrypt failed: err=%v", err)
	}
}

func TestDataChannel_AntiReplayWindow(t *testing.T) {
	clientKM, serverKM := testAsymmetricKeyMaterial()
	ck, err := NewDataChannelKey(0, "CHACHA20-POLY1305", clientKM, true, 7)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := NewDataChannelKey(0, "CHACHA20-POLY1305", serverKM, true, 7)
	if err != nil {
		t.Fatal(err)
	}

	const total = 600
	pkts := make([][]byte, total+1)
	for i := 1; i <= total; i++ {
		p, err := ck.Encrypt(nil, []byte(fmt.Sprintf("pkt-%d", i)))
		if err != nil {
			t.Fatalf("Encrypt(%d) failed: %v", i, err)
		}
		pkts[i] = p
	}

	expectOK := func(id int) {
		t.Helper()
		plain, err := sk.Decrypt(nil, pkts[id])
		if err != nil {
			t.Fatalf("packet %d unexpectedly rejected: %v", id, err)
		}
		if want := fmt.Sprintf("pkt-%d", id); string(plain) != want {
			t.Errorf("packet %d payload = %q, want %q", id, plain, want)
		}
	}
	expectReject := func(id int) {
		t.Helper()
		if _, err := sk.Decrypt(nil, pkts[id]); err == nil {
			t.Fatalf("packet %d unexpectedly accepted (expected replay rejection)", id)
		}
	}

	// Sequential 1..4 accepted.
	for i := 1; i <= 4; i++ {
		expectOK(i)
	}

	// Jump to 260: 256-bit window covers [5..260] (diff 0..255).
	expectOK(260)
	expectOK(259) // diff = 1
	expectOK(196) // diff = 64 (word boundary)
	expectOK(195) // diff = 65
	expectOK(100) // diff = 160
	expectOK(5)   // diff = 255 (exact oldest accepted slot in window)

	// Duplicates rejected.
	expectReject(260)
	expectReject(259)
	expectReject(196)
	expectReject(100)
	expectReject(5)

	// >256 old packets rejected: jump to 265 (window [10..265]), unseen packet 9 has diff=256 -> rejected!
	expectOK(265)
	expectReject(9) // diff = 256 -> outside window
	expectReject(8) // diff = 257 -> outside window
	expectOK(10)    // diff = 255 -> inside window

	// Large forward shift >= 256 clears old bitmap completely: jump 265 -> 550 (shift=285).
	expectOK(550)
	expectOK(295)     // diff = 255
	expectReject(294) // diff = 256
	expectReject(550) // duplicate

	// packet_id == 0 must be rejected both by Decrypt and by replayWindow directly.
	zeroPkt := make([]byte, len(pkts[1]))
	copy(zeroPkt, pkts[1])
	binary.BigEndian.PutUint32(zeroPkt[4:8], 0)
	if _, err := sk.Decrypt(nil, zeroPkt); err == nil || !strings.Contains(err.Error(), "packet_id 0") {
		t.Errorf("packet_id=0 Decrypt err = %v, want invalid packet_id 0", err)
	}
	var rw replayWindow
	if rw.checkAndUpdate(0) {
		t.Error("replayWindow.checkAndUpdate(0) returned true, want false")
	}
}

func TestIsKeepalivePing(t *testing.T) {
	if !IsKeepalivePing(KeepalivePingPayload[:]) {
		t.Error("IsKeepalivePing(KeepalivePingPayload) = false, want true")
	}
	if IsKeepalivePing(nil) || IsKeepalivePing([]byte{}) {
		t.Error("IsKeepalivePing(empty) = true, want false")
	}
	if IsKeepalivePing(KeepalivePingPayload[:15]) {
		t.Error("IsKeepalivePing(truncated) = true, want false")
	}
	extended := append(append([]byte(nil), KeepalivePingPayload[:]...), 0x00)
	if IsKeepalivePing(extended) {
		t.Error("IsKeepalivePing(17 bytes) = true, want false")
	}
	flipped := KeepalivePingPayload
	flipped[7] ^= 0x01
	if IsKeepalivePing(flipped[:]) {
		t.Error("IsKeepalivePing(1-bit flipped) = true, want false")
	}
}

// ============================================================================
// 8. Push & CRV1 (push.go)
// ============================================================================

func TestPushAccumulator_SingleAndMultipart(t *testing.T) {
	t.Run("single_push_reply", func(t *testing.T) {
		var acc PushAccumulator
		done, err := acc.AddPushReply("PUSH_REPLY,topology subnet,ifconfig 10.0.0.5 255.255.255.0,peer-id 3")
		if err != nil || !done {
			t.Fatalf("AddPushReply = (%v, %v), want (true, nil)", done, err)
		}
		pc, err := acc.Build("net30")
		if err != nil {
			t.Fatalf("Build failed: %v", err)
		}
		if pc.Topology != "subnet" || pc.IPv4Prefix != netip.MustParsePrefix("10.0.0.5/24") || !pc.HasPeerID || pc.PeerID != 3 {
			t.Errorf("unexpected PushConfig: %+v", pc)
		}
	})

	t.Run("multipart_push_continuation_2_to_1", func(t *testing.T) {
		var acc PushAccumulator
		done, err := acc.AddPushReply("PUSH_REPLY,route 10.1.0.0 255.255.0.0,dhcp-option DNS 10.0.0.2,push-continuation 2")
		if err != nil || done {
			t.Fatalf("part 1 AddPushReply = (%v, %v), want (false, nil)", done, err)
		}
		done, err = acc.AddPushReply("PUSH_REPLY,route 10.2.0.0 255.255.0.0,topology subnet,push-continuation 2")
		if err != nil || done {
			t.Fatalf("part 2 AddPushReply = (%v, %v), want (false, nil)", done, err)
		}
		done, err = acc.AddPushReply("PUSH_REPLY,ifconfig 10.0.0.10 255.255.255.0,dhcp-option DNS 10.0.0.3,push-continuation 1")
		if err != nil || !done {
			t.Fatalf("part 3 AddPushReply = (%v, %v), want (true, nil)", done, err)
		}

		pc, err := acc.Build("net30")
		if err != nil {
			t.Fatalf("Build failed: %v", err)
		}
		if len(pc.RoutesV4) != 2 {
			t.Fatalf("len(RoutesV4) = %d, want 2", len(pc.RoutesV4))
		}
		if len(pc.DNSServers) != 2 {
			t.Fatalf("len(DNSServers) = %d, want 2", len(pc.DNSServers))
		}
		if pc.IPv4Prefix != netip.MustParsePrefix("10.0.0.10/24") {
			t.Errorf("IPv4Prefix = %v, want 10.0.0.10/24", pc.IPv4Prefix)
		}
	})

	t.Run("non_push_reply_error", func(t *testing.T) {
		var acc PushAccumulator
		if _, err := acc.AddPushReply("AUTH_FAILED"); err == nil {
			t.Error("expected error for non-PUSH_REPLY message")
		}
	})
}

func TestPushAccumulator_TopologiesAndOptions(t *testing.T) {
	t.Run("topologies_subnet_net30_p2p", func(t *testing.T) {
		// Subnet (even when ifconfig appears BEFORE topology subnet).
		var accSub PushAccumulator
		_, _ = accSub.AddPushReply("PUSH_REPLY,ifconfig 10.20.30.40 255.255.254.0,topology subnet")
		pcSub, err := accSub.Build("net30")
		if err != nil {
			t.Fatalf("subnet Build failed: %v", err)
		}
		if pcSub.Topology != "subnet" || pcSub.IPv4Prefix != netip.MustParsePrefix("10.20.30.40/23") || pcSub.IPv4Peer.IsValid() {
			t.Errorf("subnet PushConfig unexpected: %+v", pcSub)
		}

		// net30 (default when Build("")).
		var accNet30 PushAccumulator
		_, _ = accNet30.AddPushReply("PUSH_REPLY,ifconfig 10.20.0.6 10.20.0.5")
		pcNet30, err := accNet30.Build("")
		if err != nil {
			t.Fatalf("net30 Build failed: %v", err)
		}
		if pcNet30.Topology != "net30" || pcNet30.IPv4Prefix != netip.MustParsePrefix("10.20.0.6/32") || pcNet30.IPv4Peer != netip.MustParseAddr("10.20.0.5") {
			t.Errorf("net30 PushConfig unexpected: %+v", pcNet30)
		}

		// p2p.
		var accP2P PushAccumulator
		_, _ = accP2P.AddPushReply("PUSH_REPLY,topology p2p,ifconfig 10.20.0.2 10.20.0.1")
		pcP2P, err := accP2P.Build("subnet")
		if err != nil {
			t.Fatalf("p2p Build failed: %v", err)
		}
		if pcP2P.Topology != "p2p" || pcP2P.IPv4Prefix != netip.MustParsePrefix("10.20.0.2/32") || pcP2P.IPv4Peer != netip.MustParseAddr("10.20.0.1") {
			t.Errorf("p2p PushConfig unexpected: %+v", pcP2P)
		}
	})

	t.Run("routes_ipv6_redirect_gateway_and_tunnel_mode", func(t *testing.T) {
		redirCases := []struct {
			name     string
			push     string
			wantV4   bool
			wantV6   bool
			wantMode string
		}{
			{
				name:     "split_tunnel_routes_only",
				push:     "PUSH_REPLY,route 10.0.0.0 255.0.0.0,route-ipv6 2001:db8:1::/48",
				wantV4:   false,
				wantV6:   false,
				wantMode: "split",
			},
			{
				name:     "redirect_gateway_def1",
				push:     "PUSH_REPLY,redirect-gateway def1 bypass-dhcp",
				wantV4:   true,
				wantV6:   false,
				wantMode: "full",
			},
			{
				name:     "redirect_gateway_ipv6",
				push:     "PUSH_REPLY,redirect-gateway ipv6",
				wantV4:   true,
				wantV6:   true,
				wantMode: "full",
			},
			{
				name:     "redirect_gateway_not_ipv4_ipv6",
				push:     "PUSH_REPLY,redirect-gateway !ipv4 ipv6",
				wantV4:   false,
				wantV6:   true,
				wantMode: "full",
			},
			{
				name:     "explicit_v4_default_route",
				push:     "PUSH_REPLY,route 0.0.0.0 0.0.0.0",
				wantV4:   false,
				wantV6:   false,
				wantMode: "full",
			},
			{
				name:     "explicit_v6_default_route",
				push:     "PUSH_REPLY,route-ipv6 ::/0",
				wantV4:   false,
				wantV6:   false,
				wantMode: "full",
			},
		}

		for _, tc := range redirCases {
			t.Run(tc.name, func(t *testing.T) {
				var acc PushAccumulator
				if _, err := acc.AddPushReply(tc.push); err != nil {
					t.Fatalf("AddPushReply failed: %v", err)
				}
				pc, err := acc.Build("subnet")
				if err != nil {
					t.Fatalf("Build failed: %v", err)
				}
				if pc.RedirectGatewayV4 != tc.wantV4 || pc.RedirectGatewayV6 != tc.wantV6 {
					t.Errorf("RedirectGateway V4=%v V6=%v, want V4=%v V6=%v", pc.RedirectGatewayV4, pc.RedirectGatewayV6, tc.wantV4, tc.wantV6)
				}
				if got := pc.TunnelMode(); got != tc.wantMode {
					t.Errorf("TunnelMode() = %q, want %q", got, tc.wantMode)
				}
			})
		}
	})

	t.Run("dns_counts_0_1_and_2plus", func(t *testing.T) {
		dnsCases := []struct {
			name        string
			push        string
			wantDNS     []netip.Addr
			wantDomains []string
		}{
			{
				name:        "zero_dns_and_domains",
				push:        "PUSH_REPLY,topology subnet,ifconfig 10.0.0.2 255.255.255.0",
				wantDNS:     nil,
				wantDomains: nil,
			},
			{
				name:        "one_dns_and_one_domain",
				push:        "PUSH_REPLY,dhcp-option DNS 10.0.0.2,dhcp-option DOMAIN corp.internal",
				wantDNS:     []netip.Addr{netip.MustParseAddr("10.0.0.2")},
				wantDomains: []string{"corp.internal"},
			},
			{
				name:        "multiple_dns_dns6_domain_and_domain_search",
				push:        "PUSH_REPLY,dhcp-option DNS 10.0.0.2,dhcp-option DNS 10.0.0.3,dhcp-option DNS6 2001:db8::53,dhcp-option DOMAIN corp.internal,dhcp-option DOMAIN-SEARCH prod.internal,dhcp-option DOMAIN-SEARCH dev.internal",
				wantDNS:     []netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3"), netip.MustParseAddr("2001:db8::53")},
				wantDomains: []string{"corp.internal", "prod.internal", "dev.internal"},
			},
		}
		for _, tc := range dnsCases {
			t.Run(tc.name, func(t *testing.T) {
				var acc PushAccumulator
				if _, err := acc.AddPushReply(tc.push); err != nil {
					t.Fatalf("AddPushReply failed: %v", err)
				}
				pc, err := acc.Build("subnet")
				if err != nil {
					t.Fatalf("Build failed: %v", err)
				}
				if !reflect.DeepEqual(pc.DNSServers, tc.wantDNS) {
					t.Errorf("DNSServers = %v, want %v", pc.DNSServers, tc.wantDNS)
				}
				if !reflect.DeepEqual(pc.DNSDomains, tc.wantDomains) {
					t.Errorf("DNSDomains = %v, want %v", pc.DNSDomains, tc.wantDomains)
				}
			})
		}
	})

	t.Run("full_options_routes_tokens_banners", func(t *testing.T) {
		userB64 := base64.StdEncoding.EncodeToString([]byte("alice@corp.example"))
		msg := "PUSH_REPLY," +
			"topology subnet," +
			"ifconfig 10.50.0.10 255.255.255.0," +
			"ifconfig-ipv6 2001:db8:50::10/64 2001:db8:50::1," +
			"route-gateway 10.50.0.1," +
			"route 10.60.0.0 255.255.0.0 10.50.0.1 100," +
			"route 172.16.0.0/12," +
			"route-ipv6 2001:db8:60::/48 2001:db8:50::1 200," +
			"peer-id 42," +
			"cipher aes-256-gcm," +
			"key-derivation tls-ekm," +
			"ping 10," +
			"ping-restart 60," +
			"tun-mtu 1400," +
			"auth-token tok_abc123," +
			"auth-token-user " + userB64 + "," +
			"echo msg Welcome to AWS Client VPN," +
			`echo "Authorized users only, monitored"`

		var acc PushAccumulator
		done, err := acc.AddPushReply(msg)
		if err != nil || !done {
			t.Fatalf("AddPushReply = (%v, %v), want (true, nil)", done, err)
		}
		pc, err := acc.Build("net30")
		if err != nil {
			t.Fatalf("Build failed: %v", err)
		}

		if pc.IPv4Prefix != netip.MustParsePrefix("10.50.0.10/24") {
			t.Errorf("IPv4Prefix = %v", pc.IPv4Prefix)
		}
		if pc.IPv6Prefix != netip.MustParsePrefix("2001:db8:50::10/64") || pc.IPv6Peer != netip.MustParseAddr("2001:db8:50::1") {
			t.Errorf("IPv6 = %v peer %v", pc.IPv6Prefix, pc.IPv6Peer)
		}
		if pc.RouteGateway != netip.MustParseAddr("10.50.0.1") {
			t.Errorf("RouteGateway = %v", pc.RouteGateway)
		}
		wantV4 := []Route{
			{Prefix: netip.MustParsePrefix("10.60.0.0/16"), Gateway: netip.MustParseAddr("10.50.0.1"), Metric: 100},
			{Prefix: netip.MustParsePrefix("172.16.0.0/12")},
		}
		if !reflect.DeepEqual(pc.RoutesV4, wantV4) {
			t.Errorf("RoutesV4 = %+v, want %+v", pc.RoutesV4, wantV4)
		}
		wantV6 := []Route{
			{Prefix: netip.MustParsePrefix("2001:db8:60::/48"), Gateway: netip.MustParseAddr("2001:db8:50::1"), Metric: 200},
		}
		if !reflect.DeepEqual(pc.RoutesV6, wantV6) {
			t.Errorf("RoutesV6 = %+v, want %+v", pc.RoutesV6, wantV6)
		}
		if !pc.HasPeerID || pc.PeerID != 42 {
			t.Errorf("HasPeerID=%v PeerID=%d, want true/42", pc.HasPeerID, pc.PeerID)
		}
		if pc.Cipher != "AES-256-GCM" || pc.KeyDerivation != "tls-ekm" {
			t.Errorf("Cipher=%q KeyDerivation=%q", pc.Cipher, pc.KeyDerivation)
		}
		if pc.Ping != 10 || pc.PingRestart != 60 || pc.TunMTU != 1400 {
			t.Errorf("Ping=%d PingRestart=%d TunMTU=%d", pc.Ping, pc.PingRestart, pc.TunMTU)
		}
		if pc.AuthToken != "tok_abc123" || pc.AuthTokenUser != "alice@corp.example" {
			t.Errorf("AuthToken=%q AuthTokenUser=%q", pc.AuthToken, pc.AuthTokenUser)
		}
		wantBanners := []string{"Welcome to AWS Client VPN", "Authorized users only, monitored"}
		if !reflect.DeepEqual(pc.Banners, wantBanners) {
			t.Errorf("Banners = %q, want %q", pc.Banners, wantBanners)
		}
	})

	t.Run("protocol_flags_tls_ekm_and_crv1_echo_filter", func(t *testing.T) {
		var accPF PushAccumulator
		done, err := accPF.AddPushReply("PUSH_REPLY,topology subnet,ifconfig 10.8.0.5 255.255.255.0,protocol-flags cc-exit tls-ekm,peer-id 3,cipher AES-256-GCM,echo CRV1::VPN_IP::1.2.3.4,echo msg Welcome to Corp VPN")
		if err != nil || !done {
			t.Fatalf("AddPushReply(protocol-flags) = (%v, %v), want (true, nil)", done, err)
		}
		pc, err := accPF.Build("")
		if err != nil {
			t.Fatalf("Build(protocol-flags) failed: %v", err)
		}
		if pc.KeyDerivation != "tls-ekm" {
			t.Errorf("KeyDerivation = %q, want tls-ekm from protocol-flags", pc.KeyDerivation)
		}
		if len(pc.Banners) != 1 || pc.Banners[0] != "Welcome to Corp VPN" {
			t.Errorf("Banners = %v, want only non-CRV1 banner [Welcome to Corp VPN]", pc.Banners)
		}
	})

	t.Run("invalid_push_values", func(t *testing.T) {
		badMsgs := []string{
			"PUSH_REPLY,peer-id notanumber",
			"PUSH_REPLY,topology subnet,ifconfig not-an-ip 255.255.255.0",
			"PUSH_REPLY,topology subnet,ifconfig 10.0.0.1 255.0.255.0", // non-contiguous mask
		}
		for _, m := range badMsgs {
			var acc PushAccumulator
			_, _ = acc.AddPushReply(m)
			if _, err := acc.Build("subnet"); err == nil {
				t.Errorf("Build(%q) succeeded, want error", m)
			}
		}
	})
}

func TestParseChallenge(t *testing.T) {
	tests := []struct {
		name     string
		msg      string
		wantOK   bool
		wantCh   Challenge
		wantSAML bool
	}{
		{
			name:   "5field_SAML_with_base64_user",
			msg:    "AUTH_FAILED,CRV1:R:SID_SAML_1:YWxpY2U=:https://idp.example.com/saml/login?SAMLRequest=abc",
			wantOK: true,
			wantCh: Challenge{
				Flags:    "R",
				Response: true,
				Echo:     false,
				StateID:  "SID_SAML_1",
				Username: "alice",
				Text:     "https://idp.example.com/saml/login?SAMLRequest=abc",
				Raw:      "CRV1:R:SID_SAML_1:YWxpY2U=:https://idp.example.com/saml/login?SAMLRequest=abc",
			},
			wantSAML: true,
		},
		{
			name:   "5field_SAML_with_empty_user",
			msg:    "AUTH_FAILED,CRV1:R:SID_SAML_2::https://sso.awsapps.com/start",
			wantOK: true,
			wantCh: Challenge{
				Flags:    "R",
				Response: true,
				Echo:     false,
				StateID:  "SID_SAML_2",
				Username: "",
				Text:     "https://sso.awsapps.com/start",
				Raw:      "CRV1:R:SID_SAML_2::https://sso.awsapps.com/start",
			},
			wantSAML: true,
		},
		{
			name:   "4field_SAML_without_AUTH_FAILED",
			msg:    "CRV1:R:SID:https://idp.example.com/auth?foo=bar",
			wantOK: true,
			wantCh: Challenge{
				Flags:    "R",
				Response: true,
				Echo:     false,
				StateID:  "SID",
				Username: "",
				Text:     "https://idp.example.com/auth?foo=bar",
				Raw:      "CRV1:R:SID:https://idp.example.com/auth?foo=bar",
			},
			wantSAML: true,
		},
		{
			name:   "AD_RADIUS_MFA_challenge",
			msg:    "AUTH_FAILED,CRV1:R,E:SID:dXNlcg==:Enter OTP",
			wantOK: true,
			wantCh: Challenge{
				Flags:    "R,E",
				Response: true,
				Echo:     true,
				StateID:  "SID",
				Username: "user",
				Text:     "Enter OTP",
				Raw:      "CRV1:R,E:SID:dXNlcg==:Enter OTP",
			},
			wantSAML: false,
		},
		{
			name:   "plain_AUTH_FAILED_not_challenge",
			msg:    "AUTH_FAILED,bad credentials",
			wantOK: false,
		},
		{
			name:   "malformed_CRV1_too_few_fields",
			msg:    "CRV1:R:onlytwo",
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ParseChallenge(tc.msg)
			if ok != tc.wantOK {
				t.Fatalf("ParseChallenge ok = %v, want %v (got=%+v)", ok, tc.wantOK, got)
			}
			if !tc.wantOK {
				return
			}
			if *got != tc.wantCh {
				t.Errorf("ParseChallenge mismatch:\ngot:  %+v\nwant: %+v", *got, tc.wantCh)
			}
			if got.IsSAML() != tc.wantSAML {
				t.Errorf("IsSAML() = %v, want %v", got.IsSAML(), tc.wantSAML)
			}
		})
	}
}

// ============================================================================
// 9. TCP MSS Clamping (mssfix.go)
// ============================================================================

// scratchRFC1071Sum accumulates 16-bit big-endian words into a running 32-bit 1's complement sum.
func scratchRFC1071Sum(sum uint32, b []byte) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

func foldRFC1071(sum uint32) uint16 {
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// computeTCPChecksumV4 computes the TCP checksum from scratch over the IPv4 pseudo-header + TCP segment.
func computeTCPChecksumV4(pkt []byte) uint16 {
	ihl := int(pkt[0]&0x0F) * 4
	tcp := make([]byte, len(pkt)-ihl)
	copy(tcp, pkt[ihl:])
	tcp[16], tcp[17] = 0, 0

	var pseudo [12]byte
	copy(pseudo[0:4], pkt[12:16]) // src IP
	copy(pseudo[4:8], pkt[16:20]) // dst IP
	pseudo[8] = 0
	pseudo[9] = 6 // TCP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcp)))

	var sum uint32
	sum = scratchRFC1071Sum(sum, pseudo[:])
	sum = scratchRFC1071Sum(sum, tcp)
	return foldRFC1071(sum)
}

// computeTCPChecksumV6 computes the TCP checksum from scratch over the IPv6 pseudo-header + TCP segment.
func computeTCPChecksumV6(pkt []byte) uint16 {
	tcp := make([]byte, len(pkt)-40)
	copy(tcp, pkt[40:])
	tcp[16], tcp[17] = 0, 0

	var pseudo [40]byte
	copy(pseudo[0:16], pkt[8:24])   // src IPv6
	copy(pseudo[16:32], pkt[24:40]) // dst IPv6
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(tcp)))
	pseudo[39] = 6 // Next Header = TCP

	var sum uint32
	sum = scratchRFC1071Sum(sum, pseudo[:])
	sum = scratchRFC1071Sum(sum, tcp)
	return foldRFC1071(sum)
}

func buildIPv4TCPSYN(ipOpts []byte, flags uint8, tcpOpts []byte, payload []byte) []byte {
	ihl := 20 + len(ipOpts)
	tcpLen := 20 + len(tcpOpts) + len(payload)
	pkt := make([]byte, ihl+tcpLen)

	// IPv4 header
	pkt[0] = (4 << 4) | uint8(ihl/4)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64 // TTL
	pkt[9] = 6  // TCP
	copy(pkt[12:16], []byte{10, 0, 0, 2})
	copy(pkt[16:20], []byte{93, 184, 216, 34})
	copy(pkt[20:ihl], ipOpts)

	// TCP header
	tcp := pkt[ihl:]
	binary.BigEndian.PutUint16(tcp[0:2], 54321) // src port
	binary.BigEndian.PutUint16(tcp[2:4], 443)   // dst port
	binary.BigEndian.PutUint32(tcp[4:8], 0x11223344)
	tcp[12] = uint8(((20 + len(tcpOpts)) / 4) << 4)
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:20+len(tcpOpts)], tcpOpts)
	copy(tcp[20+len(tcpOpts):], payload)

	csum := computeTCPChecksumV4(pkt)
	binary.BigEndian.PutUint16(tcp[16:18], csum)
	return pkt
}

func buildIPv6TCPSYN(flags uint8, tcpOpts []byte, payload []byte) []byte {
	tcpLen := 20 + len(tcpOpts) + len(payload)
	pkt := make([]byte, 40+tcpLen)

	// IPv6 header
	pkt[0] = 6 << 4
	binary.BigEndian.PutUint16(pkt[4:6], uint16(tcpLen))
	pkt[6] = 6  // Next Header = TCP
	pkt[7] = 64 // Hop Limit
	src := netip.MustParseAddr("2001:db8::10").As16()
	dst := netip.MustParseAddr("2001:db8:ffff::443").As16()
	copy(pkt[8:24], src[:])
	copy(pkt[24:40], dst[:])

	// TCP header
	tcp := pkt[40:]
	binary.BigEndian.PutUint16(tcp[0:2], 49152)
	binary.BigEndian.PutUint16(tcp[2:4], 443)
	binary.BigEndian.PutUint32(tcp[4:8], 0xAABBCCDD)
	tcp[12] = uint8(((20 + len(tcpOpts)) / 4) << 4)
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 64240)
	copy(tcp[20:20+len(tcpOpts)], tcpOpts)
	copy(tcp[20+len(tcpOpts):], payload)

	csum := computeTCPChecksumV6(pkt)
	binary.BigEndian.PutUint16(tcp[16:18], csum)
	return pkt
}

func TestClampTCPMSS_IPv4AndIPv6(t *testing.T) {
	t.Run("IPv4_SYN_clamped_and_checksum_verified", func(t *testing.T) {
		// MSS = 1460 (0x05B4) followed by SACK-Permitted (4,2) and NOPs to 4-byte boundary.
		opts := []byte{
			2, 4, 0x05, 0xB4, // MSS = 1460
			4, 2, // SACK Permitted
			1, 1, // NOP, NOP
		}
		pkt := buildIPv4TCPSYN(nil, 0x02, opts, nil)

		ClampTCPMSS(pkt, 1360)

		gotMSS := binary.BigEndian.Uint16(pkt[20+20+2 : 20+20+4])
		if gotMSS != 1360 {
			t.Errorf("IPv4 MSS = %d, want 1360", gotMSS)
		}
		gotCsum := binary.BigEndian.Uint16(pkt[20+16 : 20+18])
		wantCsum := computeTCPChecksumV4(pkt)
		if gotCsum != wantCsum {
			t.Errorf("IPv4 TCP checksum = 0x%04x, scratch RFC 1071 = 0x%04x", gotCsum, wantCsum)
		}
	})

	t.Run("IPv4_with_IP_options_SYNACK_and_aligned_preceding_options", func(t *testing.T) {
		ipOpts := []byte{1, 1, 1, 1} // 4 bytes IP options -> IHL = 24
		tcpOpts := []byte{
			1, 1, // 2 NOPs (even offset = 2, MSS value stays 16-bit aligned)
			2, 4, 0x05, 0xDC, // MSS = 1500
			3, 3, 7, // Window scale
			0, 0, 0, // EOL + padding
		}
		pkt := buildIPv4TCPSYN(ipOpts, 0x12 /* SYN+ACK */, tcpOpts, []byte{0xDE, 0xAD, 0xBE})

		ClampTCPMSS(pkt, 1280)

		tcpOff := 24
		gotMSS := binary.BigEndian.Uint16(pkt[tcpOff+20+4 : tcpOff+20+6])
		if gotMSS != 1280 {
			t.Errorf("IPv4(IHL=24) MSS = %d, want 1280", gotMSS)
		}
		gotCsum := binary.BigEndian.Uint16(pkt[tcpOff+16 : tcpOff+18])
		wantCsum := computeTCPChecksumV4(pkt)
		if gotCsum != wantCsum {
			t.Errorf("IPv4(IHL=24) TCP checksum = 0x%04x, scratch RFC 1071 = 0x%04x", gotCsum, wantCsum)
		}
	})

	t.Run("IPv6_SYN_clamped_and_checksum_verified", func(t *testing.T) {
		opts := []byte{
			2, 4, 0x05, 0xA0, // MSS = 1440
			4, 2,
			1, 1,
		}
		pkt := buildIPv6TCPSYN(0x02, opts, nil)

		ClampTCPMSS(pkt, 1280)

		gotMSS := binary.BigEndian.Uint16(pkt[40+20+2 : 40+20+4])
		if gotMSS != 1280 {
			t.Errorf("IPv6 MSS = %d, want 1280", gotMSS)
		}
		gotCsum := binary.BigEndian.Uint16(pkt[40+16 : 40+18])
		wantCsum := computeTCPChecksumV6(pkt)
		if gotCsum != wantCsum {
			t.Errorf("IPv6 TCP checksum = 0x%04x, scratch RFC 1071 = 0x%04x", gotCsum, wantCsum)
		}
	})

	t.Run("odd_offset_NOP_before_MSS_checksum_verified", func(t *testing.T) {
		opts := []byte{
			1,                // single NOP -> MSS option starts at odd offset 1
			2, 4, 0x05, 0xB4, // MSS = 1460 (straddles two 16-bit checksum words)
			1, 1, 0, // padding to 8 bytes
		}
		pktV4 := buildIPv4TCPSYN(nil, 0x02, opts, nil)
		ClampTCPMSS(pktV4, 1340)
		if got := binary.BigEndian.Uint16(pktV4[20+20+3 : 20+20+5]); got != 1340 {
			t.Errorf("IPv4 odd-offset MSS = %d, want 1340", got)
		}
		if got, want := binary.BigEndian.Uint16(pktV4[20+16:20+18]), computeTCPChecksumV4(pktV4); got != want {
			t.Errorf("IPv4 odd-offset TCP checksum = 0x%04x, want 0x%04x", got, want)
		}

		pktV6 := buildIPv6TCPSYN(0x02, opts, nil)
		ClampTCPMSS(pktV6, 1280)
		if got := binary.BigEndian.Uint16(pktV6[40+20+3 : 40+20+5]); got != 1280 {
			t.Errorf("IPv6 odd-offset MSS = %d, want 1280", got)
		}
		if got, want := binary.BigEndian.Uint16(pktV6[40+16:40+18]), computeTCPChecksumV6(pktV6); got != want {
			t.Errorf("IPv6 odd-offset TCP checksum = 0x%04x, want 0x%04x", got, want)
		}
	})
}

func TestClampTCPMSS_UntouchedCases(t *testing.T) {
	clone := func(b []byte) []byte {
		c := make([]byte, len(b))
		copy(c, b)
		return c
	}

	opts1460 := []byte{2, 4, 0x05, 0xB4}
	opts1200 := []byte{2, 4, 0x04, 0xB0}

	t.Run("non_SYN_TCP_untouched", func(t *testing.T) {
		pkt := buildIPv4TCPSYN(nil, 0x10 /* ACK only */, opts1460, []byte("data"))
		orig := clone(pkt)
		ClampTCPMSS(pkt, 1200)
		if !bytes.Equal(pkt, orig) {
			t.Error("non-SYN TCP packet was modified")
		}
	})

	t.Run("UDP_IPv4_and_IPv6_untouched", func(t *testing.T) {
		udpV4 := buildIPv4TCPSYN(nil, 0x02, opts1460, nil)
		udpV4[9] = 17 // UDP
		origV4 := clone(udpV4)
		ClampTCPMSS(udpV4, 1200)
		if !bytes.Equal(udpV4, origV4) {
			t.Error("IPv4 UDP packet was modified")
		}

		udpV6 := buildIPv6TCPSYN(0x02, opts1460, nil)
		udpV6[6] = 17 // UDP
		origV6 := clone(udpV6)
		ClampTCPMSS(udpV6, 1200)
		if !bytes.Equal(udpV6, origV6) {
			t.Error("IPv6 UDP packet was modified")
		}
	})

	t.Run("fragmented_IPv4_untouched", func(t *testing.T) {
		frag := buildIPv4TCPSYN(nil, 0x02, opts1460, nil)
		binary.BigEndian.PutUint16(frag[6:8], 0x0008) // non-zero fragment offset
		orig := clone(frag)
		ClampTCPMSS(frag, 1200)
		if !bytes.Equal(frag, orig) {
			t.Error("fragmented IPv4 packet was modified")
		}
	})

	t.Run("SYN_with_MSS_le_maxMSS_untouched", func(t *testing.T) {
		// Equal to maxMSS.
		eqV4 := buildIPv4TCPSYN(nil, 0x02, opts1200, nil)
		origEq := clone(eqV4)
		ClampTCPMSS(eqV4, 1200)
		if !bytes.Equal(eqV4, origEq) {
			t.Error("IPv4 SYN with MSS == maxMSS was modified")
		}

		// Strictly less than maxMSS.
		ltV6 := buildIPv6TCPSYN(0x02, opts1200, nil)
		origLt := clone(ltV6)
		ClampTCPMSS(ltV6, 1360)
		if !bytes.Equal(ltV6, origLt) {
			t.Error("IPv6 SYN with MSS < maxMSS was modified")
		}
	})

	t.Run("zero_maxMSS_and_short_packets_safe", func(t *testing.T) {
		pkt := buildIPv4TCPSYN(nil, 0x02, opts1460, nil)
		orig := clone(pkt)
		ClampTCPMSS(pkt, 0)
		if !bytes.Equal(pkt, orig) {
			t.Error("packet modified when maxMSS == 0")
		}

		short := []byte{0x45, 0x00, 0x00, 0x04}
		origShort := clone(short)
		ClampTCPMSS(short, 1200)
		if !bytes.Equal(short, origShort) {
			t.Error("short packet modified")
		}
	})
}
