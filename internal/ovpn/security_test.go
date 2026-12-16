package ovpn

import (
	"crypto/tls"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

const secureBase = "remote vpn.example.com 443\nauth-federate\nverify-x509-name vpn.example.com name\n<ca>\n" + testDummyCAPEM + "</ca>\n"

func TestParseConfig_RejectsDirectivesItCannotObey(t *testing.T) {
	for _, dir := range []string{
		"pull-filter ignore redirect-gateway",
		"route-nopull",
		"route-noexec",
		"redirect-private",
		"tls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384",
		"tls-ciphersuites TLS_AES_256_GCM_SHA384",
		"tls-version-max 1.2",
		"verify-hash AA:BB",
		"peer-fingerprint AA:BB",
		"crl-verify crl.pem",
		"remote-cert-eku clientAuth",
		"ns-cert-type server",
		"remote-cert-tls client",
		"tls-version-min 9.9",
		"route 10.0.0.0 255.0.0.0 net_gateway",
	} {
		t.Run(dir, func(t *testing.T) {
			if _, err := ParseConfig(dir + "\n" + secureBase); err == nil {
				t.Fatalf("ParseConfig accepted %q", dir)
			}
		})
	}
}

func TestParseConfig_ServerChecksAreAlwaysOn(t *testing.T) {
	cfg, err := ParseConfig(secureBase)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if cfg.RemoteCertTLS != "server" {
		t.Fatalf("RemoteCertTLS = %q, want server without the directive", cfg.RemoteCertTLS)
	}
	if cfg.TLSMinVersion != tls.VersionTLS12 {
		t.Fatalf("TLSMinVersion = %#x, want TLS 1.2", cfg.TLSMinVersion)
	}
	if err := cfg.CheckServerIdentity(); err != nil {
		t.Fatalf("CheckServerIdentity: %v", err)
	}

	noName := strings.Replace(secureBase, "verify-x509-name vpn.example.com name\n", "", 1)
	cfg, err = ParseConfig(noName)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if err := cfg.CheckServerIdentity(); !errors.Is(err, ErrNoServerName) {
		t.Fatalf("CheckServerIdentity = %v, want ErrNoServerName", err)
	}

	cfg, err = ParseConfig("tls-version-min 1.3 or-highest\n" + secureBase)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if cfg.TLSMinVersion != tls.VersionTLS13 {
		t.Fatalf("TLSMinVersion = %#x, want TLS 1.3", cfg.TLSMinVersion)
	}
	tlsCfg, err := BuildTLSConfig(&Config{CAPEM: newTestPKI(t, "ca").caPEM, TLSMinVersion: tls.VersionTLS13}, "")
	if err != nil {
		t.Fatalf("BuildTLSConfig: %v", err)
	}
	if tlsCfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("tls.Config.MinVersion = %#x, want TLS 1.3", tlsCfg.MinVersion)
	}
}

func TestLocalRoutingOptionsAreApplied(t *testing.T) {
	raw := strings.Join([]string{
		"redirect-gateway def1",
		"route 10.99.0.0 255.255.0.0",
		"ifconfig-ipv6 fd15:53b6:dead::2/64 fd15:53b6:dead::1",
		"route-ipv6 2000::/4",
		"dhcp-option DNS 10.99.0.2",
		"block-outside-dns",
	}, "\n") + "\n" + secureBase

	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if len(cfg.LocalOptions) != 5 {
		t.Fatalf("LocalOptions = %q, want 5 entries", cfg.LocalOptions)
	}

	// The client puts the profile options before the pushed options.
	var acc PushAccumulator
	if _, err := acc.AddPushReply("PUSH_REPLY,route 10.50.0.0 255.255.0.0,ifconfig 10.8.0.2 255.255.255.0,topology subnet"); err != nil {
		t.Fatalf("AddPushReply: %v", err)
	}
	acc.options = append(append([]string(nil), cfg.LocalOptions...), acc.options...)
	push, err := acc.Build("subnet")
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	if !push.RedirectGatewayV4 {
		t.Error("the local redirect-gateway was not applied")
	}
	if len(push.RoutesV4) != 2 || push.RoutesV4[0].Prefix != netip.MustParsePrefix("10.99.0.0/16") {
		t.Errorf("RoutesV4 = %v, want the local route first", push.RoutesV4)
	}
	if len(push.RoutesV6) != 1 || push.RoutesV6[0].Prefix != netip.MustParsePrefix("2000::/4") {
		t.Errorf("RoutesV6 = %v, want 2000::/4", push.RoutesV6)
	}
	if push.IPv6Prefix != netip.MustParsePrefix("fd15:53b6:dead::2/64") {
		t.Errorf("IPv6Prefix = %v", push.IPv6Prefix)
	}
	if len(push.DNSServers) != 1 || push.DNSServers[0] != netip.MustParseAddr("10.99.0.2") {
		t.Errorf("DNSServers = %v", push.DNSServers)
	}
}

func TestTrustFingerprint(t *testing.T) {
	parse := func(raw string) *Config {
		t.Helper()
		cfg, err := ParseConfig(raw)
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		return cfg
	}
	base := parse(secureBase).TrustFingerprint()
	if len(base) != 64 {
		t.Fatalf("fingerprint = %q, want 64 hex characters", base)
	}

	same := []string{
		// Tuning options, comments and client credentials do not change the approval.
		"# a comment\nverb 3\nreneg-sec 0\nmssfix 1300\n" + secureBase,
		secureBase + "<cert>\n" + testDummyCertPEM + "</cert>\n<key>\n" + testDummyKeyPEM + "</key>\n",
	}
	for i, raw := range same {
		if got := parse(raw).TrustFingerprint(); got != base {
			t.Errorf("same[%d]: fingerprint changed", i)
		}
	}

	otherCA := strings.Replace(secureBase, "DUMMYCA", "OTHERCA", 1)
	different := map[string]string{
		"remote host":      strings.Replace(secureBase, "vpn.example.com 443", "evil.example.net 443", 1),
		"remote port":      strings.Replace(secureBase, "vpn.example.com 443", "vpn.example.com 1194", 1),
		"added remote":     "remote evil.example.net 443\n" + secureBase,
		"server name":      strings.Replace(secureBase, "verify-x509-name vpn.example.com name", "verify-x509-name evil.example.net name", 1),
		"server name mode": strings.Replace(secureBase, "verify-x509-name vpn.example.com name", "verify-x509-name vpn.example.com name-prefix", 1),
		"ca":               otherCA,
		"local dns":        "dhcp-option DNS 203.0.113.53\n" + secureBase,
		"local route":      "route 0.0.0.0 0.0.0.0\n" + secureBase,
	}
	for name, raw := range different {
		if got := parse(raw).TrustFingerprint(); got == base {
			t.Errorf("%s: fingerprint did not change", name)
		}
	}
}

func TestCipherAllowedAndRedaction(t *testing.T) {
	cfg, err := ParseConfig("cipher AES-256-GCM\n" + secureBase)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if !cipherAllowed(cfg, "aes-256-gcm") {
		t.Error("the profile cipher must be allowed")
	}
	if cipherAllowed(cfg, "AES-128-GCM") {
		t.Error("a supported cipher that the profile does not list must be rejected")
	}
	if cipherAllowed(cfg, "AES-256-CBC") {
		t.Error("an unsupported cipher must be rejected")
	}

	if got := redactPushOption("auth-token SESS_ID_AT_secret"); strings.Contains(got, "secret") {
		t.Errorf("redactPushOption leaked the token: %q", got)
	}
	if got := redactPushOption("peer-id 7"); got != "peer-id 7" {
		t.Errorf("redactPushOption changed a harmless option: %q", got)
	}
}
