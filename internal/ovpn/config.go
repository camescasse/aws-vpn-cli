package ovpn

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Proto identifies the OpenVPN transport protocol and optional IP family.
type Proto string

const (
	ProtoUDP  Proto = "udp"
	ProtoUDP4 Proto = "udp4"
	ProtoUDP6 Proto = "udp6"
	ProtoTCP  Proto = "tcp"
	ProtoTCP4 Proto = "tcp4"
	ProtoTCP6 Proto = "tcp6"
)

func (p Proto) IsTCP() bool {
	return p == ProtoTCP || p == ProtoTCP4 || p == ProtoTCP6
}

func (p Proto) IsUDP() bool {
	return !p.IsTCP()
}

func (p Proto) Network() string {
	switch p {
	case ProtoUDP4:
		return "udp4"
	case ProtoUDP6:
		return "udp6"
	case ProtoTCP:
		return "tcp"
	case ProtoTCP4:
		return "tcp4"
	case ProtoTCP6:
		return "tcp6"
	default:
		return "udp"
	}
}

func (p Proto) IPNetwork() string {
	switch p {
	case ProtoUDP4, ProtoTCP4:
		return "ip4"
	case ProtoUDP6, ProtoTCP6:
		return "ip6"
	default:
		return "ip"
	}
}

// Remote represents a single `remote` entry in an .ovpn configuration.
type Remote struct {
	Host  string
	Port  uint16
	Proto Proto // Optional per-remote override; empty falls back to Config.Proto.
}

// X509VerifyMode corresponds to the optional second parameter of `verify-x509-name`.
type X509VerifyMode string

const (
	X509VerifySubject    X509VerifyMode = "subject"
	X509VerifyName       X509VerifyMode = "name"
	X509VerifyNamePrefix X509VerifyMode = "name-prefix"
)

// VerifyX509Name holds a `verify-x509-name` directive.
type VerifyX509Name struct {
	Name string
	Mode X509VerifyMode
}

// AuthMode describes the effective client authentication mode(s) configured by a profile.
type AuthMode string

const (
	AuthModeSAML       AuthMode = "saml"
	AuthModeUserPass   AuthMode = "user-pass"
	AuthModeMutualTLS  AuthMode = "mutual-tls"
	AuthModeMutualSAML AuthMode = "mutual-tls+saml"
	AuthModeMutualUser AuthMode = "mutual-tls+user-pass"
)

// Config holds the parsed OpenVPN configuration tailored for AWS Client VPN.
type Config struct {
	Remotes              []Remote
	Proto                Proto
	DefaultPort          uint16
	RemoteRandom         bool
	RemoteRandomHostname bool

	// Cryptography & TLS
	Cipher        string
	DataCiphers   []string
	CAPEM         []byte
	CertPEM       []byte
	KeyPEM        []byte
	RemoteCertTLS string // Always "server" after ParseConfig.
	VerifyX509    *VerifyX509Name
	TLSMinVersion uint16 // tls.VersionTLS12 or tls.VersionTLS13.

	// LocalOptions holds routing and DNS directives from the profile (route,
	// route-ipv6, redirect-gateway, ifconfig-ipv6, route-gateway, dhcp-option).
	// The client applies them together with the options that the server pushes.
	LocalOptions []string

	// Authentication
	AuthUserPass bool
	AuthFederate bool

	// Session & Tunnel parameters
	RenegSec     int // Default 3600; 0 disables periodic renegotiation.
	Ping         int
	PingRestart  int
	TunMTU       int
	MSSFix       int // 0 disables clamping; default 1450.
	Topology     string
	ExplicitExit int
}

// EffectiveAuthMode returns the authentication mode combination required by this config.
func (c *Config) EffectiveAuthMode() AuthMode {
	hasMTLS := len(c.CertPEM) > 0 && len(c.KeyPEM) > 0
	switch {
	case hasMTLS && c.AuthFederate:
		return AuthModeMutualSAML
	case hasMTLS && c.AuthUserPass:
		return AuthModeMutualUser
	case c.AuthFederate:
		return AuthModeSAML
	case c.AuthUserPass:
		return AuthModeUserPass
	default:
		return AuthModeMutualTLS
	}
}

// AllowedCiphers returns the prioritized list of supported AEAD data ciphers.
func (c *Config) AllowedCiphers() []string {
	var raw []string
	if len(c.DataCiphers) > 0 {
		raw = append(raw, c.DataCiphers...)
	}
	if c.Cipher != "" {
		raw = append(raw, c.Cipher)
	}
	// Always advertise standard AWS Client VPN AEAD ciphers if none explicitly specified,
	// or append supported AEAD fallbacks for NCP negotiation.
	defaults := []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"}
	if len(raw) == 0 {
		return defaults
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, name := range raw {
		upper := strings.ToUpper(strings.TrimSpace(name))
		if !IsSupportedCipher(upper) {
			continue
		}
		if _, ok := seen[upper]; ok {
			continue
		}
		seen[upper] = struct{}{}
		out = append(out, upper)
	}
	if len(out) == 0 {
		return defaults
	}
	return out
}

// IsSupportedCipher reports whether the named OpenVPN data-channel cipher is supported.
func IsSupportedCipher(name string) bool {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305":
		return true
	default:
		return false
	}
}

var forbiddenScriptDirectives = map[string]struct{}{
	"up":                    {},
	"down":                  {},
	"route-up":              {},
	"route-pre-down":        {},
	"ipchange":              {},
	"client-connect":        {},
	"client-disconnect":     {},
	"learn-address":         {},
	"auth-user-pass-verify": {},
	"tls-verify":            {},
	"plugin":                {},
}

var unsupportedDirectives = map[string]string{
	"tls-auth":     "tls-auth is not used by AWS Client VPN and is unsupported",
	"tls-crypt":    "tls-crypt is not used by AWS Client VPN and is unsupported",
	"tls-crypt-v2": "tls-crypt-v2 is not used by AWS Client VPN and is unsupported",
	"http-proxy":   "http-proxy is not supported",
	"socks-proxy":  "socks-proxy is not supported",

	// The client cannot obey these directives. A silent skip would change the
	// routing or the server checks that the profile author expects.
	"pull-filter":      "pull-filter is not supported",
	"route-nopull":     "route-nopull is not supported",
	"route-noexec":     "route-noexec is not supported",
	"redirect-private": "redirect-private is not supported",
	"tls-cipher":       "tls-cipher is not supported",
	"tls-ciphersuites": "tls-ciphersuites is not supported",
	"tls-groups":       "tls-groups is not supported",
	"tls-version-max":  "tls-version-max is not supported",
	"verify-hash":      "verify-hash is not supported",
	"peer-fingerprint": "peer-fingerprint is not supported",
	"crl-verify":       "crl-verify is not supported",
	"remote-cert-eku":  "remote-cert-eku is not supported (remote-cert-tls server is always applied)",
	"remote-cert-ku":   "remote-cert-ku is not supported (remote-cert-tls server is always applied)",
	"ns-cert-type":     "ns-cert-type is not supported (remote-cert-tls server is always applied)",
	"capath":           "capath is not supported",
	"pkcs12":           "pkcs12 is not supported",
	"extra-certs":      "extra-certs is not supported",
}

// ErrNoServerName is returned by CheckServerIdentity for a profile that does
// not pin the server certificate name.
var ErrNoServerName = errors.New("profile has no verify-x509-name directive; the server certificate name must be pinned")

// CheckServerIdentity reports whether the profile pins the server identity.
// The CA alone is not sufficient: AWS profiles frequently contain a public CA.
func (c *Config) CheckServerIdentity() error {
	if c.VerifyX509 == nil || strings.TrimSpace(c.VerifyX509.Name) == "" {
		return ErrNoServerName
	}
	return nil
}

// TrustFingerprint returns a stable SHA-256 digest of the parts of the profile
// that decide where traffic goes: the remotes, the CA, the server name checks
// and the local routing and DNS options. Client certificates, keys and tuning
// options are not included.
func (c *Config) TrustFingerprint() string {
	h := sha256.New()
	h.Write([]byte("aws-vpn-cli-trust-v1\n"))

	remotes := make([]string, 0, len(c.Remotes))
	for _, r := range c.Remotes {
		remotes = append(remotes, fmt.Sprintf("remote %s %d %s\n", strings.ToLower(r.Host), r.Port, r.Proto))
	}
	sort.Strings(remotes)
	for _, r := range remotes {
		h.Write([]byte(r))
	}

	rest := c.CAPEM
	decoded := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		decoded = true
		sum := sha256.Sum256(block.Bytes)
		h.Write([]byte("ca " + hex.EncodeToString(sum[:]) + "\n"))
	}
	if !decoded {
		sum := sha256.Sum256(bytes.TrimSpace(c.CAPEM))
		h.Write([]byte("ca-raw " + hex.EncodeToString(sum[:]) + "\n"))
	}

	fmt.Fprintf(h, "remote-cert-tls %s\n", c.RemoteCertTLS)
	if c.VerifyX509 != nil {
		fmt.Fprintf(h, "verify-x509-name %q %s\n", c.VerifyX509.Name, c.VerifyX509.Mode)
	}
	fmt.Fprintf(h, "tls-min %d\n", c.TLSMinVersion)
	for _, opt := range c.LocalOptions {
		fmt.Fprintf(h, "local %q\n", strings.Join(strings.Fields(opt), " "))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ParseConfig parses an .ovpn configuration string. External file references for
// ca/cert/key are rejected here; call InlineExternalFiles on the unprivileged client
// side first if the profile references files on disk.
func ParseConfig(raw string) (*Config, error) {
	cfg := &Config{
		Proto:       ProtoUDP,
		DefaultPort: 1194,
		RenegSec:    3600,
		TunMTU:      1500,
		MSSFix:      1450,
		Topology:    "subnet",
		// The server certificate must always have the server EKU.
		RemoteCertTLS: "server",
		TLSMinVersion: tls.VersionTLS12,
	}

	scanner := bufio.NewScanner(strings.NewReader(raw))
	// Allow generous lines (e.g., long inline blocks or comments).
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var (
		inBlock   string
		blockBuf  bytes.Buffer
		lineNum   int
		renegSet  bool
		explicitP bool
	)

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		if inBlock != "" {
			endTag := "</" + inBlock + ">"
			if strings.EqualFold(line, endTag) {
				content := bytes.TrimSpace(blockBuf.Bytes())
				if len(content) > 0 {
					content = append(content, '\n')
				}
				switch inBlock {
				case "ca":
					cfg.CAPEM = append([]byte(nil), content...)
				case "cert":
					cfg.CertPEM = append([]byte(nil), content...)
				case "key":
					cfg.KeyPEM = append([]byte(nil), content...)
				}
				inBlock = ""
				blockBuf.Reset()
				continue
			}
			blockBuf.WriteString(scanner.Text())
			blockBuf.WriteByte('\n')
			continue
		}

		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		// Inline XML-like block start, e.g. <ca>, <cert>, <key>
		if strings.HasPrefix(line, "<") && strings.HasSuffix(line, ">") && !strings.HasPrefix(line, "</") {
			tag := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch tag {
			case "ca", "cert", "key":
				inBlock = tag
				blockBuf.Reset()
				continue
			case "tls-auth", "tls-crypt", "tls-crypt-v2":
				return nil, fmt.Errorf("line %d: inline <%s> block is not supported (not used by AWS Client VPN)", lineNum, tag)
			default:
				return nil, fmt.Errorf("line %d: unsupported inline block <%s>", lineNum, tag)
			}
		}

		args, err := splitDirectiveLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNum, err)
		}
		if len(args) == 0 {
			continue
		}

		dir := strings.ToLower(args[0])
		if _, forbidden := forbiddenScriptDirectives[dir]; forbidden {
			return nil, fmt.Errorf("line %d: directive %q is disallowed for security", lineNum, dir)
		}
		if reason, unsupported := unsupportedDirectives[dir]; unsupported {
			return nil, fmt.Errorf("line %d: %s", lineNum, reason)
		}

		switch dir {
		case "client", "tls-client", "nobind", "persist-key", "persist-tun",
			"resolv-retry", "verb", "mute", "auth-nocache", "auth-retry",
			"float", "sndbuf", "rcvbuf", "hand-window", "server-poll-timeout",
			"inactive", "script-security", "ignore-unknown-option", "pull",
			"block-outside-dns":
			// Accepted / benign client directives. block-outside-dns applies
			// to Windows only; OpenVPN also ignores it on other systems.

		case "route", "route-ipv6", "redirect-gateway", "ifconfig-ipv6", "route-gateway", "dhcp-option":
			if len(args) < 2 {
				return nil, fmt.Errorf("line %d: %s requires an argument", lineNum, dir)
			}
			for _, a := range args[1:] {
				if strings.EqualFold(a, "net_gateway") {
					return nil, fmt.Errorf("line %d: %s with net_gateway is not supported", lineNum, dir)
				}
			}
			cfg.LocalOptions = append(cfg.LocalOptions, dir+" "+quoteDirectiveArgs(args[1:]))

		case "tls-version-min":
			if len(args) < 2 {
				return nil, fmt.Errorf("line %d: tls-version-min requires a version", lineNum)
			}
			switch args[1] {
			case "1.0", "1.1", "1.2":
				// TLS 1.2 is already the minimum.
			case "1.3":
				cfg.TLSMinVersion = tls.VersionTLS13
			default:
				return nil, fmt.Errorf("line %d: unsupported tls-version-min %q", lineNum, args[1])
			}

		case "dev", "dev-type":
			if len(args) < 2 {
				return nil, fmt.Errorf("line %d: %s requires an argument", lineNum, dir)
			}
			dev := strings.ToLower(args[1])
			if strings.HasPrefix(dev, "tap") {
				return nil, fmt.Errorf("line %d: TAP device %q is unsupported; only TUN is supported", lineNum, args[1])
			}

		case "proto":
			if len(args) < 2 {
				return nil, fmt.Errorf("line %d: proto requires an argument", lineNum)
			}
			p, err := parseProto(args[1])
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNum, err)
			}
			cfg.Proto = p
			explicitP = true

		case "port", "rport":
			if len(args) < 2 {
				return nil, fmt.Errorf("line %d: %s requires a port", lineNum, dir)
			}
			p, err := parsePort(args[1])
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNum, err)
			}
			cfg.DefaultPort = p

		case "remote":
			if len(args) < 2 {
				return nil, fmt.Errorf("line %d: remote requires a host", lineNum)
			}
			rem := Remote{Host: args[1]}
			if len(args) >= 3 {
				p, err := parsePort(args[2])
				if err != nil {
					return nil, fmt.Errorf("line %d: remote port: %w", lineNum, err)
				}
				rem.Port = p
			}
			if len(args) >= 4 {
				pr, err := parseProto(args[3])
				if err != nil {
					return nil, fmt.Errorf("line %d: remote proto: %w", lineNum, err)
				}
				rem.Proto = pr
			}
			cfg.Remotes = append(cfg.Remotes, rem)

		case "remote-random":
			cfg.RemoteRandom = true

		case "remote-random-hostname":
			cfg.RemoteRandomHostname = true

		case "cipher":
			if len(args) < 2 {
				return nil, fmt.Errorf("line %d: cipher requires an argument", lineNum)
			}
			cfg.Cipher = strings.ToUpper(args[1])

		case "data-ciphers", "ncp-ciphers":
			if len(args) < 2 {
				return nil, fmt.Errorf("line %d: %s requires an argument", lineNum, dir)
			}
			for _, part := range strings.Split(args[1], ":") {
				part = strings.ToUpper(strings.TrimSpace(part))
				if part != "" {
					cfg.DataCiphers = append(cfg.DataCiphers, part)
				}
			}

		case "remote-cert-tls":
			if len(args) < 2 {
				return nil, fmt.Errorf("line %d: remote-cert-tls requires an argument", lineNum)
			}
			if !strings.EqualFold(args[1], "server") {
				return nil, fmt.Errorf("line %d: unsupported remote-cert-tls %q (only \"server\" is supported)", lineNum, args[1])
			}
			cfg.RemoteCertTLS = "server"

		case "verify-x509-name":
			if len(args) < 2 {
				return nil, fmt.Errorf("line %d: verify-x509-name requires a name", lineNum)
			}
			mode := X509VerifySubject
			if len(args) >= 3 {
				switch strings.ToLower(args[2]) {
				case "subject":
					mode = X509VerifySubject
				case "name":
					mode = X509VerifyName
				case "name-prefix":
					mode = X509VerifyNamePrefix
				default:
					return nil, fmt.Errorf("line %d: unsupported verify-x509-name type %q", lineNum, args[2])
				}
			}
			cfg.VerifyX509 = &VerifyX509Name{Name: args[1], Mode: mode}

		case "auth-user-pass":
			cfg.AuthUserPass = true

		case "auth-federate":
			cfg.AuthFederate = true

		case "reneg-sec":
			if len(args) < 2 {
				return nil, fmt.Errorf("line %d: reneg-sec requires seconds", lineNum)
			}
			v, err := strconv.Atoi(args[1])
			if err != nil || v < 0 {
				return nil, fmt.Errorf("line %d: invalid reneg-sec %q", lineNum, args[1])
			}
			cfg.RenegSec = v
			renegSet = true

		case "ping":
			if len(args) < 2 {
				return nil, fmt.Errorf("line %d: ping requires seconds", lineNum)
			}
			v, err := strconv.Atoi(args[1])
			if err != nil || v < 0 {
				return nil, fmt.Errorf("line %d: invalid ping %q", lineNum, args[1])
			}
			cfg.Ping = v

		case "ping-restart":
			if len(args) < 2 {
				return nil, fmt.Errorf("line %d: ping-restart requires seconds", lineNum)
			}
			v, err := strconv.Atoi(args[1])
			if err != nil || v < 0 {
				return nil, fmt.Errorf("line %d: invalid ping-restart %q", lineNum, args[1])
			}
			cfg.PingRestart = v

		case "keepalive":
			if len(args) < 3 {
				return nil, fmt.Errorf("line %d: keepalive requires interval and timeout", lineNum)
			}
			interval, err1 := strconv.Atoi(args[1])
			timeout, err2 := strconv.Atoi(args[2])
			if err1 != nil || err2 != nil || interval < 0 || timeout < 0 {
				return nil, fmt.Errorf("line %d: invalid keepalive values", lineNum)
			}
			cfg.Ping = interval
			cfg.PingRestart = timeout

		case "tun-mtu":
			if len(args) < 2 {
				return nil, fmt.Errorf("line %d: tun-mtu requires a value", lineNum)
			}
			v, err := strconv.Atoi(args[1])
			if err != nil || v < 576 || v > 65535 {
				return nil, fmt.Errorf("line %d: invalid tun-mtu %q", lineNum, args[1])
			}
			cfg.TunMTU = v

		case "mssfix":
			if len(args) == 1 {
				cfg.MSSFix = 1450
			} else {
				v, err := strconv.Atoi(args[1])
				if err != nil || v < 0 || v > 65535 {
					return nil, fmt.Errorf("line %d: invalid mssfix %q", lineNum, args[1])
				}
				cfg.MSSFix = v
			}

		case "topology":
			if len(args) < 2 {
				return nil, fmt.Errorf("line %d: topology requires an argument", lineNum)
			}
			cfg.Topology = strings.ToLower(args[1])

		case "explicit-exit-notify":
			cfg.ExplicitExit = 1
			if len(args) >= 2 {
				if v, err := strconv.Atoi(args[1]); err == nil && v >= 0 {
					cfg.ExplicitExit = v
				}
			}

		case "comp-lzo", "compress":
			if len(args) >= 2 && (strings.EqualFold(args[1], "no") || strings.EqualFold(args[1], "stub") || strings.EqualFold(args[1], "stub-v2")) {
				// No actual compression requested.
			} else if len(args) == 1 && dir == "compress" {
				// `compress` with no arg enables framing only; ignore for AWS profiles.
			} else {
				return nil, fmt.Errorf("line %d: compression (%s) is unsupported", lineNum, line)
			}

		case "ca", "cert", "key":
			return nil, fmt.Errorf("line %d: external %s file reference must be inlined before parsing", lineNum, dir)

		default:
			// Ignore unknown benign options so minor OpenVPN profile additions don't break users.
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan config: %w", err)
	}
	if inBlock != "" {
		return nil, fmt.Errorf("unterminated inline <%s> block", inBlock)
	}

	// Fill defaults for remotes.
	if len(cfg.Remotes) == 0 {
		return nil, errors.New("config has no remote directive")
	}
	for i := range cfg.Remotes {
		if cfg.Remotes[i].Port == 0 {
			cfg.Remotes[i].Port = cfg.DefaultPort
		}
		if cfg.Remotes[i].Proto == "" {
			cfg.Remotes[i].Proto = cfg.Proto
		}
	}
	if !explicitP && cfg.Remotes[0].Proto != "" {
		cfg.Proto = cfg.Remotes[0].Proto
	}

	if len(cfg.CAPEM) == 0 {
		return nil, errors.New("config missing <ca> certificate")
	}
	if (len(cfg.CertPEM) > 0) != (len(cfg.KeyPEM) > 0) {
		return nil, errors.New("config must specify both <cert> and <key> for mutual TLS")
	}
	if !cfg.AuthFederate && !cfg.AuthUserPass && len(cfg.CertPEM) == 0 {
		return nil, errors.New("config specifies no authentication method (need auth-federate, auth-user-pass, or <cert>/<key>)")
	}
	// If SAML federated auth is enabled and reneg-sec was not explicitly specified,
	// AWS SAML assertions cannot be silently renegotiated; default to 0.
	if cfg.AuthFederate && !renegSet {
		cfg.RenegSec = 0
	}
	// Validate cipher if explicitly specified without data-ciphers.
	if cfg.Cipher != "" && len(cfg.DataCiphers) == 0 && !IsSupportedCipher(cfg.Cipher) {
		return nil, fmt.Errorf("unsupported cipher %q (supported: AES-256-GCM, AES-128-GCM, CHACHA20-POLY1305)", cfg.Cipher)
	}

	return cfg, nil
}

// InlineExternalFiles rewrites external `ca`, `cert`, and `key` file directives into
// inline <ca>/<cert>/<key> blocks, resolving relative paths against baseDir.
// This should be called by the unprivileged CLI before sending a profile to the root daemon.
func InlineExternalFiles(raw string, baseDir string) (string, error) {
	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var (
		out     strings.Builder
		inBlock string
		lineNum int
	)

	for scanner.Scan() {
		lineNum++
		orig := scanner.Text()
		trimmed := strings.TrimSpace(orig)

		if inBlock != "" {
			out.WriteString(orig)
			out.WriteByte('\n')
			if strings.EqualFold(trimmed, "</"+inBlock+">") {
				inBlock = ""
			}
			continue
		}

		if strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">") && !strings.HasPrefix(trimmed, "</") {
			inBlock = strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			out.WriteString(orig)
			out.WriteByte('\n')
			continue
		}

		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			out.WriteString(orig)
			out.WriteByte('\n')
			continue
		}

		args, err := splitDirectiveLine(trimmed)
		if err != nil {
			return "", fmt.Errorf("line %d: %w", lineNum, err)
		}
		if len(args) >= 2 {
			dir := strings.ToLower(args[0])
			if dir == "ca" || dir == "cert" || dir == "key" {
				filePath := args[1]
				if !filepath.IsAbs(filePath) && baseDir != "" {
					filePath = filepath.Join(baseDir, filePath)
				}
				data, err := os.ReadFile(filePath)
				if err != nil {
					return "", fmt.Errorf("line %d: read %s file %q: %w", lineNum, dir, filePath, err)
				}
				out.WriteString("<" + dir + ">\n")
				out.Write(bytes.TrimSpace(data))
				out.WriteString("\n</" + dir + ">\n")
				continue
			}
		}

		out.WriteString(orig)
		out.WriteByte('\n')
	}

	if err := scanner.Err(); err != nil {
		return "", err
	}
	return out.String(), nil
}

// quoteDirectiveArgs joins args into one option string that splitDirectiveLine
// can parse again.
func quoteDirectiveArgs(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		if a == "" || strings.ContainsAny(a, " \t\"'\\#;,") {
			a = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(a) + `"`
		}
		out[i] = a
	}
	return strings.Join(out, " ")
}

func parseProto(s string) (Proto, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "udp":
		return ProtoUDP, nil
	case "udp4":
		return ProtoUDP4, nil
	case "udp6":
		return ProtoUDP6, nil
	case "tcp", "tcp-client":
		return ProtoTCP, nil
	case "tcp4", "tcp4-client":
		return ProtoTCP4, nil
	case "tcp6", "tcp6-client":
		return ProtoTCP6, nil
	default:
		return "", fmt.Errorf("unsupported proto %q", s)
	}
}

func parsePort(s string) (uint16, error) {
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 || v > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return uint16(v), nil
}

// splitDirectiveLine tokenizes an OpenVPN config line respecting single/double quotes
// and backslash escapes, stopping at unquoted '#' or ';' comments.
func splitDirectiveLine(line string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	var quote byte

	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			if ch == '\\' && quote == '"' && i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
				continue
			}
			if ch == quote {
				quote = 0
				continue
			}
			cur.WriteByte(ch)
			continue
		}

		switch ch {
		case '#', ';':
			if !inToken {
				return args, nil
			}
			// Inside a token, OpenVPN only treats '#' or ';' as comment at token boundary.
			cur.WriteByte(ch)
		case ' ', '\t':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		case '"', '\'':
			quote = ch
			inToken = true
		case '\\':
			if i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
				inToken = true
			}
		default:
			cur.WriteByte(ch)
			inToken = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote")
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}
