package ovpn

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Route represents a pushed IPv4 or IPv6 route.
type Route struct {
	Prefix  netip.Prefix
	Gateway netip.Addr // Optional override gateway.
	Metric  int
}

// PushConfig holds all network and session options received in PUSH_REPLY message(s).
type PushConfig struct {
	Topology          string // "subnet", "net30", "p2p"
	IPv4Prefix        netip.Prefix
	IPv4Peer          netip.Addr
	IPv6Prefix        netip.Prefix
	IPv6Peer          netip.Addr
	RouteGateway      netip.Addr
	RoutesV4          []Route
	RoutesV6          []Route
	RedirectGatewayV4 bool
	RedirectGatewayV6 bool
	DNSServers        []netip.Addr
	DNSDomains        []string
	HasPeerID         bool
	PeerID            uint32
	Cipher            string
	KeyDerivation     string // "" (classic PRF) or "tls-ekm"
	Ping              int
	PingRestart       int
	TunMTU            int
	AuthToken         string
	AuthTokenUser     string
	Banners           []string
	RawOptions        []string
}

// TunnelMode returns "full" if a default route / redirect-gateway was pushed, otherwise "split".
func (p *PushConfig) TunnelMode() string {
	if p.RedirectGatewayV4 || p.RedirectGatewayV6 {
		return "full"
	}
	for _, r := range p.RoutesV4 {
		if r.Prefix.Bits() == 0 {
			return "full"
		}
	}
	for _, r := range p.RoutesV6 {
		if r.Prefix.Bits() == 0 {
			return "full"
		}
	}
	return "split"
}

// Challenge represents a parsed OpenVPN CRV1 dynamic challenge (used by AWS Client VPN
// for both SAML 2.0 browser redirects and Active Directory RADIUS MFA prompts).
type Challenge struct {
	Flags    string // e.g. "R", "R,E"
	Echo     bool   // 'E' flag: echo user input
	Response bool   // 'R' flag: response required
	StateID  string // Opaque server session/state ID to echo back in CRV1::<StateID>::<resp>
	Username string // Decoded username from base64 field (if present)
	Text     string // SAML IdP URL (https://...) or MFA prompt text
	Raw      string // Full raw CRV1 payload
}

// IsSAML reports whether this CRV1 challenge carries an HTTP(S) SAML redirect URL.
func (c *Challenge) IsSAML() bool {
	return strings.HasPrefix(c.Text, "https://") || strings.HasPrefix(c.Text, "http://")
}

// ParseChallenge parses a CRV1 challenge string (with or without leading "AUTH_FAILED,").
func ParseChallenge(msg string) (*Challenge, bool) {
	raw := strings.TrimSpace(msg)
	if strings.HasPrefix(raw, "AUTH_FAILED,") {
		raw = strings.TrimPrefix(raw, "AUTH_FAILED,")
	}
	if !strings.HasPrefix(raw, "CRV1:") {
		return nil, false
	}

	rest := strings.TrimPrefix(raw, "CRV1:")
	parts := strings.SplitN(rest, ":", 4)
	if len(parts) < 3 {
		return nil, false
	}

	ch := &Challenge{
		Flags:   parts[0],
		StateID: parts[1],
		Raw:     raw,
	}
	for _, f := range strings.Split(ch.Flags, ",") {
		switch strings.TrimSpace(f) {
		case "E":
			ch.Echo = true
		case "R":
			ch.Response = true
		}
	}

	if len(parts) == 3 {
		ch.Text = parts[2]
		return ch, true
	}

	// Standard 5-field format: CRV1:<flags>:<state_id>:<username_b64>:<challenge_text>
	// Also handle 4-field URL form: CRV1:<flags>:<state_id>:https://...
	if (parts[2] == "https" || parts[2] == "http") && strings.HasPrefix(parts[3], "//") {
		ch.Text = parts[2] + ":" + parts[3]
	} else {
		if parts[2] != "" {
			if decoded, err := base64.StdEncoding.DecodeString(parts[2]); err == nil {
				ch.Username = string(decoded)
			} else {
				ch.Username = parts[2]
			}
		}
		ch.Text = parts[3]
	}

	return ch, true
}

// PushAccumulator collects one or more PUSH_REPLY messages (handling push-continuation).
type PushAccumulator struct {
	options []string
	done    bool
}

// AddPushReply feeds a single "PUSH_REPLY,..." control message and returns true when
// all continuations have been received.
func (a *PushAccumulator) AddPushReply(msg string) (bool, error) {
	if !strings.HasPrefix(msg, "PUSH_REPLY") {
		return false, fmt.Errorf("expected PUSH_REPLY, got %q", msg)
	}
	body := strings.TrimPrefix(msg, "PUSH_REPLY")
	body = strings.TrimPrefix(body, ",")

	continuation := 0
	if body != "" {
		for _, item := range splitPushOptions(body) {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			fields, err := splitDirectiveLine(item)
			if err != nil {
				return false, fmt.Errorf("parse push option %q: %w", item, err)
			}
			if len(fields) >= 2 && strings.EqualFold(fields[0], "push-continuation") {
				if v, err := strconv.Atoi(fields[1]); err == nil {
					continuation = v
				}
				continue
			}
			a.options = append(a.options, item)
		}
	}

	// push-continuation 2 means more PUSH_REPLY messages follow; 0 or 1 means complete.
	a.done = continuation != 2
	return a.done, nil
}

// Build parses all accumulated push options into a PushConfig.
func (a *PushAccumulator) Build(defaultTopology string) (*PushConfig, error) {
	if defaultTopology == "" {
		defaultTopology = "net30"
	}
	pc := &PushConfig{
		Topology:   defaultTopology,
		RawOptions: append([]string(nil), a.options...),
	}

	var (
		ifconfigArgs  []string
		pendingRoutes [][]string
	)

	// First pass: capture topology and non-topology-dependent options so ifconfig can be
	// interpreted accurately even if `topology subnet` appears after `ifconfig`.
	for _, opt := range a.options {
		fields, err := splitDirectiveLine(opt)
		if err != nil || len(fields) == 0 {
			continue
		}
		key := strings.ToLower(fields[0])
		switch key {
		case "topology":
			if len(fields) >= 2 {
				pc.Topology = strings.ToLower(fields[1])
			}
		case "ifconfig":
			ifconfigArgs = fields[1:]
		case "ifconfig-ipv6":
			if len(fields) >= 2 {
				if pfx, err := netip.ParsePrefix(fields[1]); err == nil {
					pc.IPv6Prefix = pfx
				}
			}
			if len(fields) >= 3 {
				if peer, err := netip.ParseAddr(fields[2]); err == nil {
					pc.IPv6Peer = peer.Unmap()
				}
			}
		case "route-gateway":
			if len(fields) >= 2 {
				if gw, err := netip.ParseAddr(fields[1]); err == nil {
					pc.RouteGateway = gw.Unmap()
				}
			}
		case "route":
			pendingRoutes = append(pendingRoutes, fields[1:])
		case "route-ipv6":
			if len(fields) >= 2 {
				if pfx, err := netip.ParsePrefix(fields[1]); err == nil {
					r := Route{Prefix: pfx}
					if len(fields) >= 3 {
						if gw, err := netip.ParseAddr(fields[2]); err == nil {
							r.Gateway = gw.Unmap()
						}
					}
					if len(fields) >= 4 {
						if m, err := strconv.Atoi(fields[3]); err == nil {
							r.Metric = m
						}
					}
					pc.RoutesV6 = append(pc.RoutesV6, r)
				}
			}
		case "redirect-gateway":
			hasIPv6 := false
			disableIPv4 := false
			for _, flag := range fields[1:] {
				switch strings.ToLower(flag) {
				case "ipv6":
					hasIPv6 = true
				case "!ipv4":
					disableIPv4 = true
				}
			}
			if !disableIPv4 {
				pc.RedirectGatewayV4 = true
			}
			if hasIPv6 {
				pc.RedirectGatewayV6 = true
			}
		case "dhcp-option":
			if len(fields) >= 3 {
				optType := strings.ToUpper(fields[1])
				switch optType {
				case "DNS", "DNS6":
					if addr, err := netip.ParseAddr(fields[2]); err == nil {
						pc.DNSServers = append(pc.DNSServers, addr.Unmap())
					}
				case "DOMAIN", "DOMAIN-SEARCH":
					domain := strings.TrimSpace(fields[2])
					if domain != "" {
						pc.DNSDomains = append(pc.DNSDomains, domain)
					}
				}
			}
		case "peer-id":
			if len(fields) >= 2 {
				v, err := strconv.ParseUint(fields[1], 10, 32)
				if err != nil {
					return nil, fmt.Errorf("invalid peer-id %q: %w", fields[1], err)
				}
				pc.HasPeerID = true
				pc.PeerID = uint32(v)
			}
		case "cipher":
			if len(fields) >= 2 {
				pc.Cipher = strings.ToUpper(fields[1])
			}
		case "key-derivation":
			if len(fields) >= 2 {
				pc.KeyDerivation = strings.ToLower(fields[1])
			}
		case "protocol-flags":
			for _, flag := range fields[1:] {
				if strings.EqualFold(flag, "tls-ekm") {
					pc.KeyDerivation = "tls-ekm"
				}
			}
		case "ping":
			if len(fields) >= 2 {
				if v, err := strconv.Atoi(fields[1]); err == nil && v >= 0 {
					pc.Ping = v
				}
			}
		case "ping-restart":
			if len(fields) >= 2 {
				if v, err := strconv.Atoi(fields[1]); err == nil && v >= 0 {
					pc.PingRestart = v
				}
			}
		case "tun-mtu":
			if len(fields) >= 2 {
				if v, err := strconv.Atoi(fields[1]); err == nil && v >= 576 {
					pc.TunMTU = v
				}
			}
		case "auth-token":
			if len(fields) >= 2 {
				pc.AuthToken = fields[1]
			}
		case "auth-token-user":
			if len(fields) >= 2 {
				if decoded, err := base64.StdEncoding.DecodeString(fields[1]); err == nil {
					pc.AuthTokenUser = string(decoded)
				} else {
					pc.AuthTokenUser = fields[1]
				}
			}
		case "echo":
			if len(fields) >= 2 {
				// Strip leading "msg" keyword if server uses `echo msg <banner>`
				msgParts := fields[1:]
				if strings.EqualFold(msgParts[0], "msg") && len(msgParts) > 1 {
					msgParts = msgParts[1:]
				}
				banner := strings.Join(msgParts, " ")
				// Ignore internal AWS Client VPN CRV1:: metadata echoes (VPN_IP, CRM_ENABLED, etc.).
				if !strings.HasPrefix(banner, "CRV1::") {
					pc.Banners = append(pc.Banners, banner)
				}
			}
		}
	}

	// Interpret `ifconfig` according to resolved topology.
	if len(ifconfigArgs) >= 2 {
		localIP, err := netip.ParseAddr(ifconfigArgs[0])
		if err != nil {
			return nil, fmt.Errorf("invalid ifconfig local IP %q: %w", ifconfigArgs[0], err)
		}
		localIP = localIP.Unmap()

		if pc.Topology == "subnet" {
			bits, err := maskToPrefixLen(ifconfigArgs[1])
			if err != nil {
				return nil, fmt.Errorf("invalid ifconfig subnet mask %q: %w", ifconfigArgs[1], err)
			}
			pc.IPv4Prefix = netip.PrefixFrom(localIP, bits)
		} else {
			// net30 or p2p: second argument is the remote peer IP.
			peerIP, err := netip.ParseAddr(ifconfigArgs[1])
			if err != nil {
				return nil, fmt.Errorf("invalid ifconfig peer IP %q: %w", ifconfigArgs[1], err)
			}
			pc.IPv4Peer = peerIP.Unmap()
			pc.IPv4Prefix = netip.PrefixFrom(localIP, 32)
		}
	}

	// Interpret IPv4 routes.
	for _, rArgs := range pendingRoutes {
		r, ok := parseIPv4Route(rArgs)
		if ok {
			pc.RoutesV4 = append(pc.RoutesV4, r)
		}
	}

	return pc, nil
}

func parseIPv4Route(args []string) (Route, bool) {
	if len(args) == 0 {
		return Route{}, false
	}
	// Support CIDR form (`route 10.0.0.0/16`) or OpenVPN dotted-mask form (`route 10.0.0.0 255.255.0.0`).
	if pfx, err := netip.ParsePrefix(args[0]); err == nil {
		return Route{Prefix: pfx.Masked()}, true
	}
	addr, err := netip.ParseAddr(args[0])
	if err != nil || !addr.Unmap().Is4() {
		return Route{}, false
	}
	addr = addr.Unmap()
	bits := 32
	if len(args) >= 2 {
		b, err := maskToPrefixLen(args[1])
		if err != nil {
			return Route{}, false
		}
		bits = b
	}
	r := Route{Prefix: netip.PrefixFrom(addr, bits).Masked()}
	if len(args) >= 3 {
		if gw, err := netip.ParseAddr(args[2]); err == nil {
			r.Gateway = gw.Unmap()
		}
	}
	if len(args) >= 4 {
		if m, err := strconv.Atoi(args[3]); err == nil {
			r.Metric = m
		}
	}
	return r, true
}

func maskToPrefixLen(maskStr string) (int, error) {
	addr, err := netip.ParseAddr(maskStr)
	if err != nil || !addr.Is4() {
		return 0, errors.New("not an IPv4 dotted mask")
	}
	b := addr.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	// Verify contiguous leading 1s followed by 0s.
	inv := ^v
	if inv&(inv+1) != 0 {
		return 0, fmt.Errorf("non-contiguous subnet mask %s", maskStr)
	}
	bits := 0
	for v != 0 {
		bits++
		v <<= 1
	}
	return bits, nil
}

// splitPushOptions splits a comma-separated PUSH_REPLY body respecting quoted values.
func splitPushOptions(body string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(body); i++ {
		ch := body[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			cur.WriteByte(ch)
			continue
		}
		if ch == ',' {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}
