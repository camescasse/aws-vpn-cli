package netcfg

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// pfGuardTable is the pf table that holds the guarded prefixes.
const pfGuardTable = "aws_vpn_guard"

var pfIfaceName = regexp.MustCompile(`^[a-z]+[0-9]+$`)

// pfGuardRules returns the pf anchor rules for the macOS kill switch.
//
// One block rule rejects packets to a guarded prefix on each interface other
// than the tunnel. A negated table entry is an exemption. pf uses the most
// specific table entry, thus an exemption applies only inside a wider guarded
// prefix.
//
// The result is empty when the spec has no prefix to guard.
func pfGuardRules(spec GuardSpec, exempt []netip.Prefix) (string, error) {
	if spec.TunIface != "" && !pfIfaceName.MatchString(spec.TunIface) {
		return "", fmt.Errorf("netcfg: invalid tunnel interface name %q", spec.TunIface)
	}

	norm := func(pfx netip.Prefix) (netip.Prefix, bool) {
		if !pfx.IsValid() {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(pfx.Addr().Unmap().WithZone(""), pfx.Bits()).Masked(), true
	}

	guarded := make(map[netip.Prefix]struct{})
	hasV6 := false
	for _, pfx := range spec.Prefixes {
		p, ok := norm(pfx)
		if !ok {
			continue
		}
		guarded[p] = struct{}{}
		if p.Addr().Is6() {
			hasV6 = true
		}
	}
	if len(guarded) == 0 {
		return "", nil
	}

	exempted := make(map[netip.Prefix]struct{})
	addExempt := func(pfx netip.Prefix) {
		if p, ok := norm(pfx); ok {
			exempted[p] = struct{}{}
		}
	}
	if spec.ServerIP.IsValid() {
		ip := spec.ServerIP.Unmap().WithZone("")
		addExempt(netip.PrefixFrom(ip, ip.BitLen()))
	}
	if hasV6 {
		// Neighbor discovery and router advertisements must continue to work.
		addExempt(netip.MustParsePrefix("fe80::/10"))
		addExempt(netip.MustParsePrefix("ff00::/8"))
	}
	for _, pfx := range exempt {
		addExempt(pfx)
	}

	var entries []string
	for p := range guarded {
		// A table cannot hold a prefix and its negation. The exemption wins.
		if _, skip := exempted[p]; skip {
			continue
		}
		entries = append(entries, p.String())
	}
	if len(entries) == 0 {
		return "", nil
	}
	sort.Strings(entries)
	var negated []string
	for p := range exempted {
		negated = append(negated, "!"+p.String())
	}
	sort.Strings(negated)
	entries = append(entries, negated...)

	on := ""
	if spec.TunIface != "" {
		on = " on ! " + spec.TunIface
	}

	var b strings.Builder
	fmt.Fprintf(&b, "table <%s> const { %s }\n", pfGuardTable, strings.Join(entries, ", "))
	// Local delivery uses lo0, also for the addresses of other interfaces.
	b.WriteString("pass out quick on lo0 all no state\n")
	// The DHCP client must keep its lease when the guard covers all of IPv4.
	b.WriteString("pass out quick inet proto udp from any port 68 to any port 67 no state\n")
	fmt.Fprintf(&b, "block return out quick%s from any to <%s>\n", on, pfGuardTable)
	return b.String(), nil
}
