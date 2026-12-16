//go:build linux

package netcfg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	// GuardTable is the routing table that holds the tunnel routes and the
	// block routes.
	GuardTable = 16727
	// GuardRulePriority puts the guard table before the main table (32766).
	// Rules of other tools with a lower number (for example Tailscale) stay first.
	GuardRulePriority = 32000

	// A tunnel route wins against the block route for the same prefix.
	guardTunMetric   = 50
	guardBlockMetric = 4096
	// An exemption wins against the two.
	guardThrowMetric = 10
)

// Link-local and multicast IPv6 must always use the main table. Neighbor
// discovery and router advertisements depend on them.
var guardIPv6LocalExempt = []netip.Prefix{
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

type linuxGuard struct {
	table    int
	priority int
}

func newOSGuard() Guard {
	return &linuxGuard{table: GuardTable, priority: GuardRulePriority}
}

type guardRoute struct {
	prefix netip.Prefix
	typ    int
}

func (g *linuxGuard) Engage(spec GuardSpec) error {
	want := make(map[guardRoute]struct{})
	var ordered []guardRoute
	add := func(pfx netip.Prefix, typ int) {
		if !pfx.IsValid() {
			return
		}
		key := guardRoute{prefix: netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()).Masked(), typ: typ}
		if _, dup := want[key]; dup {
			return
		}
		want[key] = struct{}{}
		ordered = append(ordered, key)
	}

	hasV6 := false
	for _, pfx := range spec.Prefixes {
		add(pfx, unix.RTN_UNREACHABLE)
		if pfx.IsValid() && pfx.Addr().Unmap().Is6() {
			hasV6 = true
		}
	}
	if spec.ServerIP.IsValid() {
		ip := spec.ServerIP.Unmap()
		add(netip.PrefixFrom(ip, ip.BitLen()), unix.RTN_THROW)
		if ip.Is6() {
			hasV6 = true
		}
	}
	if hasV6 {
		for _, pfx := range guardIPv6LocalExempt {
			add(pfx, unix.RTN_THROW)
		}
	}
	for _, pfx := range g.trustedLocalPrefixes(spec) {
		add(pfx, unix.RTN_THROW)
	}

	// Exemptions go first. A block route must never be active before the
	// exemption that belongs to it.
	for _, pass := range []int{unix.RTN_THROW, unix.RTN_UNREACHABLE} {
		for _, r := range ordered {
			if r.typ != pass {
				continue
			}
			if err := netlink.RouteReplace(g.route(r)); err != nil {
				if r.prefix.Addr().Is6() && isIPv6Unavailable(err) {
					continue
				}
				return fmt.Errorf("netcfg: guard route %s: %w", r.prefix, err)
			}
		}
	}

	// Remove block routes and exemptions of an earlier session.
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		existing, err := netlink.RouteListFiltered(family, &netlink.Route{Table: g.table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			continue
		}
		for i := range existing {
			r := existing[i]
			if r.Type != unix.RTN_UNREACHABLE && r.Type != unix.RTN_THROW {
				continue
			}
			pfx, ok := routeDstPrefix(r, family)
			if !ok {
				continue
			}
			if _, keep := want[guardRoute{prefix: pfx, typ: r.Type}]; keep {
				continue
			}
			_ = netlink.RouteDel(&r)
		}
	}

	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		if err := g.ensureRule(family); err != nil {
			if family == netlink.FAMILY_V6 && isIPv6Unavailable(err) {
				continue
			}
			return err
		}
	}
	return nil
}

func (g *linuxGuard) Release() error {
	var errs []error
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules, err := netlink.RuleListFiltered(family, &netlink.Rule{Table: g.table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			if family == netlink.FAMILY_V6 && isIPv6Unavailable(err) {
				continue
			}
			errs = append(errs, fmt.Errorf("netcfg: list guard rules: %w", err))
			continue
		}
		for i := range rules {
			rule := rules[i]
			rule.Family = family
			if err := netlink.RuleDel(&rule); err != nil && !errors.Is(err, unix.ENOENT) {
				errs = append(errs, fmt.Errorf("netcfg: delete guard rule: %w", err))
			}
		}

		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: g.table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			continue
		}
		for i := range routes {
			if err := netlink.RouteDel(&routes[i]); err != nil && !isRouteNotFound(err) {
				errs = append(errs, fmt.Errorf("netcfg: delete guard route %v: %w", routes[i].Dst, err))
			}
		}
	}
	return errors.Join(errs...)
}

func (g *linuxGuard) route(r guardRoute) *netlink.Route {
	metric := guardBlockMetric
	if r.typ == unix.RTN_THROW {
		metric = guardThrowMetric
	}
	return &netlink.Route{
		Table:    g.table,
		Dst:      prefixToIPNet(r.prefix),
		Type:     r.typ,
		Priority: metric,
	}
}

func (g *linuxGuard) ensureRule(family int) error {
	rules, err := netlink.RuleListFiltered(family, &netlink.Rule{Table: g.table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("netcfg: list guard rules: %w", err)
	}
	for _, rule := range rules {
		if rule.Priority == g.priority {
			return nil
		}
	}
	rule := netlink.NewRule()
	rule.Family = family
	rule.Table = g.table
	rule.Priority = g.priority
	if err := netlink.RuleAdd(rule); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("netcfg: add guard rule: %w", err)
	}
	return nil
}

// trustedLocalPrefixes returns the main-table routes that stay reachable:
// routes on interfaces that do not carry a default route. Examples are
// container bridges, virtual machine networks and other VPN interfaces.
//
// Routes on an uplink interface are not trusted. The local network controls
// them through DHCP and router advertisements.
func (g *linuxGuard) trustedLocalPrefixes(spec GuardSpec) []netip.Prefix {
	untrusted := make(map[int]struct{})
	if spec.TunIface != "" {
		if link, err := netlink.LinkByName(spec.TunIface); err == nil {
			untrusted[link.Attrs().Index] = struct{}{}
		}
	}

	type candidate struct {
		prefix    netip.Prefix
		linkIndex int
	}
	var candidates []candidate

	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		if err != nil {
			continue
		}
		for _, r := range routes {
			if r.Type != unix.RTN_UNICAST {
				continue
			}
			pfx, ok := routeDstPrefix(r, family)
			if !ok || pfx.Bits() == 0 {
				// A default route marks its interfaces as uplinks.
				untrusted[r.LinkIndex] = struct{}{}
				for _, nh := range r.MultiPath {
					untrusted[nh.LinkIndex] = struct{}{}
				}
				continue
			}
			if len(r.MultiPath) > 0 || r.LinkIndex <= 0 {
				continue
			}
			candidates = append(candidates, candidate{prefix: pfx, linkIndex: r.LinkIndex})
		}
	}

	var out []netip.Prefix
	for _, c := range candidates {
		if _, bad := untrusted[c.linkIndex]; bad {
			continue
		}
		if c.prefix.Addr().IsLinkLocalUnicast() || c.prefix.Addr().IsMulticast() {
			continue
		}
		for _, guarded := range spec.Prefixes {
			if guarded.IsValid() && guarded.Overlaps(c.prefix) {
				out = append(out, c.prefix)
				break
			}
		}
	}
	return out
}

func routeDstPrefix(r netlink.Route, family int) (netip.Prefix, bool) {
	if r.Dst == nil {
		return netip.Prefix{}, false
	}
	addr, ok := netip.AddrFromSlice(r.Dst.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	if family == netlink.FAMILY_V4 {
		addr = addr.Unmap()
	}
	ones, _ := net.IPMask(r.Dst.Mask).Size()
	return netip.PrefixFrom(addr, ones).Masked(), true
}

func isIPv6Unavailable(err error) bool {
	return errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EPROTONOSUPPORT)
}
