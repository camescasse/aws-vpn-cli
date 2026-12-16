package netcfg

import "net/netip"

// GuardSpec describes the traffic that the kill switch keeps inside the tunnel.
type GuardSpec struct {
	// TunIface is the tunnel interface. Its routes are never exempted.
	TunIface string
	// Prefixes are unreachable when no tunnel route exists for them.
	Prefixes []netip.Prefix
	// ServerIP is the VPN server. Traffic to it must stay outside the tunnel.
	ServerIP netip.Addr
}

// Guard is the kill switch. It gives the VPN prefixes priority over the main
// routing table, and it blocks them when the tunnel is not available. A more
// specific route from the local network (for example from DHCP option 121)
// thus cannot move VPN traffic out of the tunnel.
//
// A platform without a Guard uses routes in the main table only.
type Guard interface {
	// Engage installs or replaces the guarded set. It is idempotent.
	Engage(spec GuardSpec) error
	// Release removes all guard state. It is idempotent.
	Release() error
}

// pinnedRouteGuard is a Guard that does not route the server address itself.
// The Manager then keeps the pinned host route for the server.
type pinnedRouteGuard interface {
	NeedsPinnedRoute() bool
}

func guardNeedsPinnedRoute(g Guard) bool {
	if g == nil {
		return true
	}
	p, ok := g.(pinnedRouteGuard)
	return ok && p.NeedsPinnedRoute()
}

// ipv6BlockPrefixes covers global, unique-local and NAT64 IPv6 destinations.
// Link-local and multicast stay out so that neighbor discovery continues to work.
var ipv6BlockPrefixes = []netip.Prefix{
	netip.MustParsePrefix("2000::/3"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("64:ff9b::/96"),
}
