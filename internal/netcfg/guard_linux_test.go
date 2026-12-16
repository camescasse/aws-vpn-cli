//go:build linux

package netcfg

import (
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/camescasse/aws-vpn-cli/internal/ovpn"
)

// TestLinuxGuardKernel runs the real netlink code. It changes rules and
// routes, thus it runs only in a disposable network namespace:
//
//	go test -c -o /tmp/netcfg.test ./internal/netcfg
//	AWS_VPN_CLI_NETNS_TEST=1 unshare -rn /tmp/netcfg.test -test.run TestLinuxGuardKernel -test.v
func TestLinuxGuardKernel(t *testing.T) {
	if os.Getenv("AWS_VPN_CLI_NETNS_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("set AWS_VPN_CLI_NETNS_TEST=1 and run as root in a disposable network namespace")
	}

	addLink := func(name string, addrs ...string) netlink.Link {
		t.Helper()
		link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
		if err := netlink.LinkAdd(link); err != nil {
			t.Fatalf("add link %s: %v", name, err)
		}
		for _, a := range addrs {
			addr, err := netlink.ParseAddr(a)
			if err != nil {
				t.Fatalf("parse %s: %v", a, err)
			}
			// Skip duplicate address detection so that IPv6 routes work at once.
			addr.Flags |= 0x02 // IFA_F_NODAD
			if err := netlink.AddrAdd(link, addr); err != nil {
				t.Fatalf("add addr %s on %s: %v", a, name, err)
			}
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatalf("set %s up: %v", name, err)
		}
		return link
	}
	mainRoute := func(link netlink.Link, dst, gw string) {
		t.Helper()
		r := &netlink.Route{LinkIndex: link.Attrs().Index, Gw: net.ParseIP(gw)}
		if dst != "default" {
			_, ipnet, err := net.ParseCIDR(dst)
			if err != nil {
				t.Fatalf("parse %s: %v", dst, err)
			}
			r.Dst = ipnet
		} else if net.ParseIP(gw).To4() == nil {
			r.Dst = &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
		} else {
			r.Dst = &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
		}
		if err := netlink.RouteAdd(r); err != nil {
			t.Fatalf("add main route %s via %s: %v", dst, gw, err)
		}
	}
	// egress returns the output interface for dst, or "" when it is unreachable.
	egress := func(dst string) string {
		t.Helper()
		routes, err := netlink.RouteGet(net.ParseIP(dst))
		if err != nil || len(routes) == 0 {
			return ""
		}
		link, err := netlink.LinkByIndex(routes[0].LinkIndex)
		if err != nil {
			return ""
		}
		return link.Attrs().Name
	}
	expect := func(when, dst, want string) {
		t.Helper()
		if got := egress(dst); got != want {
			t.Errorf("%s: egress(%s) = %q, want %q", when, dst, got, want)
		}
	}

	if lo, err := netlink.LinkByName("lo"); err == nil {
		_ = netlink.LinkSetUp(lo)
	}
	uplink := addLink("uplink0", "192.168.1.10/24", "2001:db8:1::10/64")
	addLink("bridge0", "172.17.0.1/16")
	tun := addLink("awsvpn0", "10.8.0.2/24")

	mainRoute(uplink, "default", "192.168.1.1")
	mainRoute(uplink, "default", "2001:db8:1::1")
	// A hostile DHCP server adds routes that are more specific than the VPN routes.
	mainRoute(uplink, "10.50.0.0/17", "192.168.1.1")
	mainRoute(uplink, "10.50.128.0/17", "192.168.1.1")
	mainRoute(uplink, "8.8.8.0/24", "192.168.1.1")

	expect("before", "10.50.1.1", "uplink0")
	expect("before", "2606:4700:4700::1111", "uplink0")

	guard := newOSGuard()
	backend := newOSRouteBackend()
	t.Cleanup(func() { _ = guard.Release() })

	tunnelRoutes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"),
		netip.MustParsePrefix("128.0.0.0/1"),
		netip.MustParsePrefix("10.50.0.0/16"),
	}
	spec := GuardSpec{
		TunIface: "awsvpn0",
		Prefixes: append(append([]netip.Prefix(nil), tunnelRoutes...), ipv6BlockPrefixes...),
		ServerIP: netip.MustParseAddr("54.200.1.2"),
	}
	if err := guard.Engage(spec); err != nil {
		t.Fatalf("Engage: %v", err)
	}

	// The guard is active, but the tunnel routes do not exist yet.
	expect("engaged without tunnel", "10.50.1.1", "")
	expect("engaged without tunnel", "54.200.1.2", "uplink0")

	for _, pfx := range tunnelRoutes {
		if err := backend.AddInterfaceRoute("awsvpn0", pfx); err != nil {
			t.Fatalf("AddInterfaceRoute(%s): %v", pfx, err)
		}
	}

	expect("connected", "10.50.1.1", "awsvpn0")     // DHCP /17 routes lose.
	expect("connected", "10.50.200.1", "awsvpn0")   // DHCP /17 routes lose.
	expect("connected", "8.8.8.8", "awsvpn0")       // DHCP /24 route loses.
	expect("connected", "1.1.1.1", "awsvpn0")       // Full tunnel.
	expect("connected", "192.168.1.50", "awsvpn0")  // The uplink LAN is not trusted.
	expect("connected", "54.200.1.2", "uplink0")    // The VPN server stays outside.
	expect("connected", "172.17.0.5", "bridge0")    // A local bridge stays reachable.
	expect("connected", "2606:4700:4700::1111", "") // IPv6 cannot bypass the tunnel.
	expect("connected", "2001:db8:1::1", "")        // Also not through the uplink subnet.

	// Engage again with the same set: the state must not change.
	if err := guard.Engage(spec); err != nil {
		t.Fatalf("second Engage: %v", err)
	}
	expect("engaged again", "10.50.1.1", "awsvpn0")
	expect("engaged again", "172.17.0.5", "bridge0")

	// The tunnel interface goes away: the kernel removes its routes.
	if err := netlink.LinkDel(tun); err != nil {
		t.Fatalf("delete tunnel link: %v", err)
	}
	expect("tunnel lost", "10.50.1.1", "")
	expect("tunnel lost", "8.8.8.8", "")
	expect("tunnel lost", "1.1.1.1", "")
	expect("tunnel lost", "192.168.1.50", "")
	expect("tunnel lost", "54.200.1.2", "uplink0")
	expect("tunnel lost", "172.17.0.5", "bridge0")
	expect("tunnel lost", "2606:4700:4700::1111", "")

	// A new session with other prefixes removes the old block routes.
	split := GuardSpec{
		TunIface: "awsvpn0",
		Prefixes: []netip.Prefix{netip.MustParsePrefix("10.50.0.0/16")},
		ServerIP: netip.MustParseAddr("54.200.9.9"),
	}
	if err := guard.Engage(split); err != nil {
		t.Fatalf("Engage(split): %v", err)
	}
	expect("split engaged", "10.50.1.1", "")
	expect("split engaged", "1.1.1.1", "uplink0")
	expect("split engaged", "2606:4700:4700::1111", "uplink0")

	if err := guard.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	expect("released", "10.50.1.1", "uplink0")
	expect("released", "1.1.1.1", "uplink0")
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules, _ := netlink.RuleListFiltered(family, &netlink.Rule{Table: GuardTable}, netlink.RT_FILTER_TABLE)
		if len(rules) != 0 {
			t.Errorf("guard rules remain after Release: %v", rules)
		}
		routes, _ := netlink.RouteListFiltered(family, &netlink.Route{Table: GuardTable}, netlink.RT_FILTER_TABLE)
		if len(routes) != 0 {
			t.Errorf("guard routes remain after Release: %v", routes)
		}
	}
	// Release is idempotent.
	if err := guard.Release(); err != nil {
		t.Fatalf("second Release: %v", err)
	}
}

// TestManagerKernel runs Manager with the real Linux backends through a
// connect, an unexpected stop, a reconnect and a disconnect. Run it in the
// same way as TestLinuxGuardKernel.
func TestManagerKernel(t *testing.T) {
	if os.Getenv("AWS_VPN_CLI_NETNS_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("set AWS_VPN_CLI_NETNS_TEST=1 and run as root in a disposable network namespace")
	}

	addLink := func(name, cidr string) netlink.Link {
		t.Helper()
		link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
		if err := netlink.LinkAdd(link); err != nil {
			t.Fatalf("add link %s: %v", name, err)
		}
		addr, err := netlink.ParseAddr(cidr)
		if err != nil {
			t.Fatalf("parse %s: %v", cidr, err)
		}
		if err := netlink.AddrAdd(link, addr); err != nil {
			t.Fatalf("add addr %s: %v", cidr, err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatalf("set %s up: %v", name, err)
		}
		return link
	}
	egress := func(dst string) string {
		routes, err := netlink.RouteGet(net.ParseIP(dst))
		if err != nil || len(routes) == 0 {
			return ""
		}
		link, err := netlink.LinkByIndex(routes[0].LinkIndex)
		if err != nil {
			return ""
		}
		return link.Attrs().Name
	}
	expect := func(when, dst, want string) {
		t.Helper()
		if got := egress(dst); got != want {
			t.Errorf("%s: egress(%s) = %q, want %q", when, dst, got, want)
		}
	}

	// An earlier kernel test in the same namespace can leave links.
	if links, err := netlink.LinkList(); err == nil {
		for _, link := range links {
			if link.Attrs().Name != "lo" {
				_ = netlink.LinkDel(link)
			}
		}
	}

	uplink := addLink("mgrup0", "192.168.7.10/24")
	if err := netlink.RouteAdd(&netlink.Route{
		LinkIndex: uplink.Attrs().Index,
		Dst:       &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		Gw:        net.ParseIP("192.168.7.1"),
	}); err != nil {
		t.Fatalf("add default route: %v", err)
	}

	ctx := t.Context()
	mgr := NewManager(t.TempDir() + "/state.json")
	t.Cleanup(func() { _ = mgr.ReleaseGuard() })

	spec := func(tun string) ApplySpec {
		return ApplySpec{
			TunIface: tun,
			ServerIP: netip.MustParseAddr("54.200.1.2"),
			SkipDNS:  true,
			Push: &ovpn.PushConfig{
				RedirectGatewayV4: true,
				RoutesV4:          []ovpn.Route{{Prefix: netip.MustParsePrefix("10.50.0.0/16")}},
			},
		}
	}

	tun1 := addLink("mgrtun0", "10.8.0.2/24")
	if err := mgr.Apply(ctx, spec("mgrtun0")); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	expect("connected", "1.1.1.1", "mgrtun0")
	expect("connected", "10.50.1.1", "mgrtun0")
	expect("connected", "54.200.1.2", "mgrup0")

	// No pinned server route may exist in the main table.
	mainRoutes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: 254}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatalf("list main routes: %v", err)
	}
	for _, r := range mainRoutes {
		if r.Dst != nil && r.Dst.IP.Equal(net.ParseIP("54.200.1.2")) {
			t.Errorf("unexpected pinned server route in the main table: %v", r)
		}
	}

	// The tunnel stops unexpectedly.
	if err := mgr.RevertKeepGuard(ctx); err != nil {
		t.Fatalf("RevertKeepGuard: %v", err)
	}
	_ = netlink.LinkDel(tun1)
	expect("blocked", "1.1.1.1", "")
	expect("blocked", "10.50.1.1", "")
	expect("blocked", "54.200.1.2", "mgrup0")
	if !mgr.GuardEngaged() {
		t.Fatal("GuardEngaged() = false after RevertKeepGuard")
	}

	// A reconnect must work while the kill switch blocks the network.
	addLink("mgrtun1", "10.8.0.2/24")
	if err := mgr.Apply(ctx, spec("mgrtun1")); err != nil {
		t.Fatalf("Apply while blocked: %v", err)
	}
	expect("reconnected", "1.1.1.1", "mgrtun1")
	expect("reconnected", "54.200.1.2", "mgrup0")

	// The user disconnects.
	if err := mgr.Revert(ctx); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	expect("disconnected", "1.1.1.1", "mgrup0")
	expect("disconnected", "10.50.1.1", "mgrup0")

	// A crash leaves the kill switch active. Reap of the next start removes it.
	if err := mgr.Apply(ctx, spec("mgrtun1")); err != nil {
		t.Fatalf("Apply before crash: %v", err)
	}
	fresh := NewManager(t.TempDir() + "/other-state.json")
	if err := fresh.Reap(ctx); err != nil {
		t.Fatalf("Reap: %v", err)
	}
	expect("after reap", "1.1.1.1", "mgrup0")
}
