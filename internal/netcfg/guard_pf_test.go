package netcfg

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

func TestPFGuardRules(t *testing.T) {
	spec := GuardSpec{
		TunIface: "utun7",
		Prefixes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/1"),
			netip.MustParsePrefix("128.0.0.0/1"),
			netip.MustParsePrefix("10.50.0.0/16"),
			netip.MustParsePrefix("2000::/3"),
			netip.MustParsePrefix("100.64.0.0/10"),
		},
		ServerIP: netip.MustParseAddr("54.200.1.2"),
	}
	exempt := []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.168.64.0/24"),
	}
	got, err := pfGuardRules(spec, exempt)
	if err != nil {
		t.Fatalf("pfGuardRules: %v", err)
	}
	want := "table <aws_vpn_guard> const { 0.0.0.0/1, 10.50.0.0/16, 128.0.0.0/1, 2000::/3, " +
		"!100.64.0.0/10, !192.168.64.0/24, !54.200.1.2/32, !fe80::/10, !ff00::/8 }\n" +
		"pass out quick on lo0 all no state\n" +
		"pass out quick inet proto udp from any port 68 to any port 67 no state\n" +
		"block return out quick on ! utun7 from any to <aws_vpn_guard>\n"
	if got != want {
		t.Fatalf("rules =\n%s\nwant\n%s", got, want)
	}
}

func TestPFGuardRulesIPv4Only(t *testing.T) {
	got, err := pfGuardRules(GuardSpec{
		TunIface: "utun3",
		Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		ServerIP: netip.MustParseAddr("::ffff:54.200.1.2"),
	}, nil)
	if err != nil {
		t.Fatalf("pfGuardRules: %v", err)
	}
	if !strings.Contains(got, "{ 10.0.0.0/8, !54.200.1.2/32 }") {
		t.Fatalf("rules = %s", got)
	}
	if strings.Contains(got, "fe80") {
		t.Fatalf("IPv6 exemptions are not necessary without IPv6 prefixes: %s", got)
	}
}

func TestPFGuardRulesEmptyAndInvalid(t *testing.T) {
	got, err := pfGuardRules(GuardSpec{TunIface: "utun3"}, nil)
	if err != nil || got != "" {
		t.Fatalf("no prefixes: rules=%q err=%v, want empty", got, err)
	}
	// Each guarded prefix is exempt: no block rule must stay.
	got, err = pfGuardRules(GuardSpec{
		TunIface: "utun3",
		Prefixes: []netip.Prefix{netip.MustParsePrefix("54.200.1.2/32")},
		ServerIP: netip.MustParseAddr("54.200.1.2"),
	}, nil)
	if err != nil || got != "" {
		t.Fatalf("all exempt: rules=%q err=%v, want empty", got, err)
	}
	for _, name := range []string{"utun3 from any to any\nblock all", "utun 3", "{ en0 }", "UTUN3"} {
		if _, err := pfGuardRules(GuardSpec{
			TunIface: name,
			Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		}, nil); err == nil {
			t.Fatalf("interface name %q must be rejected", name)
		}
	}
}

type pinningGuard struct{ fakeGuard }

func (g *pinningGuard) NeedsPinnedRoute() bool { return true }

// A guard without its own routing table needs the pinned server route.
func TestManagerKeepsPinnedRouteForPinningGuard(t *testing.T) {
	ctx := context.Background()
	routes := &fakeRouteBackend{gw: GatewayInfo{Gateway: netip.MustParseAddr("192.168.1.1"), Iface: "en0", LinkIndex: 2}}
	guard := &pinningGuard{}
	mgr := NewManagerWithBackends(filepath.Join(t.TempDir(), "state.json"), routes, &fakeDNSBackend{})
	mgr.SetGuard(guard)

	if err := mgr.Apply(ctx, fullTunnelSpec()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(routes.addedHosts) != 1 {
		t.Fatalf("pinned routes = %v, want 1", routes.addedHosts)
	}
	if !guard.engaged {
		t.Fatal("kill switch is not active after Apply")
	}
	if err := mgr.RevertKeepGuard(ctx); err != nil {
		t.Fatalf("RevertKeepGuard: %v", err)
	}
	if len(routes.deletedHosts) != 1 || !guard.engaged {
		t.Fatalf("deleted pinned routes = %v, engaged = %v", routes.deletedHosts, guard.engaged)
	}
}
