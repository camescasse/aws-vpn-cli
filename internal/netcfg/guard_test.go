package netcfg

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/camescasse/aws-vpn-cli/internal/ovpn"
)

type fakeGuard struct {
	engageErr error
	engaged   bool
	engages   []GuardSpec
	releases  int
	// routesAtEngage records how many tunnel routes existed at each Engage call.
	routes         *fakeRouteBackend
	routesAtEngage []int
}

func (g *fakeGuard) Engage(spec GuardSpec) error {
	if g.routes != nil {
		g.routesAtEngage = append(g.routesAtEngage, len(g.routes.addedIfaces))
	}
	if g.engageErr != nil {
		return g.engageErr
	}
	g.engages = append(g.engages, spec)
	g.engaged = true
	return nil
}

func (g *fakeGuard) Release() error {
	g.releases++
	g.engaged = false
	return nil
}

func fullTunnelSpec() ApplySpec {
	return ApplySpec{
		TunIface: "awsvpn0",
		ServerIP: netip.MustParseAddr("54.200.1.2"),
		Push: &ovpn.PushConfig{
			RedirectGatewayV4: true,
			RoutesV4:          []ovpn.Route{{Prefix: netip.MustParsePrefix("10.50.0.0/16")}},
		},
	}
}

func TestBuildRoutePlanBlocksIPv6ForIPv4FullTunnel(t *testing.T) {
	server := netip.MustParseAddr("54.200.1.2")

	plan := BuildRoutePlan(server, &ovpn.PushConfig{RedirectGatewayV4: true})
	if len(plan.BlockV6) != len(ipv6BlockPrefixes) {
		t.Fatalf("BlockV6 = %v, want %v", plan.BlockV6, ipv6BlockPrefixes)
	}

	plan = BuildRoutePlan(server, &ovpn.PushConfig{RedirectGatewayV4: true, RedirectGatewayV6: true})
	if len(plan.BlockV6) != 0 {
		t.Fatalf("BlockV6 = %v for a dual-stack full tunnel, want none", plan.BlockV6)
	}

	plan = BuildRoutePlan(server, &ovpn.PushConfig{
		RoutesV4: []ovpn.Route{{Prefix: netip.MustParsePrefix("10.0.0.0/8")}},
	})
	if len(plan.BlockV6) != 0 {
		t.Fatalf("BlockV6 = %v for a split tunnel, want none", plan.BlockV6)
	}
}

func TestManagerGuardLifecycle(t *testing.T) {
	ctx := context.Background()
	statePath := filepath.Join(t.TempDir(), "state.json")
	routes := &fakeRouteBackend{gw: GatewayInfo{Gateway: netip.MustParseAddr("192.168.1.1"), Iface: "eth0", LinkIndex: 2}}
	guard := &fakeGuard{routes: routes}
	mgr := NewManagerWithBackends(statePath, routes, &fakeDNSBackend{})
	mgr.SetGuard(guard)

	if err := mgr.Apply(ctx, fullTunnelSpec()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !mgr.GuardEngaged() || !guard.engaged {
		t.Fatal("kill switch is not active after Apply")
	}
	if len(guard.routesAtEngage) != 1 || guard.routesAtEngage[0] != 0 {
		t.Fatalf("Engage must run before the tunnel routes exist, got %v", guard.routesAtEngage)
	}
	if len(routes.addedHosts) != 0 || routes.lookupCalls != 0 {
		t.Fatalf("a guard replaces the pinned server route, got hosts=%v lookups=%d", routes.addedHosts, routes.lookupCalls)
	}

	spec := guard.engages[0]
	if spec.ServerIP != netip.MustParseAddr("54.200.1.2") || spec.TunIface != "awsvpn0" {
		t.Fatalf("GuardSpec = %+v", spec)
	}
	want := map[netip.Prefix]bool{
		netip.MustParsePrefix("0.0.0.0/1"):    true,
		netip.MustParsePrefix("128.0.0.0/1"):  true,
		netip.MustParsePrefix("10.50.0.0/16"): true,
		netip.MustParsePrefix("2000::/3"):     true,
		netip.MustParsePrefix("fc00::/7"):     true,
		netip.MustParsePrefix("64:ff9b::/96"): true,
	}
	if len(spec.Prefixes) != len(want) {
		t.Fatalf("guarded prefixes = %v", spec.Prefixes)
	}
	for _, pfx := range spec.Prefixes {
		if !want[pfx] {
			t.Fatalf("unexpected guarded prefix %s", pfx)
		}
	}
	// With a guard, the IPv6 block prefixes do not become tunnel routes.
	if len(routes.addedIfaces) != 3 {
		t.Fatalf("tunnel routes = %v, want 3", routes.addedIfaces)
	}

	// An unexpected tunnel stop keeps the kill switch.
	if err := mgr.RevertKeepGuard(ctx); err != nil {
		t.Fatalf("RevertKeepGuard: %v", err)
	}
	if !mgr.GuardEngaged() || !guard.engaged || guard.releases != 0 {
		t.Fatalf("kill switch must stay active, releases=%d", guard.releases)
	}
	if len(routes.deletedIfaces) != 3 {
		t.Fatalf("tunnel routes must be removed, got %v", routes.deletedIfaces)
	}

	// A reconnect engages again, and a full revert releases.
	if err := mgr.Apply(ctx, fullTunnelSpec()); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	if err := mgr.Revert(ctx); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	if mgr.GuardEngaged() || guard.engaged || guard.releases != 1 {
		t.Fatalf("kill switch must be released, releases=%d", guard.releases)
	}

	// ReleaseGuard also works when no session is applied.
	if err := mgr.Apply(ctx, fullTunnelSpec()); err != nil {
		t.Fatalf("third Apply: %v", err)
	}
	if err := mgr.RevertKeepGuard(ctx); err != nil {
		t.Fatalf("RevertKeepGuard: %v", err)
	}
	if err := mgr.ReleaseGuard(); err != nil {
		t.Fatalf("ReleaseGuard: %v", err)
	}
	if mgr.GuardEngaged() || guard.engaged {
		t.Fatal("kill switch must be released by ReleaseGuard")
	}
}

func TestManagerGuardFailureAndRollback(t *testing.T) {
	ctx := context.Background()

	t.Run("engage failure stops Apply before routes", func(t *testing.T) {
		routes := &fakeRouteBackend{}
		guard := &fakeGuard{engageErr: errors.New("netlink refused")}
		mgr := NewManagerWithBackends(filepath.Join(t.TempDir(), "state.json"), routes, &fakeDNSBackend{})
		mgr.SetGuard(guard)

		if err := mgr.Apply(ctx, fullTunnelSpec()); err == nil {
			t.Fatal("Apply must fail when the kill switch cannot engage")
		}
		if len(routes.addedIfaces) != 0 {
			t.Fatalf("no tunnel route may exist without the kill switch, got %v", routes.addedIfaces)
		}
		if mgr.GuardEngaged() {
			t.Fatal("kill switch must not be reported as active")
		}
	})

	t.Run("failed reconnect keeps an active kill switch", func(t *testing.T) {
		routes := &fakeRouteBackend{}
		guard := &fakeGuard{}
		mgr := NewManagerWithBackends(filepath.Join(t.TempDir(), "state.json"), routes, &fakeDNSBackend{})
		mgr.SetGuard(guard)

		if err := mgr.Apply(ctx, fullTunnelSpec()); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if err := mgr.RevertKeepGuard(ctx); err != nil {
			t.Fatalf("RevertKeepGuard: %v", err)
		}

		routes.addIfaceErrAt = routes.addIfaceCalls + 1
		if err := mgr.Apply(ctx, fullTunnelSpec()); err == nil {
			t.Fatal("Apply must fail on the simulated route error")
		}
		if !mgr.GuardEngaged() || guard.releases != 0 {
			t.Fatalf("a failed reconnect must not open the network, releases=%d", guard.releases)
		}
	})

	t.Run("reap releases a kill switch left by a crash", func(t *testing.T) {
		guard := &fakeGuard{engaged: true}
		mgr := NewManagerWithBackends(filepath.Join(t.TempDir(), "state.json"), &fakeRouteBackend{}, &fakeDNSBackend{})
		mgr.SetGuard(guard)

		if err := mgr.Reap(ctx); err != nil {
			t.Fatalf("Reap: %v", err)
		}
		if guard.engaged || guard.releases != 1 {
			t.Fatalf("Reap must release the kill switch, releases=%d", guard.releases)
		}
	})
}
