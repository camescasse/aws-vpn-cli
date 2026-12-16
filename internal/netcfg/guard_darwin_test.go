//go:build darwin

package netcfg

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camescasse/aws-vpn-cli/internal/ovpn"
	"github.com/camescasse/aws-vpn-cli/internal/tun"
)

// The kernel tests use documentation addresses (RFC 5737) and a test anchor.
// They do not change other traffic of the machine.
const pfTestAnchor = "com.apple/aws-vpn-cli-test"

var (
	pfTestPrefix = netip.MustParsePrefix("198.51.100.0/24")
	pfTestServer = netip.MustParseAddr("198.51.100.10")
	pfTestHost   = "198.51.100.20"
)

type pfTestEnv struct {
	t      *testing.T
	guard  *darwinGuard
	routes RouteBackend
}

// newPFTestEnv skips the test unless it runs as root with the opt-in variable:
//
//	go test -c -o /tmp/netcfg.test ./internal/netcfg
//	sudo env AWS_VPN_CLI_PF_TEST=1 /tmp/netcfg.test -test.run Kernel -test.v
func newPFTestEnv(t *testing.T) *pfTestEnv {
	t.Helper()
	if os.Getenv("AWS_VPN_CLI_PF_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("set AWS_VPN_CLI_PF_TEST=1 and run as root")
	}
	env := &pfTestEnv{
		t:      t,
		guard:  &darwinGuard{anchor: pfTestAnchor, tokenPath: t.TempDir() + "/pf-token"},
		routes: newOSRouteBackend(),
	}
	t.Cleanup(func() { _ = env.guard.Release() })
	if got := env.probe(pfTestHost); got != "open" {
		t.Skipf("baseline probe = %q, want open: the network rejects test addresses", got)
	}
	return env
}

// probe reports "blocked" when the kernel rejects the connection at once, and
// "open" when the packet leaves the machine and no answer arrives.
func (e *pfTestEnv) probe(host string) string {
	e.t.Helper()
	start := time.Now()
	hostPort := host
	if _, _, err := net.SplitHostPort(host); err != nil {
		hostPort = net.JoinHostPort(host, "80")
	}
	conn, err := net.DialTimeout("tcp4", hostPort, 1500*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return "connected"
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return "open"
	}
	if time.Since(start) < time.Second {
		return "blocked"
	}
	return "error: " + err.Error()
}

func (e *pfTestEnv) expect(when, host, want string) {
	e.t.Helper()
	if got := e.probe(host); got != want {
		e.t.Errorf("%s: probe(%s) = %q, want %q", when, host, got, want)
	}
}

type pfTestTun struct {
	dev  tun.Device
	dsts chan netip.Addr
}

func (e *pfTestEnv) openTun() *pfTestTun {
	e.t.Helper()
	dev, err := tun.Open("", 1500)
	if err != nil {
		e.t.Fatalf("open tun: %v", err)
	}
	if err := dev.Configure(tun.AddrConfig{
		IPv4:     netip.MustParsePrefix("10.199.77.2/32"),
		IPv4Peer: netip.MustParseAddr("10.199.77.1"),
		MTU:      1500,
	}); err != nil {
		_ = dev.Close()
		e.t.Fatalf("configure tun: %v", err)
	}
	tt := &pfTestTun{dev: dev, dsts: make(chan netip.Addr, 64)}
	go func() {
		buf := make([]byte, 2000)
		for {
			n, err := dev.ReadPacket(buf)
			if err != nil {
				return
			}
			if n >= 20 && buf[0]>>4 == 4 {
				select {
				case tt.dsts <- netip.AddrFrom4([4]byte(buf[16:20])):
				default:
				}
			}
		}
	}()
	e.t.Cleanup(func() { _ = dev.Close() })
	return tt
}

// sees reports whether a packet to host goes into the tunnel during a probe.
func (e *pfTestEnv) sees(tt *pfTestTun, host string) bool {
	e.t.Helper()
	for len(tt.dsts) > 0 {
		<-tt.dsts
	}
	want := netip.MustParseAddr(host)
	done := make(chan string, 1)
	go func() { done <- e.probe(host) }()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case dst := <-tt.dsts:
			if dst == want {
				<-done
				return true
			}
		case <-done:
			// Read the packets that are still in the queue.
			for len(tt.dsts) > 0 {
				if <-tt.dsts == want {
					return true
				}
			}
			return false
		case <-deadline:
			return false
		}
	}
}

func pfEnabled(t *testing.T) bool {
	t.Helper()
	out, err := pfctl("", "-s", "info")
	if err != nil {
		t.Fatalf("pfctl -s info: %v: %s", err, out)
	}
	return pfEnabledRe.MatchString(out)
}

func TestDarwinGuardKernel(t *testing.T) {
	env := newPFTestEnv(t)
	g := env.guard
	enabledBefore := pfEnabled(t)

	tun1 := env.openTun()
	spec := GuardSpec{
		TunIface: tun1.dev.Name(),
		Prefixes: []netip.Prefix{pfTestPrefix, netip.MustParsePrefix("2001:db8::/32")},
		ServerIP: pfTestServer,
	}
	if err := g.Engage(spec); err != nil {
		t.Fatalf("Engage: %v", err)
	}
	if !pfEnabled(t) {
		t.Fatal("pf is not enabled after Engage")
	}
	token := g.readToken()
	if token == "" {
		t.Fatal("no pf token after Engage")
	}

	// No tunnel route exists yet: the default route must not carry the traffic.
	env.expect("engaged, no tunnel route", pfTestHost, "blocked")
	env.expect("engaged, server", pfTestServer.String(), "open")

	// The tunnel route carries the traffic.
	tunRoute := netip.MustParsePrefix("198.51.100.0/25")
	if err := env.routes.AddInterfaceRoute(tun1.dev.Name(), tunRoute); err != nil {
		t.Fatalf("add tunnel route: %v", err)
	}
	t.Cleanup(func() { _ = env.routes.DeleteInterfaceRoute(tun1.dev.Name(), tunRoute) })
	if !env.sees(tun1, pfTestHost) {
		t.Error("connected: the packet did not go into the tunnel")
	}

	// A hostile DHCP server adds a more specific route to the uplink
	// (TunnelVision). The packet must not go out there.
	gw, err := env.routes.LookupDefaultGateway(netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatalf("lookup default gateway: %v", err)
	}
	hostile := netip.MustParsePrefix("198.51.100.16/28")
	if err := env.routes.AddHostRoute(hostile, gw); err != nil {
		t.Fatalf("add hostile route: %v", err)
	}
	t.Cleanup(func() { _ = env.routes.DeleteHostRoute(hostile, gw) })
	env.expect("hostile route", pfTestHost, "blocked")
	if env.sees(tun1, pfTestHost) {
		t.Error("hostile route: test setup is wrong, the packet still uses the tunnel")
	}
	if err := env.routes.DeleteHostRoute(hostile, gw); err != nil {
		t.Fatalf("delete hostile route: %v", err)
	}

	// The tunnel stops. Its routes go away with the interface.
	_ = tun1.dev.Close()
	time.Sleep(200 * time.Millisecond)
	env.expect("tunnel lost", pfTestHost, "blocked")
	env.expect("tunnel lost, server", pfTestServer.String(), "open")

	// A second Engage replaces the rules and keeps the pf reference.
	tun2 := env.openTun()
	spec.TunIface = tun2.dev.Name()
	if err := g.Engage(spec); err != nil {
		t.Fatalf("second Engage: %v", err)
	}
	if got := g.readToken(); got != token {
		t.Errorf("pf token changed from %s to %s", token, got)
	}
	if err := env.routes.AddInterfaceRoute(tun2.dev.Name(), tunRoute); err != nil {
		t.Fatalf("add tunnel route: %v", err)
	}
	t.Cleanup(func() { _ = env.routes.DeleteInterfaceRoute(tun2.dev.Name(), tunRoute) })
	if !env.sees(tun2, pfTestHost) {
		t.Error("reconnected: the packet did not go into the tunnel")
	}
	_ = env.routes.DeleteInterfaceRoute(tun2.dev.Name(), tunRoute)

	if err := g.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	env.expect("released", pfTestHost, "open")
	if g.readToken() != "" {
		t.Error("pf token file stays after Release")
	}
	if got := pfEnabled(t); got != enabledBefore {
		t.Errorf("pf enabled = %v after Release, was %v before the test", got, enabledBefore)
	}
	if out, _ := pfctl("", "-a", pfTestAnchor, "-s", "rules"); strings.Contains(out, "block") {
		t.Errorf("rules stay after Release: %s", out)
	}
	// Release is idempotent.
	if err := g.Release(); err != nil {
		t.Fatalf("second Release: %v", err)
	}
}

func TestDarwinManagerKernel(t *testing.T) {
	env := newPFTestEnv(t)
	ctx := t.Context()

	mgr := NewManager(t.TempDir() + "/state.json")
	mgr.SetGuard(env.guard)
	t.Cleanup(func() { _ = mgr.Revert(ctx) })

	spec := func(iface string) ApplySpec {
		return ApplySpec{
			TunIface: iface,
			ServerIP: pfTestServer,
			SkipDNS:  true,
			Push: &ovpn.PushConfig{
				RoutesV4: []ovpn.Route{{Prefix: pfTestPrefix}},
			},
		}
	}

	tun1 := env.openTun()
	if err := mgr.Apply(ctx, spec(tun1.dev.Name())); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !env.sees(tun1, pfTestHost) {
		t.Error("connected: the packet did not go into the tunnel")
	}
	// The pinned route keeps the server out of the tunnel.
	if env.sees(tun1, pfTestServer.String()) {
		t.Error("connected: the server address goes into the tunnel")
	}
	env.expect("connected, server", pfTestServer.String(), "open")

	// The tunnel stops unexpectedly.
	if err := mgr.RevertKeepGuard(ctx); err != nil {
		t.Fatalf("RevertKeepGuard: %v", err)
	}
	_ = tun1.dev.Close()
	time.Sleep(200 * time.Millisecond)
	env.expect("blocked", pfTestHost, "blocked")
	env.expect("blocked, server", pfTestServer.String(), "open")
	if !mgr.GuardEngaged() {
		t.Fatal("GuardEngaged() = false after RevertKeepGuard")
	}

	// A reconnect must work while the kill switch blocks the network.
	tun2 := env.openTun()
	if err := mgr.Apply(ctx, spec(tun2.dev.Name())); err != nil {
		t.Fatalf("Apply while blocked: %v", err)
	}
	if !env.sees(tun2, pfTestHost) {
		t.Error("reconnected: the packet did not go into the tunnel")
	}

	// The user disconnects.
	if err := mgr.Revert(ctx); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	env.expect("disconnected", pfTestHost, "open")

	// A crash leaves the kill switch active. Reap of the next start removes it.
	if err := mgr.Apply(ctx, spec(tun2.dev.Name())); err != nil {
		t.Fatalf("Apply before crash: %v", err)
	}
	if err := mgr.RevertKeepGuard(ctx); err != nil {
		t.Fatalf("RevertKeepGuard before crash: %v", err)
	}
	env.expect("before reap", pfTestHost, "blocked")
	fresh := NewManager(t.TempDir() + "/other-state.json")
	fresh.SetGuard(&darwinGuard{anchor: env.guard.anchor, tokenPath: env.guard.tokenPath})
	if err := fresh.Reap(ctx); err != nil {
		t.Fatalf("Reap: %v", err)
	}
	env.expect("after reap", pfTestHost, "open")
}

// TestDarwinGuardFullTunnel guards all of IPv4 without a tunnel route. It
// stops the network traffic of the machine for some seconds, thus it has its
// own opt-in variable:
//
//	sudo env AWS_VPN_CLI_PF_TEST=1 AWS_VPN_CLI_PF_FULL_TEST=1 /tmp/netcfg.test -test.run TestDarwinGuardFullTunnel -test.v
func TestDarwinGuardFullTunnel(t *testing.T) {
	if os.Getenv("AWS_VPN_CLI_PF_FULL_TEST") != "1" {
		t.Skip("set AWS_VPN_CLI_PF_FULL_TEST=1: this test stops all network traffic for some seconds")
	}
	env := newPFTestEnv(t)
	g := env.guard

	const internet = "1.1.1.1:443"
	const server = "1.0.0.1:443"
	if got := env.probe(internet); got != "connected" {
		t.Skipf("baseline probe(%s) = %q, want connected", internet, got)
	}
	if got := env.probe(server); got != "connected" {
		t.Skipf("baseline probe(%s) = %q, want connected", server, got)
	}

	gw, err := env.routes.LookupDefaultGateway(netip.MustParseAddr("1.1.1.1"))
	if err != nil || !gw.Gateway.IsValid() {
		t.Fatalf("lookup default gateway: %v (%+v)", err, gw)
	}
	listen := func(ip string) string {
		t.Helper()
		ln, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
		if err != nil {
			t.Fatalf("listen on %s: %v", ip, err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
		return ln.Addr().String()
	}
	loopback := listen("127.0.0.1")
	ownAddr := ""
	if ifi, err := net.InterfaceByName(gw.Iface); err == nil {
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				ownAddr = listen(ipn.IP.String())
				break
			}
		}
	}

	// The DHCP client socket: UDP port 68, shared with the system client.
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		})
	}}
	dhcpConn, dhcpErr := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:68")
	if dhcpErr == nil {
		t.Cleanup(func() { _ = dhcpConn.Close() })
	}
	// A connected UDP socket reports the rejection of pf at the second write.
	udpRejected := func() bool {
		t.Helper()
		conn, err := net.Dial("udp4", net.JoinHostPort(gw.Gateway.String(), "67"))
		if err != nil {
			return true
		}
		defer conn.Close()
		for i := 0; i < 3; i++ {
			if _, err := conn.Write([]byte{0}); err != nil {
				return true
			}
			time.Sleep(100 * time.Millisecond)
		}
		return false
	}
	if udpRejected() {
		t.Skip("baseline: UDP to the LAN gateway is rejected without the guard")
	}
	gwTCP := net.JoinHostPort(gw.Gateway.String(), "53")
	gwTCPBaseline := env.probe(gwTCP)
	dhcpServer := &net.UDPAddr{IP: net.IP(gw.Gateway.AsSlice()), Port: 67}

	tun1 := env.openTun()
	spec := GuardSpec{
		TunIface: tun1.dev.Name(),
		Prefixes: append([]netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/1"),
			netip.MustParsePrefix("128.0.0.0/1"),
		}, ipv6BlockPrefixes...),
		ServerIP: netip.MustParseAddr("1.0.0.1"),
	}
	trusted := darwinTrustedLocalPrefixes(spec)
	t.Logf("trusted local prefixes: %v", trusted)

	if err := g.Engage(spec); err != nil {
		t.Fatalf("Engage: %v", err)
	}
	// Release in all cases: the machine has no network until then.
	defer func() { _ = g.Release() }()

	env.expect("full tunnel, internet", internet, "blocked")
	if gwTCPBaseline == "connected" {
		if got := env.probe(gwTCP); got == "connected" || got == "open" {
			t.Errorf("full tunnel: probe(%s) = %q, the LAN gateway is not blocked", gwTCP, got)
		}
	}
	if !udpRejected() {
		t.Error("full tunnel: UDP to the LAN gateway is not blocked")
	}
	env.expect("full tunnel, server", server, "connected")
	env.expect("full tunnel, loopback", loopback, "connected")
	if ownAddr != "" {
		env.expect("full tunnel, own address", ownAddr, "connected")
	}

	if dhcpErr != nil {
		t.Errorf("cannot bind UDP port 68, the DHCP rule is not tested: %v", dhcpErr)
	} else if _, err := dhcpConn.WriteTo([]byte{0}, dhcpServer); err != nil {
		t.Errorf("full tunnel: DHCP client packet is blocked: %v", err)
	}
	// Another VPN (for example Tailscale) stays reachable on its own interface.
	quad100 := netip.MustParseAddr("100.100.100.100")
	for _, pfx := range trusted {
		if pfx.Contains(quad100) {
			env.expect("full tunnel, other VPN interface", "100.100.100.100:53", "connected")
			break
		}
	}

	rules, _ := pfctl("", "-a", g.anchor, "-v", "-s", "rules")
	t.Logf("pf rules and counters:\n%s", rules)

	if err := g.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	env.expect("released", internet, "connected")
}
