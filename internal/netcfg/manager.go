package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/camescasse/aws-vpn-cli/internal/ovpn"
)

// ResolvConfMarker is placed as the first line of /etc/resolv.conf when managed
// directly by the resolvconf fallback backend. Revert/Reap will only restore the
// backup if the current file still begins with this marker.
const ResolvConfMarker = "# Managed by aws-vpn-cli"

// Well-known DNS backend names recorded in State.DNSBackend.
const (
	DNSBackendResolved   = "systemd-resolved"
	DNSBackendResolvConf = "resolvconf"
	DNSBackendDarwinSC   = "darwin-scdynamicstore"
)

var (
	splitDefaultV4Low  = netip.MustParsePrefix("0.0.0.0/1")
	splitDefaultV4High = netip.MustParsePrefix("128.0.0.0/1")
	splitDefaultV6Low  = netip.MustParsePrefix("::/1")
	splitDefaultV6High = netip.MustParsePrefix("8000::/1")
)

// ApplySpec describes the VPN network configuration to apply to the host.
type ApplySpec struct {
	TunIface           string
	ServerIP           netip.Addr
	Push               *ovpn.PushConfig
	DNSOverrideDomains []string
	SkipDNS            bool
}

// RoutePlan holds the computed host pinned route and TUN-scoped routes derived
// from the server endpoint and OpenVPN PUSH_REPLY options.
type RoutePlan struct {
	PinnedPrefix  netip.Prefix
	IfaceRoutesV4 []netip.Prefix
	IfaceRoutesV6 []netip.Prefix
	// BlockV6 holds IPv6 prefixes that must not leave the host outside the
	// tunnel. It is set for a full tunnel that redirects IPv4 only.
	BlockV6 []netip.Prefix
}

// BuildRoutePlan computes the crash-safe route plan for a VPN session.
//
// Full-tunnel redirection uses OpenVPN def1 split-default routes (0.0.0.0/1 +
// 128.0.0.0/1 for IPv4, ::/1 + 8000::/1 for IPv6) bound to the TUN interface so
// the host's default route is never mutated and the kernel automatically removes
// tunnel routes when the TUN interface closes.
func BuildRoutePlan(serverIP netip.Addr, push *ovpn.PushConfig) RoutePlan {
	var plan RoutePlan
	if serverIP.IsValid() {
		ip := serverIP.Unmap()
		if ip.Is4() {
			plan.PinnedPrefix = netip.PrefixFrom(ip, 32)
		} else if ip.Is6() {
			plan.PinnedPrefix = netip.PrefixFrom(ip, 128)
		}
	}
	if push == nil {
		return plan
	}

	needSplitV4 := push.RedirectGatewayV4
	if !needSplitV4 {
		for _, r := range push.RoutesV4 {
			if r.Prefix.IsValid() && r.Prefix.Addr().Unmap().Is4() && r.Prefix.Bits() == 0 {
				needSplitV4 = true
				break
			}
		}
	}
	needSplitV6 := push.RedirectGatewayV6
	if !needSplitV6 {
		for _, r := range push.RoutesV6 {
			if r.Prefix.IsValid() && r.Prefix.Addr().Unmap().Is6() && r.Prefix.Bits() == 0 {
				needSplitV6 = true
				break
			}
		}
	}

	seenV4 := make(map[netip.Prefix]struct{})
	addV4 := func(pfx netip.Prefix) {
		if !pfx.IsValid() {
			return
		}
		addr := pfx.Addr().Unmap()
		if !addr.Is4() {
			return
		}
		norm := netip.PrefixFrom(addr, pfx.Bits()).Masked()
		if _, dup := seenV4[norm]; dup {
			return
		}
		seenV4[norm] = struct{}{}
		plan.IfaceRoutesV4 = append(plan.IfaceRoutesV4, norm)
	}

	if needSplitV4 {
		addV4(splitDefaultV4Low)
		addV4(splitDefaultV4High)
	}
	for _, r := range push.RoutesV4 {
		if !r.Prefix.IsValid() {
			continue
		}
		if needSplitV4 && r.Prefix.Bits() == 0 {
			continue
		}
		addV4(r.Prefix)
	}

	seenV6 := make(map[netip.Prefix]struct{})
	addV6 := func(pfx netip.Prefix) {
		if !pfx.IsValid() {
			return
		}
		addr := pfx.Addr().Unmap()
		if !addr.Is6() {
			return
		}
		norm := netip.PrefixFrom(addr, pfx.Bits()).Masked()
		if _, dup := seenV6[norm]; dup {
			return
		}
		seenV6[norm] = struct{}{}
		plan.IfaceRoutesV6 = append(plan.IfaceRoutesV6, norm)
	}

	if needSplitV6 {
		addV6(splitDefaultV6Low)
		addV6(splitDefaultV6High)
	}
	for _, r := range push.RoutesV6 {
		if !r.Prefix.IsValid() {
			continue
		}
		if needSplitV6 && r.Prefix.Bits() == 0 {
			continue
		}
		addV6(r.Prefix)
	}

	// A full IPv4 tunnel without an IPv6 redirect leaves IPv6 on the local
	// network. Block it so that dual-stack destinations do not bypass the VPN.
	if needSplitV4 && !needSplitV6 {
		plan.BlockV6 = append([]netip.Prefix(nil), ipv6BlockPrefixes...)
	}

	return plan
}

// GatewayInfo describes the host route used to reach the VPN server before tunnel routes are installed.
type GatewayInfo struct {
	Gateway   netip.Addr
	LinkIndex int
	Iface     string
	Direct    bool // True when destination is on-link/directly connected without a gateway.
}

// RouteBackend abstracts OS routing table operations for testability.
type RouteBackend interface {
	LookupDefaultGateway(dst netip.Addr) (GatewayInfo, error)
	AddHostRoute(prefix netip.Prefix, gw GatewayInfo) error
	DeleteHostRoute(prefix netip.Prefix, gw GatewayInfo) error
	AddInterfaceRoute(iface string, prefix netip.Prefix) error
	DeleteInterfaceRoute(iface string, prefix netip.Prefix) error
}

// DNSConfig carries the DNS settings to configure for a VPN session.
type DNSConfig struct {
	TunIface        string
	Servers         []netip.Addr
	SearchDomains   []string
	OverrideDomains []string
	FullTunnel      bool
}

// DNSState carries backend-specific metadata persisted to State for clean revert/reap.
type DNSState struct {
	Backend          string
	ResolvConfPath   string
	ResolvConfBackup string
}

// DNSBackend abstracts OS DNS configuration for testability.
type DNSBackend interface {
	Name() string
	// Prepare inspects host DNS without mutating it and returns metadata to persist before Apply.
	Prepare(ctx context.Context, cfg DNSConfig) (DNSState, error)
	// Apply configures VPN DNS on the host.
	Apply(ctx context.Context, cfg DNSConfig) (DNSState, error)
	// Revert undoes VPN DNS changes using the previously persisted DNSState.
	Revert(ctx context.Context, tunIface string, st DNSState) error
}

// Manager coordinates crash-proof application, rollback, clean revert, and
// startup reaping of VPN routes and DNS configuration.
type Manager struct {
	statePath string
	routes    RouteBackend
	dns       DNSBackend
	guard     Guard // nil when the platform has no kill switch.

	mu           sync.Mutex
	guardEngaged bool
	applied      bool
	state        *State
	hasPinned    bool
	pinnedPrefix netip.Prefix
	pinnedGW     GatewayInfo
	ifaceRoutes  []netip.Prefix
	dnsApplied   bool
	dnsState     DNSState
}

// NewManager creates a Manager backed by the current OS route and DNS backends.
func NewManager(statePath string) *Manager {
	if statePath == "" {
		statePath = DefaultStatePath()
	}
	return &Manager{
		statePath: statePath,
		routes:    newOSRouteBackend(),
		dns:       newOSDNSBackend(),
		guard:     newOSGuard(),
	}
}

// SetGuard replaces the kill switch implementation (for unit tests).
func (m *Manager) SetGuard(g Guard) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.guard = g
}

// HasGuard reports whether this platform has a kill switch.
func (m *Manager) HasGuard() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.guard != nil
}

// GuardEngaged reports whether the kill switch is active now.
func (m *Manager) GuardEngaged() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.guardEngaged
}

// ReleaseGuard removes the kill switch. Call it for an explicit disconnect or
// before a new sign-in, which needs normal network access.
func (m *Manager) ReleaseGuard() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.releaseGuardLocked()
}

func (m *Manager) releaseGuardLocked() error {
	if m.guard == nil {
		return nil
	}
	m.guardEngaged = false
	if err := m.guard.Release(); err != nil {
		return fmt.Errorf("netcfg: release kill switch: %w", err)
	}
	return nil
}

// NewManagerWithBackends creates a Manager with custom backends (for unit tests).
func NewManagerWithBackends(statePath string, routes RouteBackend, dns DNSBackend) *Manager {
	if statePath == "" {
		statePath = DefaultStatePath()
	}
	return &Manager{
		statePath: statePath,
		routes:    routes,
		dns:       dns,
	}
}

// Reap performs startup crash recovery from state.json if present.
// It removes any leftover pinned host route, reverts DNS (restoring resolv.conf
// backups only if the file still begins with ResolvConfMarker), and removes state.json.
func (m *Manager) Reap(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	// A crash can leave the kill switch active without a state file.
	guardErr := m.releaseGuardLocked()

	st, err := LoadState(m.statePath)
	if err != nil {
		return errors.Join(guardErr, err)
	}
	if st == nil {
		return guardErr
	}

	var errs []error
	if guardErr != nil {
		errs = append(errs, guardErr)
	}

	if st.PinnedRoute != nil && st.PinnedRoute.Prefix != "" && m.routes != nil {
		pfx, parseErr := netip.ParsePrefix(st.PinnedRoute.Prefix)
		if parseErr != nil {
			errs = append(errs, fmt.Errorf("netcfg: reap parse pinned prefix %q: %w", st.PinnedRoute.Prefix, parseErr))
		} else {
			gw := GatewayInfo{
				LinkIndex: st.PinnedRoute.LinkIndex,
				Iface:     st.PinnedRoute.Iface,
			}
			if st.PinnedRoute.Gateway != "" {
				if addr, aErr := netip.ParseAddr(st.PinnedRoute.Gateway); aErr == nil {
					gw.Gateway = addr.Unmap()
				}
			}
			if delErr := m.routes.DeleteHostRoute(pfx, gw); delErr != nil && !errors.Is(delErr, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("netcfg: reap delete pinned route %s: %w", pfx, delErr))
			}
		}
	}

	if st.DNSBackend != "" {
		dnsState := DNSState{
			Backend:          st.DNSBackend,
			ResolvConfPath:   st.ResolvConfPath,
			ResolvConfBackup: st.ResolvConfBackup,
		}
		if st.DNSBackend == DNSBackendResolvConf && st.ResolvConfPath != "" {
			if _, rErr := RestoreResolvConfIfManaged(st.ResolvConfPath, st.ResolvConfBackup); rErr != nil {
				errs = append(errs, fmt.Errorf("netcfg: reap restore resolv.conf: %w", rErr))
			}
		} else if m.dns != nil {
			if rErr := m.dns.Revert(ctx, st.TunIface, dnsState); rErr != nil {
				errs = append(errs, fmt.Errorf("netcfg: reap revert dns (%s): %w", st.DNSBackend, rErr))
			}
		}
	}

	if rmErr := RemoveState(m.statePath); rmErr != nil {
		errs = append(errs, rmErr)
	}

	return errors.Join(errs...)
}

// Apply installs the pinned server route, interface-scoped VPN routes, and DNS
// configuration. State is persisted BEFORE any host mutation so even a SIGKILL
// mid-Apply can be recovered on the next startup. Any partial failure triggers
// a clean rollback.
func (m *Manager) Apply(ctx context.Context, spec ApplySpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if spec.TunIface == "" {
		return errors.New("netcfg: TunIface must not be empty")
	}
	if m.routes == nil {
		return errors.New("netcfg: route backend is nil")
	}
	push := spec.Push
	if push == nil {
		push = &ovpn.PushConfig{}
	}

	plan := BuildRoutePlan(spec.ServerIP, push)

	var (
		hasPinned bool
		pinnedGW  GatewayInfo
		pinnedRec *PinnedRoute
	)
	// A guard with its own routing table exempts the server address itself. A
	// pinned route in the main table is then not necessary, and it would go
	// stale after a network change.
	if guardNeedsPinnedRoute(m.guard) && plan.PinnedPrefix.IsValid() && shouldPinServerIP(plan.PinnedPrefix.Addr()) {
		gw, err := m.routes.LookupDefaultGateway(plan.PinnedPrefix.Addr())
		if err != nil {
			return fmt.Errorf("netcfg: lookup default gateway for %s: %w", plan.PinnedPrefix.Addr(), err)
		}
		if !gw.Direct {
			hasPinned = true
			pinnedGW = gw
			pinnedRec = &PinnedRoute{
				Prefix:    plan.PinnedPrefix.String(),
				LinkIndex: gw.LinkIndex,
				Iface:     gw.Iface,
			}
			if gw.Gateway.IsValid() {
				pinnedRec.Gateway = gw.Gateway.Unmap().String()
			}
		}
	}

	wantDNS := !spec.SkipDNS && len(push.DNSServers) > 0 && m.dns != nil
	var (
		dnsCfg   DNSConfig
		dnsState DNSState
	)
	if wantDNS {
		dnsCfg = DNSConfig{
			TunIface:        spec.TunIface,
			Servers:         append([]netip.Addr(nil), push.DNSServers...),
			SearchDomains:   append([]string(nil), push.DNSDomains...),
			OverrideDomains: append([]string(nil), spec.DNSOverrideDomains...),
			FullTunnel:      push.TunnelMode() == "full",
		}
		var err error
		dnsState, err = m.dns.Prepare(ctx, dnsCfg)
		if err != nil {
			return fmt.Errorf("netcfg: prepare dns: %w", err)
		}
		if dnsState.Backend == "" {
			dnsState.Backend = m.dns.Name()
		}
	}

	st := &State{
		TunIface:         spec.TunIface,
		PinnedRoute:      pinnedRec,
		DNSBackend:       dnsState.Backend,
		ResolvConfPath:   dnsState.ResolvConfPath,
		ResolvConfBackup: dnsState.ResolvConfBackup,
		AppliedAt:        time.Now().UTC(),
	}

	// Persist state BEFORE mutating host routes or DNS so crash recovery is always possible.
	if err := SaveState(m.statePath, st); err != nil {
		return err
	}

	allIfaceRoutes := make([]netip.Prefix, 0, len(plan.IfaceRoutesV4)+len(plan.IfaceRoutesV6))
	allIfaceRoutes = append(allIfaceRoutes, plan.IfaceRoutesV4...)
	allIfaceRoutes = append(allIfaceRoutes, plan.IfaceRoutesV6...)

	guardWasEngaged := m.guardEngaged
	if m.guard != nil {
		guarded := append(append([]netip.Prefix(nil), allIfaceRoutes...), plan.BlockV6...)
		// Engage before the tunnel routes exist so that no window is open.
		if err := m.guard.Engage(GuardSpec{
			TunIface: spec.TunIface,
			Prefixes: guarded,
			ServerIP: spec.ServerIP,
		}); err != nil {
			if !guardWasEngaged {
				_ = m.guard.Release()
			}
			_ = RemoveState(m.statePath)
			return fmt.Errorf("netcfg: engage kill switch: %w", err)
		}
		m.guardEngaged = true
	}

	var (
		pinnedInstalled bool
		addedRoutes     []netip.Prefix
	)
	rollback := func(revertDNS bool) {
		if revertDNS && wantDNS {
			_ = m.dns.Revert(ctx, spec.TunIface, dnsState)
		}
		for i := len(addedRoutes) - 1; i >= 0; i-- {
			_ = m.routes.DeleteInterfaceRoute(spec.TunIface, addedRoutes[i])
		}
		if pinnedInstalled {
			_ = m.routes.DeleteHostRoute(plan.PinnedPrefix, pinnedGW)
		}
		// Keep a kill switch that was active before this attempt. A failed
		// reconnect must not open the network.
		if m.guard != nil && !guardWasEngaged {
			_ = m.releaseGuardLocked()
		}
		_ = RemoveState(m.statePath)
	}

	if hasPinned {
		if err := m.routes.AddHostRoute(plan.PinnedPrefix, pinnedGW); err != nil {
			rollback(false)
			return fmt.Errorf("netcfg: add pinned route %s: %w", plan.PinnedPrefix, err)
		}
		pinnedInstalled = true
	}

	for _, pfx := range allIfaceRoutes {
		if err := m.routes.AddInterfaceRoute(spec.TunIface, pfx); err != nil {
			rollback(false)
			return fmt.Errorf("netcfg: add interface route %s on %s: %w", pfx, spec.TunIface, err)
		}
		addedRoutes = append(addedRoutes, pfx)
	}

	// Without a guard, send the blocked IPv6 prefixes into the tunnel. The
	// server drops them. This is best effort: the interface can lack IPv6.
	if m.guard == nil {
		for _, pfx := range plan.BlockV6 {
			if err := m.routes.AddInterfaceRoute(spec.TunIface, pfx); err == nil {
				addedRoutes = append(addedRoutes, pfx)
			}
		}
	}

	if wantDNS {
		appliedState, err := m.dns.Apply(ctx, dnsCfg)
		if err != nil {
			rollback(true)
			return fmt.Errorf("netcfg: apply dns: %w", err)
		}
		if appliedState.Backend != "" {
			dnsState.Backend = appliedState.Backend
		}
		if appliedState.ResolvConfPath != "" {
			dnsState.ResolvConfPath = appliedState.ResolvConfPath
		}
		if appliedState.ResolvConfBackup != "" {
			dnsState.ResolvConfBackup = appliedState.ResolvConfBackup
		}
		if st.DNSBackend != dnsState.Backend || st.ResolvConfPath != dnsState.ResolvConfPath || st.ResolvConfBackup != dnsState.ResolvConfBackup {
			st.DNSBackend = dnsState.Backend
			st.ResolvConfPath = dnsState.ResolvConfPath
			st.ResolvConfBackup = dnsState.ResolvConfBackup
			_ = SaveState(m.statePath, st)
		}
	}

	m.applied = true
	m.state = st
	m.hasPinned = pinnedInstalled
	m.pinnedPrefix = plan.PinnedPrefix
	m.pinnedGW = pinnedGW
	m.ifaceRoutes = addedRoutes
	m.dnsApplied = wantDNS
	m.dnsState = dnsState

	return nil
}

// Revert idempotently undoes DNS, interface routes, pinned host route and the
// kill switch, and removes the runtime state file.
func (m *Manager) Revert(ctx context.Context) error {
	return m.revert(ctx, false)
}

// RevertKeepGuard does the same as Revert, but it keeps the kill switch
// active. Use it when the tunnel stopped without a request from the user. The
// VPN prefixes then stay blocked until the next connection or ReleaseGuard.
func (m *Manager) RevertKeepGuard(ctx context.Context) error {
	return m.revert(ctx, true)
}

func (m *Manager) revert(ctx context.Context, keepGuard bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.applied {
		if !keepGuard {
			return m.releaseGuardLocked()
		}
		return nil
	}

	var errs []error

	if m.dnsApplied && m.dns != nil {
		if err := m.dns.Revert(ctx, m.state.TunIface, m.dnsState); err != nil {
			errs = append(errs, fmt.Errorf("netcfg: revert dns: %w", err))
		}
	}

	if m.routes != nil {
		for i := len(m.ifaceRoutes) - 1; i >= 0; i-- {
			pfx := m.ifaceRoutes[i]
			if err := m.routes.DeleteInterfaceRoute(m.state.TunIface, pfx); err != nil {
				errs = append(errs, fmt.Errorf("netcfg: delete interface route %s: %w", pfx, err))
			}
		}
		if m.hasPinned {
			if err := m.routes.DeleteHostRoute(m.pinnedPrefix, m.pinnedGW); err != nil {
				errs = append(errs, fmt.Errorf("netcfg: delete pinned route %s: %w", m.pinnedPrefix, err))
			}
		}
	}

	if !keepGuard {
		if err := m.releaseGuardLocked(); err != nil {
			errs = append(errs, err)
		}
	}

	if err := RemoveState(m.statePath); err != nil {
		errs = append(errs, err)
	}

	m.applied = false
	m.state = nil
	m.hasPinned = false
	m.pinnedPrefix = netip.Prefix{}
	m.pinnedGW = GatewayInfo{}
	m.ifaceRoutes = nil
	m.dnsApplied = false
	m.dnsState = DNSState{}

	return errors.Join(errs...)
}

func shouldPinServerIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return false
	}
	return true
}

// BuildResolvConf constructs a managed /etc/resolv.conf payload beginning with
// ResolvConfMarker. VPN nameservers are placed first and VPN search domains are
// merged ahead of non-duplicate existing search domains.
//
// In split-tunnel mode (fullTunnel == false), non-duplicate existing nameservers
// (such as Tailscale 100.100.100.100 or LAN resolvers) are preserved after the
// VPN nameservers. In full-tunnel mode (fullTunnel == true), only VPN
// nameservers are emitted to prevent DNS leaks.
func BuildResolvConf(existing string, servers []netip.Addr, domains []string, fullTunnel bool) string {
	var (
		existingDomains []string
		existingServers []string
		existingOptions []string
	)

	for _, rawLine := range strings.Split(existing, "\n") {
		line := rawLine
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "search", "domain":
			existingDomains = append(existingDomains, fields[1:]...)
		case "nameserver":
			existingServers = append(existingServers, fields[1])
		case "options":
			existingOptions = append(existingOptions, strings.Join(fields[1:], " "))
		}
	}

	var b strings.Builder
	b.WriteString(ResolvConfMarker)
	b.WriteByte('\n')

	// Merge search domains: VPN domains first, then existing non-duplicate domains.
	seenDomains := make(map[string]struct{})
	var mergedDomains []string
	addDomain := func(raw string) {
		d := strings.TrimSpace(raw)
		d = strings.TrimPrefix(d, "~")
		d = strings.TrimSuffix(d, ".")
		if d == "" {
			return
		}
		key := strings.ToLower(d)
		if _, dup := seenDomains[key]; dup {
			return
		}
		seenDomains[key] = struct{}{}
		mergedDomains = append(mergedDomains, d)
	}
	for _, d := range domains {
		addDomain(d)
	}
	for _, d := range existingDomains {
		addDomain(d)
	}
	if len(mergedDomains) > 0 {
		b.WriteString("search ")
		b.WriteString(strings.Join(mergedDomains, " "))
		b.WriteByte('\n')
	}

	// Emit nameservers: VPN servers first; preserve existing servers only in split-tunnel mode.
	seenServers := make(map[string]struct{})
	addServer := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			s = addr.Unmap().String()
		}
		key := strings.ToLower(s)
		if _, dup := seenServers[key]; dup {
			return
		}
		seenServers[key] = struct{}{}
		b.WriteString("nameserver ")
		b.WriteString(s)
		b.WriteByte('\n')
	}
	for _, srv := range servers {
		if srv.IsValid() {
			addServer(srv.Unmap().String())
		}
	}
	if !fullTunnel {
		for _, srv := range existingServers {
			addServer(srv)
		}
	}

	// Preserve deduplicated options lines from existing resolv.conf.
	seenOpts := make(map[string]struct{})
	for _, opt := range existingOptions {
		if _, dup := seenOpts[opt]; dup {
			continue
		}
		seenOpts[opt] = struct{}{}
		b.WriteString("options ")
		b.WriteString(opt)
		b.WriteByte('\n')
	}

	return b.String()
}

// RestoreResolvConfIfManaged atomically restores backup to path ONLY if the
// current file at path starts with ResolvConfMarker, OR if Tailscale ingested our
// marked resolv.conf into resolv.pre-tailscale-backup.conf while managing path.
// It returns restored=false without touching the file if another daemon or user
// replaced the file independently.
func RestoreResolvConfIfManaged(path string, backup string) (bool, error) {
	cur, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	curStr := string(cur)
	if strings.HasPrefix(curStr, ResolvConfMarker) {
		if err := writeFileAtomic(path, []byte(backup), 0o644); err != nil {
			return false, err
		}
		return true, nil
	}

	// If Tailscale manages /etc/resolv.conf directly, it moves our "# Managed by aws-vpn-cli"
	// file to resolv.pre-tailscale-backup.conf and adopts its nameservers as upstreams.
	// Restoring the original pre-tailscale backup to path triggers tailscaled to immediately
	// re-adopt the original host upstreams and regenerate /etc/resolv.conf.
	if strings.HasPrefix(curStr, "# resolv.conf(5) file generated by tailscale") {
		tsBackupPath := filepath.Join(filepath.Dir(path), "resolv.pre-tailscale-backup.conf")
		if tsRaw, tsErr := os.ReadFile(tsBackupPath); tsErr == nil && strings.HasPrefix(string(tsRaw), ResolvConfMarker) {
			if err := writeFileAtomic(path, []byte(backup), 0o644); err != nil {
				return false, err
			}
			return true, nil
		}
	}

	return false, nil
}
