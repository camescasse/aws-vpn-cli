//go:build linux

package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

const (
	defaultResolvConfPath = "/etc/resolv.conf"

	resolveBusName   = "org.freedesktop.resolve1"
	resolveObjPath   = dbus.ObjectPath("/org/freedesktop/resolve1")
	resolveMgrIface  = "org.freedesktop.resolve1.Manager"
	resolvedStubAddr = "127.0.0.53"
)

type resolvedLinkDNS struct {
	Family int32
	Addr   []byte
}

type resolvedLinkDomain struct {
	Domain      string
	RoutingOnly bool
}

type linuxDNSBackend struct {
	resolvConfPath string
}

func newOSDNSBackend() DNSBackend {
	return &linuxDNSBackend{
		resolvConfPath: defaultResolvConfPath,
	}
}

func (b *linuxDNSBackend) Name() string {
	return DNSBackendResolved
}

func (b *linuxDNSBackend) Prepare(ctx context.Context, cfg DNSConfig) (DNSState, error) {
	if b.isResolvedActive(ctx) {
		return DNSState{
			Backend: DNSBackendResolved,
		}, nil
	}

	backup, err := os.ReadFile(b.resolvConfPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return DNSState{}, fmt.Errorf("netcfg: read %s: %w", b.resolvConfPath, err)
	}
	return DNSState{
		Backend:          DNSBackendResolvConf,
		ResolvConfPath:   b.resolvConfPath,
		ResolvConfBackup: string(backup),
	}, nil
}

func (b *linuxDNSBackend) Apply(ctx context.Context, cfg DNSConfig) (DNSState, error) {
	if b.isResolvedActive(ctx) {
		if err := b.applyResolved(ctx, cfg); err != nil {
			return DNSState{}, err
		}
		return DNSState{
			Backend: DNSBackendResolved,
		}, nil
	}

	existingBytes, err := os.ReadFile(b.resolvConfPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return DNSState{}, fmt.Errorf("netcfg: read %s: %w", b.resolvConfPath, err)
	}
	existing := string(existingBytes)

	domains := make([]string, 0, len(cfg.OverrideDomains)+len(cfg.SearchDomains))
	domains = append(domains, cfg.OverrideDomains...)
	domains = append(domains, cfg.SearchDomains...)

	rendered := BuildResolvConf(existing, cfg.Servers, domains, cfg.FullTunnel)
	if err := writeFileAtomic(b.resolvConfPath, []byte(rendered), 0o644); err != nil {
		return DNSState{}, fmt.Errorf("netcfg: write %s: %w", b.resolvConfPath, err)
	}
	return DNSState{
		Backend:          DNSBackendResolvConf,
		ResolvConfPath:   b.resolvConfPath,
		ResolvConfBackup: existing,
	}, nil
}

func (b *linuxDNSBackend) Revert(ctx context.Context, tunIface string, st DNSState) error {
	switch st.Backend {
	case DNSBackendResolvConf:
		path := st.ResolvConfPath
		if path == "" {
			path = b.resolvConfPath
		}
		_, err := RestoreResolvConfIfManaged(path, st.ResolvConfBackup)
		return err
	case DNSBackendResolved:
		return b.revertResolved(ctx, tunIface)
	default:
		return nil
	}
}

func (b *linuxDNSBackend) isResolvedActive(ctx context.Context) bool {
	if !resolvConfPointsToResolved(b.resolvConfPath) {
		return false
	}
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return false
	}
	defer conn.Close()

	var hasOwner bool
	err = conn.BusObject().CallWithContext(
		ctx,
		"org.freedesktop.DBus.NameHasOwner",
		0,
		resolveBusName,
	).Store(&hasOwner)
	return err == nil && hasOwner
}

func resolvConfPointsToResolved(path string) bool {
	if target, err := os.Readlink(path); err == nil {
		if strings.Contains(target, "systemd/resolve") {
			return true
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := rawLine
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "nameserver") && fields[1] == resolvedStubAddr {
			return true
		}
	}
	return false
}

func (b *linuxDNSBackend) applyResolved(ctx context.Context, cfg DNSConfig) error {
	ifi, err := net.InterfaceByName(cfg.TunIface)
	if err != nil {
		return fmt.Errorf("netcfg: lookup interface %q for systemd-resolved: %w", cfg.TunIface, err)
	}
	linkIdx := int32(ifi.Index)

	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return fmt.Errorf("netcfg: connect system dbus: %w", err)
	}
	defer conn.Close()

	obj := conn.Object(resolveBusName, resolveObjPath)

	dnsEntries := make([]resolvedLinkDNS, 0, len(cfg.Servers))
	for _, srv := range cfg.Servers {
		if !srv.IsValid() {
			continue
		}
		ip := srv.Unmap()
		if ip.Is4() {
			dnsEntries = append(dnsEntries, resolvedLinkDNS{
				Family: unix.AF_INET,
				Addr:   ip.AsSlice(),
			})
		} else if ip.Is6() {
			dnsEntries = append(dnsEntries, resolvedLinkDNS{
				Family: unix.AF_INET6,
				Addr:   ip.AsSlice(),
			})
		}
	}

	if err := obj.CallWithContext(ctx, resolveMgrIface+".SetLinkDNS", 0, linkIdx, dnsEntries).Err; err != nil {
		return fmt.Errorf("netcfg: SetLinkDNS(%s): %w", cfg.TunIface, err)
	}

	domains := buildResolvedDomains(cfg.SearchDomains, cfg.OverrideDomains)
	if err := obj.CallWithContext(ctx, resolveMgrIface+".SetLinkDomains", 0, linkIdx, domains).Err; err != nil {
		return fmt.Errorf("netcfg: SetLinkDomains(%s): %w", cfg.TunIface, err)
	}

	defaultRoute := len(cfg.OverrideDomains) == 0
	if err := obj.CallWithContext(ctx, resolveMgrIface+".SetLinkDefaultRoute", 0, linkIdx, defaultRoute).Err; err != nil {
		// Older systemd-resolved versions may not expose SetLinkDefaultRoute; routing-only "."
		// already directs queries cleanly when OverrideDomains is empty.
		var dbusErr dbus.Error
		if !errors.As(err, &dbusErr) || dbusErr.Name != "org.freedesktop.DBus.Error.UnknownMethod" {
			return fmt.Errorf("netcfg: SetLinkDefaultRoute(%s, %v): %w", cfg.TunIface, defaultRoute, err)
		}
	}

	return nil
}

func (b *linuxDNSBackend) revertResolved(ctx context.Context, tunIface string) error {
	if tunIface == "" {
		return nil
	}
	ifi, err := net.InterfaceByName(tunIface)
	if err != nil {
		// If the TUN interface is already gone, systemd-resolved automatically reverted its link state.
		return nil
	}

	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return fmt.Errorf("netcfg: connect system dbus for revert: %w", err)
	}
	defer conn.Close()

	obj := conn.Object(resolveBusName, resolveObjPath)
	if err := obj.CallWithContext(ctx, resolveMgrIface+".RevertLink", 0, int32(ifi.Index)).Err; err != nil {
		return fmt.Errorf("netcfg: RevertLink(%s): %w", tunIface, err)
	}
	return nil
}

func buildResolvedDomains(searchDomains, overrideDomains []string) []resolvedLinkDomain {
	seen := make(map[string]struct{})
	var out []resolvedLinkDomain

	add := func(raw string, routingOnly bool) {
		d := strings.TrimSpace(raw)
		d = strings.TrimPrefix(d, "~")
		if d != "." {
			d = strings.TrimSuffix(d, ".")
		}
		if d == "" {
			return
		}
		key := strings.ToLower(d)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, resolvedLinkDomain{
			Domain:      d,
			RoutingOnly: routingOnly,
		})
	}

	if len(overrideDomains) > 0 {
		for _, d := range overrideDomains {
			add(d, true)
		}
		for _, d := range searchDomains {
			add(d, false)
		}
		return out
	}

	for _, d := range searchDomains {
		add(d, false)
	}
	// Route all queries to the VPN link (equivalent to resolvectl "~.") so AWS Client VPN
	// resolves both private Route 53 hosted zones and public names cleanly.
	add(".", true)
	return out
}
