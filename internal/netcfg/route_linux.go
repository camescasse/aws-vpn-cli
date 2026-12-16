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

// linuxRouteBackend puts the tunnel routes into the guard table. The guard
// rule gives that table priority over the main table.
type linuxRouteBackend struct {
	table  int
	metric int
}

func newOSRouteBackend() RouteBackend {
	return &linuxRouteBackend{table: GuardTable, metric: guardTunMetric}
}

func (b *linuxRouteBackend) LookupDefaultGateway(dst netip.Addr) (GatewayInfo, error) {
	if !dst.IsValid() {
		return GatewayInfo{}, errors.New("netcfg: invalid destination IP")
	}
	ip := dst.Unmap()
	routes, err := netlink.RouteGet(net.IP(ip.AsSlice()))
	if err != nil {
		return GatewayInfo{}, fmt.Errorf("netcfg: netlink RouteGet(%s): %w", ip, err)
	}
	if len(routes) == 0 {
		return GatewayInfo{}, fmt.Errorf("netcfg: no route to %s", ip)
	}

	r := routes[0]
	info := GatewayInfo{
		LinkIndex: r.LinkIndex,
	}
	if r.LinkIndex > 0 {
		if link, lErr := netlink.LinkByIndex(r.LinkIndex); lErr == nil && link != nil {
			info.Iface = link.Attrs().Name
		}
	}
	if len(r.Gw) > 0 {
		if gwAddr, ok := netip.AddrFromSlice(r.Gw); ok {
			info.Gateway = gwAddr.Unmap()
		}
	}
	if !info.Gateway.IsValid() {
		info.Direct = true
	}
	return info, nil
}

func (b *linuxRouteBackend) AddHostRoute(prefix netip.Prefix, gw GatewayInfo) error {
	linkIdx := gw.LinkIndex
	if linkIdx == 0 && gw.Iface != "" {
		link, err := netlink.LinkByName(gw.Iface)
		if err != nil {
			return fmt.Errorf("netcfg: lookup link %q: %w", gw.Iface, err)
		}
		linkIdx = link.Attrs().Index
	}

	r := &netlink.Route{
		LinkIndex: linkIdx,
		Dst:       prefixToIPNet(prefix),
	}
	if gw.Gateway.IsValid() {
		r.Gw = net.IP(gw.Gateway.Unmap().AsSlice())
	} else {
		r.Scope = interfaceRouteScope(prefix)
	}

	if err := netlink.RouteReplace(r); err != nil {
		return fmt.Errorf("netcfg: netlink RouteReplace(%s): %w", prefix, err)
	}
	return nil
}

func (b *linuxRouteBackend) DeleteHostRoute(prefix netip.Prefix, gw GatewayInfo) error {
	linkIdx := gw.LinkIndex
	if linkIdx == 0 && gw.Iface != "" {
		link, err := netlink.LinkByName(gw.Iface)
		if err != nil {
			if isLinkNotFound(err) {
				return nil
			}
			return fmt.Errorf("netcfg: lookup link %q: %w", gw.Iface, err)
		}
		linkIdx = link.Attrs().Index
	}

	r := &netlink.Route{
		LinkIndex: linkIdx,
		Dst:       prefixToIPNet(prefix),
	}
	if gw.Gateway.IsValid() {
		r.Gw = net.IP(gw.Gateway.Unmap().AsSlice())
	} else {
		r.Scope = interfaceRouteScope(prefix)
	}

	err := netlink.RouteDel(r)
	if err != nil && !isRouteNotFound(err) {
		return fmt.Errorf("netcfg: netlink RouteDel(%s): %w", prefix, err)
	}
	return nil
}

func (b *linuxRouteBackend) AddInterfaceRoute(iface string, prefix netip.Prefix) error {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return fmt.Errorf("netcfg: lookup link %q: %w", iface, err)
	}

	r := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       prefixToIPNet(prefix),
		Scope:     interfaceRouteScope(prefix),
		Table:     b.table,
		Priority:  b.metric,
	}
	if err := netlink.RouteReplace(r); err != nil {
		return fmt.Errorf("netcfg: netlink RouteReplace(%s dev %s): %w", prefix, iface, err)
	}
	return nil
}

func (b *linuxRouteBackend) DeleteInterfaceRoute(iface string, prefix netip.Prefix) error {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		if isLinkNotFound(err) {
			return nil
		}
		return fmt.Errorf("netcfg: lookup link %q: %w", iface, err)
	}

	r := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       prefixToIPNet(prefix),
		Scope:     interfaceRouteScope(prefix),
		Table:     b.table,
		Priority:  b.metric,
	}
	err = netlink.RouteDel(r)
	if err != nil && !isRouteNotFound(err) {
		return fmt.Errorf("netcfg: netlink RouteDel(%s dev %s): %w", prefix, iface, err)
	}
	return nil
}

func prefixToIPNet(pfx netip.Prefix) *net.IPNet {
	masked := pfx.Masked()
	ip := masked.Addr().Unmap()
	bits := 32
	if ip.Is6() {
		bits = 128
	}
	return &net.IPNet{
		IP:   net.IP(ip.AsSlice()),
		Mask: net.CIDRMask(masked.Bits(), bits),
	}
}

func interfaceRouteScope(pfx netip.Prefix) netlink.Scope {
	if pfx.Addr().Unmap().Is4() {
		return netlink.SCOPE_LINK
	}
	return netlink.SCOPE_UNIVERSE
}

func isRouteNotFound(err error) bool {
	return errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENETUNREACH)
}

func isLinkNotFound(err error) bool {
	var lnf netlink.LinkNotFoundError
	return errors.As(err, &lnf) || errors.Is(err, unix.ENODEV)
}
