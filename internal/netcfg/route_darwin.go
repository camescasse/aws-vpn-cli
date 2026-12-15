//go:build darwin

package netcfg

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync/atomic"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

type darwinRouteBackend struct {
	seq atomic.Int32
}

func newOSRouteBackend() RouteBackend {
	return &darwinRouteBackend{}
}

func (b *darwinRouteBackend) LookupDefaultGateway(dst netip.Addr) (GatewayInfo, error) {
	if !dst.IsValid() {
		return GatewayInfo{}, errors.New("netcfg: invalid destination IP")
	}
	dst = dst.Unmap()
	af := unix.AF_INET
	if dst.Is6() {
		af = unix.AF_INET6
	}

	rib, err := route.FetchRIB(af, route.RIBTypeRoute, 0)
	if err != nil {
		return GatewayInfo{}, fmt.Errorf("netcfg: FetchRIB: %w", err)
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return GatewayInfo{}, fmt.Errorf("netcfg: ParseRIB: %w", err)
	}

	var (
		found    bool
		bestBits = -1
		bestInfo GatewayInfo
	)

	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok {
			continue
		}
		if rm.Flags&unix.RTF_UP == 0 {
			continue
		}
		if rm.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE|unix.RTF_IFSCOPE) != 0 {
			continue
		}

		pfx, ok := darwinRoutePrefix(rm, dst.Is4())
		if !ok || !pfx.Contains(dst) {
			continue
		}
		if pfx.Bits() <= bestBits {
			continue
		}

		info := GatewayInfo{
			LinkIndex: rm.Index,
		}
		if len(rm.Addrs) > unix.RTAX_GATEWAY && rm.Addrs[unix.RTAX_GATEWAY] != nil {
			switch gw := rm.Addrs[unix.RTAX_GATEWAY].(type) {
			case *route.Inet4Addr:
				if rm.Flags&unix.RTF_GATEWAY != 0 {
					info.Gateway = netip.AddrFrom4(gw.IP)
				} else {
					info.Direct = true
				}
			case *route.Inet6Addr:
				if rm.Flags&unix.RTF_GATEWAY != 0 {
					addr := netip.AddrFrom16(gw.IP)
					if gw.ZoneID > 0 {
						if ifi, err := net.InterfaceByIndex(gw.ZoneID); err == nil {
							addr = addr.WithZone(ifi.Name)
							if info.LinkIndex == 0 {
								info.LinkIndex = gw.ZoneID
							}
						}
					}
					info.Gateway = addr
				} else {
					info.Direct = true
				}
			case *route.LinkAddr:
				info.Direct = true
				if gw.Index > 0 && info.LinkIndex == 0 {
					info.LinkIndex = gw.Index
				}
				if gw.Name != "" {
					info.Iface = gw.Name
				}
			default:
				info.Direct = true
			}
		} else {
			info.Direct = true
		}

		if info.Iface == "" && info.LinkIndex > 0 {
			if ifi, err := net.InterfaceByIndex(info.LinkIndex); err == nil {
				info.Iface = ifi.Name
			}
		}

		bestBits = pfx.Bits()
		bestInfo = info
		found = true
	}

	if !found {
		return GatewayInfo{}, fmt.Errorf("netcfg: no route to %s in Darwin RIB", dst)
	}
	return bestInfo, nil
}

func (b *darwinRouteBackend) AddHostRoute(prefix netip.Prefix, gw GatewayInfo) error {
	rm := b.buildHostRouteMsg(unix.RTM_ADD, prefix, gw)
	err := b.sendRouteMsg(rm)
	if errors.Is(err, unix.EEXIST) {
		rm.Type = unix.RTM_CHANGE
		rm.Seq = int(b.seq.Add(1))
		err = b.sendRouteMsg(rm)
	}
	if err != nil {
		return fmt.Errorf("netcfg: darwin RTM_ADD host %s: %w", prefix, err)
	}
	return nil
}

func (b *darwinRouteBackend) DeleteHostRoute(prefix netip.Prefix, gw GatewayInfo) error {
	rm := b.buildHostRouteMsg(unix.RTM_DELETE, prefix, gw)
	err := b.sendRouteMsg(rm)
	if err != nil && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("netcfg: darwin RTM_DELETE host %s: %w", prefix, err)
	}
	return nil
}

func (b *darwinRouteBackend) AddInterfaceRoute(iface string, prefix netip.Prefix) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return fmt.Errorf("netcfg: lookup interface %q: %w", iface, err)
	}
	rm := b.buildIfaceRouteMsg(unix.RTM_ADD, ifi.Index, iface, prefix)
	err = b.sendRouteMsg(rm)
	if errors.Is(err, unix.EEXIST) {
		rm.Type = unix.RTM_CHANGE
		rm.Seq = int(b.seq.Add(1))
		err = b.sendRouteMsg(rm)
	}
	if err != nil {
		return fmt.Errorf("netcfg: darwin RTM_ADD %s dev %s: %w", prefix, iface, err)
	}
	return nil
}

func (b *darwinRouteBackend) DeleteInterfaceRoute(iface string, prefix netip.Prefix) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		// If the TUN interface was already destroyed, Darwin automatically purged its routes.
		return nil
	}
	rm := b.buildIfaceRouteMsg(unix.RTM_DELETE, ifi.Index, iface, prefix)
	err = b.sendRouteMsg(rm)
	if err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENXIO) {
		return fmt.Errorf("netcfg: darwin RTM_DELETE %s dev %s: %w", prefix, iface, err)
	}
	return nil
}

func (b *darwinRouteBackend) buildHostRouteMsg(msgType int, prefix netip.Prefix, gw GatewayInfo) *route.RouteMessage {
	masked := prefix.Masked()
	isHost := isHostPrefix(masked)
	flags := unix.RTF_UP | unix.RTF_STATIC
	if isHost {
		flags |= unix.RTF_HOST
	}

	linkIdx := gw.LinkIndex
	if linkIdx == 0 && gw.Iface != "" {
		if ifi, err := net.InterfaceByName(gw.Iface); err == nil {
			linkIdx = ifi.Index
		}
	}

	addrs := make([]route.Addr, unix.RTAX_NETMASK+1)
	addrs[unix.RTAX_DST] = toRouteAddr(masked.Addr(), 0)
	if gw.Gateway.IsValid() {
		flags |= unix.RTF_GATEWAY
		addrs[unix.RTAX_GATEWAY] = toRouteAddr(gw.Gateway, linkIdx)
	} else {
		addrs[unix.RTAX_GATEWAY] = &route.LinkAddr{Index: linkIdx, Name: gw.Iface}
	}
	if !isHost {
		addrs[unix.RTAX_NETMASK] = toRouteMask(masked)
	}

	return &route.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    msgType,
		Flags:   flags,
		Index:   linkIdx,
		ID:      uintptr(os.Getpid()),
		Seq:     int(b.seq.Add(1)),
		Addrs:   addrs,
	}
}

func (b *darwinRouteBackend) buildIfaceRouteMsg(msgType int, linkIdx int, iface string, prefix netip.Prefix) *route.RouteMessage {
	masked := prefix.Masked()
	isHost := isHostPrefix(masked)
	flags := unix.RTF_UP | unix.RTF_STATIC
	if isHost {
		flags |= unix.RTF_HOST
	}

	addrs := make([]route.Addr, unix.RTAX_NETMASK+1)
	addrs[unix.RTAX_DST] = toRouteAddr(masked.Addr(), 0)
	addrs[unix.RTAX_GATEWAY] = &route.LinkAddr{Index: linkIdx, Name: iface}
	if !isHost {
		addrs[unix.RTAX_NETMASK] = toRouteMask(masked)
	}

	return &route.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    msgType,
		Flags:   flags,
		Index:   linkIdx,
		ID:      uintptr(os.Getpid()),
		Seq:     int(b.seq.Add(1)),
		Addrs:   addrs,
	}
}

func (b *darwinRouteBackend) sendRouteMsg(rm *route.RouteMessage) error {
	raw, err := rm.Marshal()
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return err
	}
	unix.CloseOnExec(fd)
	defer unix.Close(fd)

	_, err = unix.Write(fd, raw)
	return err
}

func isHostPrefix(pfx netip.Prefix) bool {
	addr := pfx.Addr().Unmap()
	return (addr.Is4() && pfx.Bits() == 32) || (addr.Is6() && pfx.Bits() == 128)
}

func toRouteAddr(addr netip.Addr, fallbackZoneID int) route.Addr {
	addr = addr.Unmap()
	if addr.Is4() {
		return &route.Inet4Addr{IP: addr.As4()}
	}
	ip16 := addr.As16()
	zoneID := fallbackZoneID
	if z := addr.Zone(); z != "" {
		if ifi, err := net.InterfaceByName(z); err == nil {
			zoneID = ifi.Index
		}
	}
	// XNU/KAME routing sockets embed the scope ID in bytes 2..3 for link-local IPv6 gateways.
	if addr.IsLinkLocalUnicast() && zoneID > 0 && zoneID <= 0xffff {
		binary.BigEndian.PutUint16(ip16[2:4], uint16(zoneID))
	}
	return &route.Inet6Addr{IP: ip16, ZoneID: zoneID}
}

func toRouteMask(pfx netip.Prefix) route.Addr {
	addr := pfx.Addr().Unmap()
	if addr.Is4() {
		var mask [4]byte
		copy(mask[:], net.CIDRMask(pfx.Bits(), 32))
		return &route.Inet4Addr{IP: mask}
	}
	var mask [16]byte
	copy(mask[:], net.CIDRMask(pfx.Bits(), 128))
	return &route.Inet6Addr{IP: mask}
}

func darwinRoutePrefix(rm *route.RouteMessage, wantV4 bool) (netip.Prefix, bool) {
	if len(rm.Addrs) <= unix.RTAX_DST || rm.Addrs[unix.RTAX_DST] == nil {
		return netip.Prefix{}, false
	}

	if wantV4 {
		dst, ok := rm.Addrs[unix.RTAX_DST].(*route.Inet4Addr)
		if !ok {
			return netip.Prefix{}, false
		}
		bits := 0
		if rm.Flags&unix.RTF_HOST != 0 {
			bits = 32
		} else if len(rm.Addrs) > unix.RTAX_NETMASK && rm.Addrs[unix.RTAX_NETMASK] != nil {
			mask, ok := rm.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr)
			if !ok {
				return netip.Prefix{}, false
			}
			ones, total := net.IPMask(mask.IP[:]).Size()
			if total == 0 {
				return netip.Prefix{}, false
			}
			bits = ones
		}
		return netip.PrefixFrom(netip.AddrFrom4(dst.IP), bits).Masked(), true
	}

	dst, ok := rm.Addrs[unix.RTAX_DST].(*route.Inet6Addr)
	if !ok {
		return netip.Prefix{}, false
	}
	bits := 0
	if rm.Flags&unix.RTF_HOST != 0 {
		bits = 128
	} else if len(rm.Addrs) > unix.RTAX_NETMASK && rm.Addrs[unix.RTAX_NETMASK] != nil {
		mask, ok := rm.Addrs[unix.RTAX_NETMASK].(*route.Inet6Addr)
		if !ok {
			return netip.Prefix{}, false
		}
		ones, total := net.IPMask(mask.IP[:]).Size()
		if total == 0 {
			return netip.Prefix{}, false
		}
		bits = ones
	}
	return netip.PrefixFrom(netip.AddrFrom16(dst.IP), bits).Masked(), true
}
