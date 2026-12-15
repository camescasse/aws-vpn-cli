//go:build linux

package tun

import (
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
)

func defaultTunName() string {
	return "awsvpn0"
}

func normalizeTunName(name string) string {
	if name == "" {
		return defaultTunName()
	}
	return name
}

func configureDevice(name string, cfg AddrConfig) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("tun: lookup link %q: %w", name, err)
	}

	if cfg.MTU > 0 {
		if err := netlink.LinkSetMTU(link, cfg.MTU); err != nil {
			return fmt.Errorf("tun: set MTU %d on %q: %w", cfg.MTU, name, err)
		}
	}

	if cfg.HasIPv4() {
		ip4 := cfg.IPv4.Addr().Unmap()
		mask := net.CIDRMask(cfg.IPv4.Bits(), 32)
		addr := &netlink.Addr{
			IPNet: &net.IPNet{
				IP:   net.IP(ip4.AsSlice()),
				Mask: mask,
			},
		}
		if cfg.IPv4Peer.IsValid() {
			peer4 := cfg.IPv4Peer.Unmap()
			addr.Peer = &net.IPNet{
				IP:   net.IP(peer4.AsSlice()),
				Mask: mask,
			}
		}
		if err := netlink.AddrReplace(link, addr); err != nil {
			return fmt.Errorf("tun: configure IPv4 %s on %q: %w", cfg.IPv4, name, err)
		}
	}

	if cfg.HasIPv6() {
		ip6 := cfg.IPv6.Addr().Unmap()
		mask := net.CIDRMask(cfg.IPv6.Bits(), 128)
		addr := &netlink.Addr{
			IPNet: &net.IPNet{
				IP:   net.IP(ip6.AsSlice()),
				Mask: mask,
			},
		}
		if cfg.IPv6Peer.IsValid() {
			peer6 := cfg.IPv6Peer.Unmap()
			addr.Peer = &net.IPNet{
				IP:   net.IP(peer6.AsSlice()),
				Mask: mask,
			}
		}
		if err := netlink.AddrReplace(link, addr); err != nil {
			return fmt.Errorf("tun: configure IPv6 %s on %q: %w", cfg.IPv6, name, err)
		}
	}

	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("tun: bring up %q: %w", name, err)
	}
	return nil
}
