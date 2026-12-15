//go:build darwin

package tun

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// SIOCAIFADDR_IN6 = _IOW('i', 26, struct in6_aliasreq) on 64-bit Darwin (sizeof = 128).
	siocAIFAddrIn6 uint = 0x8080691a

	// ND6_INFINITE_LIFETIME from Darwin <netinet6/nd6.h>.
	nd6InfiniteLifetime uint32 = 0xffffffff
)

// ifreqFlags matches Darwin's 32-byte struct ifreq for SIOCGIFFLAGS / SIOCSIFFLAGS.
type ifreqFlags struct {
	Name  [unix.IFNAMSIZ]byte
	Flags uint16
	_     [14]byte
}

// inAliasReq matches Darwin's 64-byte struct in_aliasreq (struct ifaliasreq) for SIOCAIFADDR.
type inAliasReq struct {
	Name    [unix.IFNAMSIZ]byte
	Addr    unix.RawSockaddrInet4
	DstAddr unix.RawSockaddrInet4
	Mask    unix.RawSockaddrInet4
}

// in6AddrLifetime matches Darwin's 24-byte struct in6_addrlifetime on 64-bit platforms.
type in6AddrLifetime struct {
	Expire    int64
	Preferred int64
	VLTime    uint32
	PLTime    uint32
}

// in6AliasReq matches Darwin's 128-byte struct in6_aliasreq for SIOCAIFADDR_IN6 on 64-bit platforms.
type in6AliasReq struct {
	Name       [unix.IFNAMSIZ]byte
	Addr       unix.RawSockaddrInet6
	DstAddr    unix.RawSockaddrInet6
	PrefixMask unix.RawSockaddrInet6
	Flags      int32
	Lifetime   in6AddrLifetime
}

// Compile-time layout size checks against XNU ioctl parameter sizes.
var (
	_ [32 - unsafe.Sizeof(ifreqFlags{})]byte
	_ [unsafe.Sizeof(ifreqFlags{}) - 32]byte
	_ [64 - unsafe.Sizeof(inAliasReq{})]byte
	_ [unsafe.Sizeof(inAliasReq{}) - 64]byte
	_ [128 - unsafe.Sizeof(in6AliasReq{})]byte
	_ [unsafe.Sizeof(in6AliasReq{}) - 128]byte
)

func defaultTunName() string {
	return "utun"
}

func normalizeTunName(name string) string {
	if name == "" || name == "tun" {
		return defaultTunName()
	}
	return name
}

func ioctlPtr(fd int, req uint, arg unsafe.Pointer) error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(arg))
	runtime.KeepAlive(arg)
	if errno != 0 {
		return errno
	}
	return nil
}

func openDgramSocket(family int) (int, error) {
	fd, err := unix.Socket(family, unix.SOCK_DGRAM, 0)
	if err != nil {
		return -1, err
	}
	unix.CloseOnExec(fd)
	return fd, nil
}

func configureDevice(name string, cfg AddrConfig) error {
	if len(name) == 0 || len(name) >= unix.IFNAMSIZ {
		return fmt.Errorf("tun: invalid interface name %q", name)
	}

	fd4, err := openDgramSocket(unix.AF_INET)
	if err != nil {
		return fmt.Errorf("tun: open AF_INET ioctl socket: %w", err)
	}
	defer unix.Close(fd4)

	if cfg.MTU > 0 {
		var ifr unix.IfreqMTU
		copy(ifr.Name[:], name)
		ifr.MTU = int32(cfg.MTU)
		if err := unix.IoctlSetIfreqMTU(fd4, &ifr); err != nil {
			return fmt.Errorf("tun: SIOCSIFMTU %d on %q: %w", cfg.MTU, name, err)
		}
	}

	if cfg.HasIPv4() {
		local4 := cfg.IPv4.Addr().Unmap()
		peer4 := local4
		if cfg.IPv4Peer.IsValid() {
			peer4 = cfg.IPv4Peer.Unmap()
		}

		var req inAliasReq
		copy(req.Name[:], name)
		req.Addr = unix.RawSockaddrInet4{
			Len:    unix.SizeofSockaddrInet4,
			Family: unix.AF_INET,
			Addr:   local4.As4(),
		}
		req.DstAddr = unix.RawSockaddrInet4{
			Len:    unix.SizeofSockaddrInet4,
			Family: unix.AF_INET,
			Addr:   peer4.As4(),
		}
		req.Mask = unix.RawSockaddrInet4{
			Len:    unix.SizeofSockaddrInet4,
			Family: unix.AF_INET,
			Addr:   cfg.IPv4Mask(),
		}
		if err := ioctlPtr(fd4, unix.SIOCAIFADDR, unsafe.Pointer(&req)); err != nil {
			return fmt.Errorf("tun: SIOCAIFADDR %s on %q: %w", cfg.IPv4, name, err)
		}
	}

	if cfg.HasIPv6() {
		fd6, err := openDgramSocket(unix.AF_INET6)
		if err != nil {
			return fmt.Errorf("tun: open AF_INET6 ioctl socket: %w", err)
		}
		defer unix.Close(fd6)

		local6 := cfg.IPv6.Addr().Unmap()
		var req in6AliasReq
		copy(req.Name[:], name)
		req.Addr = unix.RawSockaddrInet6{
			Len:    unix.SizeofSockaddrInet6,
			Family: unix.AF_INET6,
			Addr:   local6.As16(),
		}
		if cfg.IPv6Peer.IsValid() {
			peer6 := cfg.IPv6Peer.Unmap()
			req.DstAddr = unix.RawSockaddrInet6{
				Len:    unix.SizeofSockaddrInet6,
				Family: unix.AF_INET6,
				Addr:   peer6.As16(),
			}
		}
		req.PrefixMask = unix.RawSockaddrInet6{
			Len:    unix.SizeofSockaddrInet6,
			Family: unix.AF_INET6,
			Addr:   cfg.IPv6Mask(),
		}
		req.Lifetime = in6AddrLifetime{
			VLTime: nd6InfiniteLifetime,
			PLTime: nd6InfiniteLifetime,
		}
		if err := ioctlPtr(fd6, siocAIFAddrIn6, unsafe.Pointer(&req)); err != nil {
			return fmt.Errorf("tun: SIOCAIFADDR_IN6 %s on %q: %w", cfg.IPv6, name, err)
		}
	}

	var ifr ifreqFlags
	copy(ifr.Name[:], name)
	if err := ioctlPtr(fd4, unix.SIOCGIFFLAGS, unsafe.Pointer(&ifr)); err != nil {
		return fmt.Errorf("tun: SIOCGIFFLAGS on %q: %w", name, err)
	}
	ifr.Flags |= unix.IFF_UP | unix.IFF_RUNNING
	if err := ioctlPtr(fd4, unix.SIOCSIFFLAGS, unsafe.Pointer(&ifr)); err != nil {
		return fmt.Errorf("tun: SIOCSIFFLAGS on %q: %w", name, err)
	}

	return nil
}
