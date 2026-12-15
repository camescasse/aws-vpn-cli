package ovpn

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"
)

// PacketTransport abstracts framed OpenVPN packet I/O over UDP, TCP, or in-memory test links.
type PacketTransport interface {
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) error
	SetReadDeadline(t time.Time) error
	RemoteAddr() netip.AddrPort
	Proto() Proto
	Close() error
}

// ResolvedEndpoint represents a DNS-resolved, IP-pinned OpenVPN server endpoint.
// Pinning AddrPort ensures that the 2-step SAML handshake hits the same AWS gateway instance.
type ResolvedEndpoint struct {
	Hostname  string         // Original configured hostname or IP string.
	QueryHost string         // Actual hostname queried (with random prefix when remote-random-hostname is set).
	AddrPort  netip.AddrPort // Pinned IP and port.
	Proto     Proto          // Effective transport protocol.
}

// Resolver abstracts DNS lookups for testability.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// ResolveRemote resolves a Remote into a pinned IP endpoint, applying
// `remote-random-hostname` when configured and when remote.Host is a DNS name.
func ResolveRemote(ctx context.Context, r Remote, randomHostname bool, resolver Resolver) (ResolvedEndpoint, error) {
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	proto := r.Proto
	if proto == "" {
		proto = ProtoUDP
	}
	port := r.Port
	if port == 0 {
		port = 1194
	}

	// If Host is already an IP literal, use it directly without random prefix.
	if addr, err := netip.ParseAddr(r.Host); err == nil {
		addr = addr.Unmap()
		if proto.IPNetwork() == "ip4" && !addr.Is4() {
			return ResolvedEndpoint{}, fmt.Errorf("remote %s is IPv6 but proto is %s", r.Host, proto)
		}
		if proto.IPNetwork() == "ip6" && !addr.Is6() {
			return ResolvedEndpoint{}, fmt.Errorf("remote %s is IPv4 but proto is %s", r.Host, proto)
		}
		return ResolvedEndpoint{
			Hostname:  r.Host,
			QueryHost: r.Host,
			AddrPort:  netip.AddrPortFrom(addr, port),
			Proto:     proto,
		}, nil
	}

	queryHost := r.Host
	if randomHostname {
		var rnd [12]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return ResolvedEndpoint{}, fmt.Errorf("generate random hostname prefix: %w", err)
		}
		queryHost = hex.EncodeToString(rnd[:]) + "." + r.Host
	}

	ips, err := resolver.LookupNetIP(ctx, proto.IPNetwork(), queryHost)
	if err != nil {
		return ResolvedEndpoint{}, fmt.Errorf("resolve %s: %w", queryHost, err)
	}
	if len(ips) == 0 {
		return ResolvedEndpoint{}, fmt.Errorf("resolve %s: no addresses returned", queryHost)
	}

	// Prefer an IPv4 address when proto doesn't force IPv6 (matching OpenVPN default preference),
	// otherwise take the first returned address (works seamlessly for IPv6-only endpoints).
	chosen := ips[0].Unmap()
	if proto == ProtoUDP || proto == ProtoTCP {
		for _, ip := range ips {
			u := ip.Unmap()
			if u.Is4() {
				chosen = u
				break
			}
		}
	}

	return ResolvedEndpoint{
		Hostname:  r.Host,
		QueryHost: queryHost,
		AddrPort:  netip.AddrPortFrom(chosen, port),
		Proto:     proto,
	}, nil
}

// SelectRemotes returns a copy of cfg.Remotes, shuffled if RemoteRandom is enabled.
func SelectRemotes(cfg *Config) []Remote {
	out := make([]Remote, len(cfg.Remotes))
	copy(out, cfg.Remotes)
	if cfg.RemoteRandom && len(out) > 1 {
		mathrand.Shuffle(len(out), func(i, j int) {
			out[i], out[j] = out[j], out[i]
		})
	}
	return out
}

// DialEndpoint connects to a resolved, IP-pinned endpoint using UDP or TCP.
func DialEndpoint(ctx context.Context, ep ResolvedEndpoint) (PacketTransport, error) {
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	network := ep.Proto.Network()
	if ep.Proto == ProtoUDP {
		if ep.AddrPort.Addr().Is6() {
			network = "udp6"
		} else {
			network = "udp4"
		}
	} else if ep.Proto == ProtoTCP {
		if ep.AddrPort.Addr().Is6() {
			network = "tcp6"
		} else {
			network = "tcp4"
		}
	}

	conn, err := dialer.DialContext(ctx, network, ep.AddrPort.String())
	if err != nil {
		return nil, fmt.Errorf("dial %s %s: %w", network, ep.AddrPort, err)
	}

	if ep.Proto.IsTCP() {
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(30 * time.Second)
		}
		return NewTCPTransport(conn, ep.AddrPort, ep.Proto), nil
	}
	return NewUDPTransport(conn, ep.AddrPort, ep.Proto), nil
}

// UDPTransport wraps a connected UDP net.Conn as a PacketTransport.
type UDPTransport struct {
	conn   net.Conn
	remote netip.AddrPort
	proto  Proto
}

func NewUDPTransport(conn net.Conn, remote netip.AddrPort, proto Proto) *UDPTransport {
	return &UDPTransport{conn: conn, remote: remote, proto: proto}
}

func (u *UDPTransport) ReadPacket(buf []byte) (int, error) {
	return u.conn.Read(buf)
}

func (u *UDPTransport) WritePacket(pkt []byte) error {
	n, err := u.conn.Write(pkt)
	if err != nil {
		return err
	}
	if n != len(pkt) {
		return io.ErrShortWrite
	}
	return nil
}

func (u *UDPTransport) SetReadDeadline(t time.Time) error {
	return u.conn.SetReadDeadline(t)
}

func (u *UDPTransport) RemoteAddr() netip.AddrPort { return u.remote }
func (u *UDPTransport) Proto() Proto               { return u.proto }
func (u *UDPTransport) Close() error               { return u.conn.Close() }

// TCPTransport implements OpenVPN's 2-byte big-endian length-prefixed framing over a stream net.Conn.
type TCPTransport struct {
	conn   net.Conn
	remote netip.AddrPort
	proto  Proto

	writeMu  sync.Mutex
	writeBuf []byte
}

func NewTCPTransport(conn net.Conn, remote netip.AddrPort, proto Proto) *TCPTransport {
	return &TCPTransport{
		conn:     conn,
		remote:   remote,
		proto:    proto,
		writeBuf: make([]byte, 0, 2048),
	}
}

func (t *TCPTransport) ReadPacket(buf []byte) (int, error) {
	var lenHdr [2]byte
	if _, err := io.ReadFull(t.conn, lenHdr[:]); err != nil {
		return 0, err
	}
	pktLen := int(binary.BigEndian.Uint16(lenHdr[:]))
	if pktLen == 0 {
		return 0, errors.New("tcp transport: zero-length OpenVPN packet")
	}
	if pktLen > len(buf) {
		// Drain oversized frame to keep stream aligned, then report error.
		_, _ = io.CopyN(io.Discard, t.conn, int64(pktLen))
		return 0, fmt.Errorf("tcp transport: packet size %d exceeds buffer %d", pktLen, len(buf))
	}
	if _, err := io.ReadFull(t.conn, buf[:pktLen]); err != nil {
		return 0, err
	}
	return pktLen, nil
}

func (t *TCPTransport) WritePacket(pkt []byte) error {
	if len(pkt) == 0 || len(pkt) > 0xFFFF {
		return fmt.Errorf("tcp transport: invalid packet length %d", len(pkt))
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()

	needed := 2 + len(pkt)
	if cap(t.writeBuf) < needed {
		t.writeBuf = make([]byte, needed)
	} else {
		t.writeBuf = t.writeBuf[:needed]
	}
	binary.BigEndian.PutUint16(t.writeBuf[:2], uint16(len(pkt)))
	copy(t.writeBuf[2:], pkt)

	n, err := t.conn.Write(t.writeBuf)
	if err != nil {
		return err
	}
	if n != needed {
		return io.ErrShortWrite
	}
	return nil
}

func (t *TCPTransport) SetReadDeadline(dl time.Time) error {
	return t.conn.SetReadDeadline(dl)
}

func (t *TCPTransport) RemoteAddr() netip.AddrPort { return t.remote }
func (t *TCPTransport) Proto() Proto               { return t.proto }
func (t *TCPTransport) Close() error               { return t.conn.Close() }
