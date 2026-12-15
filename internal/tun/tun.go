package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// PacketOffset is the leading headroom reserved ahead of IP packet payloads when
// interacting with wireguard/tun devices. 16 bytes safely accommodates both the
// Linux 10-byte virtio_net_hdr and the macOS 4-byte utun protocol info header.
const PacketOffset = 16

// DefaultMTU is used when Open is called with mtu <= 0.
const DefaultMTU = 1500

// maxIPPacketSize is the maximum length of a single IPv4 or IPv6 packet.
const maxIPPacketSize = 65535

// AddrConfig holds layer-3 addressing and MTU configuration for a TUN device.
type AddrConfig struct {
	IPv4     netip.Prefix
	IPv4Peer netip.Addr
	IPv6     netip.Prefix
	IPv6Peer netip.Addr
	MTU      int
}

// Normalized returns a copy of c with any IPv4-mapped IPv6 addresses unmapped.
func (c AddrConfig) Normalized() AddrConfig {
	out := c
	if out.IPv4.IsValid() {
		out.IPv4 = netip.PrefixFrom(out.IPv4.Addr().Unmap(), out.IPv4.Bits())
	}
	if out.IPv4Peer.IsValid() {
		out.IPv4Peer = out.IPv4Peer.Unmap()
	}
	if out.IPv6.IsValid() {
		out.IPv6 = netip.PrefixFrom(out.IPv6.Addr().Unmap(), out.IPv6.Bits())
	}
	if out.IPv6Peer.IsValid() {
		out.IPv6Peer = out.IPv6Peer.Unmap()
	}
	return out
}

// HasIPv4 reports whether c carries a valid IPv4 prefix.
func (c AddrConfig) HasIPv4() bool {
	return c.IPv4.IsValid() && c.IPv4.Addr().Unmap().Is4()
}

// HasIPv6 reports whether c carries a valid IPv6 prefix.
func (c AddrConfig) HasIPv6() bool {
	return c.IPv6.IsValid() && c.IPv6.Addr().Unmap().Is6()
}

// Validate checks that the configured prefixes, peer addresses, and MTU are well-formed.
func (c AddrConfig) Validate() error {
	norm := c.Normalized()
	if norm.MTU < 0 {
		return fmt.Errorf("tun: invalid negative MTU %d", norm.MTU)
	}
	if norm.IPv4.IsValid() && !norm.IPv4.Addr().Is4() {
		return fmt.Errorf("tun: IPv4 prefix %s is not IPv4", norm.IPv4)
	}
	if norm.IPv4Peer.IsValid() && !norm.IPv4Peer.Is4() {
		return fmt.Errorf("tun: IPv4 peer %s is not IPv4", norm.IPv4Peer)
	}
	if norm.IPv6.IsValid() && !norm.IPv6.Addr().Is6() {
		return fmt.Errorf("tun: IPv6 prefix %s is not IPv6", norm.IPv6)
	}
	if norm.IPv6Peer.IsValid() && !norm.IPv6Peer.Is6() {
		return fmt.Errorf("tun: IPv6 peer %s is not IPv6", norm.IPv6Peer)
	}
	if !norm.HasIPv4() && !norm.HasIPv6() {
		return errors.New("tun: at least one IPv4 or IPv6 address must be configured")
	}
	return nil
}

// IPv4Mask returns the 4-byte subnet mask corresponding to c.IPv4.Bits().
func (c AddrConfig) IPv4Mask() [4]byte {
	return ipv4MaskFromBits(c.IPv4.Bits())
}

// IPv6Mask returns the 16-byte prefix mask corresponding to c.IPv6.Bits().
func (c AddrConfig) IPv6Mask() [16]byte {
	return ipv6MaskFromBits(c.IPv6.Bits())
}

func ipv4MaskFromBits(bits int) [4]byte {
	if bits <= 0 {
		return [4]byte{}
	}
	if bits >= 32 {
		return [4]byte{0xff, 0xff, 0xff, 0xff}
	}
	mask := ^uint32(0) << (32 - uint(bits))
	return [4]byte{
		byte(mask >> 24),
		byte(mask >> 16),
		byte(mask >> 8),
		byte(mask),
	}
}

func ipv6MaskFromBits(bits int) [16]byte {
	var out [16]byte
	if bits <= 0 {
		return out
	}
	if bits > 128 {
		bits = 128
	}
	fullBytes := bits / 8
	for i := 0; i < fullBytes; i++ {
		out[i] = 0xff
	}
	if rem := bits % 8; rem > 0 {
		out[fullBytes] = byte(0xff << (8 - uint(rem)))
	}
	return out
}

// Device represents an L3 TUN interface capable of reading and writing raw IP packets.
type Device interface {
	Name() string
	MTU() int
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) error
	Configure(cfg AddrConfig) error
	Close() error
}

// Open creates and opens an OS TUN device using wireguard/tun.
// When name is empty, a platform default is chosen ("awsvpn0" on Linux, "utun" on macOS).
// When mtu <= 0, DefaultMTU is used.
func Open(name string, mtu int) (Device, error) {
	reqName := normalizeTunName(name)
	if mtu <= 0 {
		mtu = DefaultMTU
	}

	dev, err := wgtun.CreateTUN(reqName, mtu)
	if err != nil {
		return nil, fmt.Errorf("tun: create %q: %w", reqName, err)
	}

	realName, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("tun: query name: %w", err)
	}

	realMTU, err := dev.MTU()
	if err != nil || realMTU <= 0 {
		realMTU = mtu
	}

	return newWGDevice(dev, realName, realMTU, configureDevice), nil
}

type wgDevice struct {
	dev       wgtun.Device
	name      string
	mtu       atomic.Int64
	configure func(name string, cfg AddrConfig) error

	readMu       sync.Mutex
	readBufs     [][]byte
	readSizes    []int
	pendingIdx   int
	pendingCount int
	pendingErr   error

	writeMu    sync.Mutex
	writeBuf   []byte
	writeBatch [][]byte
}

func newWGDevice(dev wgtun.Device, name string, mtu int, configureFn func(string, AddrConfig) error) *wgDevice {
	batchSize := dev.BatchSize()
	if batchSize < 1 {
		batchSize = 1
	}

	readBufs := make([][]byte, batchSize)
	for i := range readBufs {
		readBufs[i] = make([]byte, PacketOffset+maxIPPacketSize)
	}

	d := &wgDevice{
		dev:        dev,
		name:       name,
		configure:  configureFn,
		readBufs:   readBufs,
		readSizes:  make([]int, batchSize),
		writeBuf:   make([]byte, PacketOffset+maxIPPacketSize),
		writeBatch: make([][]byte, 1),
	}
	d.mtu.Store(int64(mtu))
	return d
}

func (d *wgDevice) Name() string {
	return d.name
}

func (d *wgDevice) MTU() int {
	return int(d.mtu.Load())
}

// ReadPacket reads a single raw IP packet into buf, buffering any extra packets
// produced when the underlying wireguard/tun device reads a GSO/batched burst.
func (d *wgDevice) ReadPacket(buf []byte) (int, error) {
	d.readMu.Lock()
	defer d.readMu.Unlock()

	for {
		if d.pendingIdx < d.pendingCount {
			idx := d.pendingIdx
			sz := d.readSizes[idx]
			d.pendingIdx++
			if sz > len(buf) {
				return 0, io.ErrShortBuffer
			}
			n := copy(buf, d.readBufs[idx][PacketOffset:PacketOffset+sz])
			return n, nil
		}

		if d.pendingErr != nil {
			err := d.pendingErr
			d.pendingErr = nil
			return 0, err
		}

		n, err := d.dev.Read(d.readBufs, d.readSizes, PacketOffset)
		if n > 0 {
			d.pendingIdx = 0
			d.pendingCount = n
			d.pendingErr = err
			continue
		}
		if err != nil {
			return 0, err
		}
	}
}

// WritePacket writes a single raw IP packet to the TUN device with PacketOffset headroom.
func (d *wgDevice) WritePacket(pkt []byte) error {
	if len(pkt) == 0 {
		return errors.New("tun: empty packet")
	}

	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	need := PacketOffset + len(pkt)
	if cap(d.writeBuf) < need {
		d.writeBuf = make([]byte, need)
	}
	frame := d.writeBuf[:need]
	clear(frame[:PacketOffset])
	copy(frame[PacketOffset:], pkt)
	d.writeBatch[0] = frame

	_, err := d.dev.Write(d.writeBatch, PacketOffset)
	return err
}

// Configure applies IPv4/IPv6 addressing, MTU, and brings the TUN link up.
func (d *wgDevice) Configure(cfg AddrConfig) error {
	norm := cfg.Normalized()
	if err := norm.Validate(); err != nil {
		return err
	}
	if err := d.configure(d.name, norm); err != nil {
		return err
	}
	if norm.MTU > 0 {
		d.mtu.Store(int64(norm.MTU))
	}
	return nil
}

func (d *wgDevice) Close() error {
	return d.dev.Close()
}

// PipeDevice is an in-memory, channel-backed Device implementation for
// unprivileged unit and end-to-end testing.
type PipeDevice struct {
	name      string
	mtu       atomic.Int64
	inbound   chan []byte
	outbound  chan []byte
	closed    chan struct{}
	closeOnce sync.Once

	mu             sync.RWMutex
	configuredAddr AddrConfig
	configured     bool
}

// NewPipeDevice creates an in-memory PipeDevice with the given name, MTU, and channel buffer depth.
func NewPipeDevice(name string, mtu int, bufSize int) *PipeDevice {
	if name == "" {
		name = "pipe0"
	}
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	if bufSize <= 0 {
		bufSize = 64
	}
	p := &PipeDevice{
		name:     name,
		inbound:  make(chan []byte, bufSize),
		outbound: make(chan []byte, bufSize),
		closed:   make(chan struct{}),
	}
	p.mtu.Store(int64(mtu))
	return p
}

func (p *PipeDevice) Name() string {
	return p.name
}

func (p *PipeDevice) MTU() int {
	return int(p.mtu.Load())
}

// ReadPacket returns the next packet injected via InjectInbound.
func (p *PipeDevice) ReadPacket(buf []byte) (int, error) {
	select {
	case <-p.closed:
		return 0, os.ErrClosed
	default:
	}

	select {
	case <-p.closed:
		return 0, os.ErrClosed
	case pkt := <-p.inbound:
		if len(pkt) > len(buf) {
			return 0, io.ErrShortBuffer
		}
		return copy(buf, pkt), nil
	}
}

// WritePacket delivers a copy of pkt to the outbound channel readable via ReadOutbound.
func (p *PipeDevice) WritePacket(pkt []byte) error {
	if len(pkt) == 0 {
		return errors.New("tun: empty packet")
	}
	select {
	case <-p.closed:
		return os.ErrClosed
	default:
	}

	cp := append([]byte(nil), pkt...)
	select {
	case <-p.closed:
		return os.ErrClosed
	case p.outbound <- cp:
		return nil
	}
}

// Configure validates and records cfg without touching OS network interfaces.
func (p *PipeDevice) Configure(cfg AddrConfig) error {
	select {
	case <-p.closed:
		return os.ErrClosed
	default:
	}
	norm := cfg.Normalized()
	if err := norm.Validate(); err != nil {
		return err
	}
	p.mu.Lock()
	p.configuredAddr = norm
	p.configured = true
	p.mu.Unlock()
	if norm.MTU > 0 {
		p.mtu.Store(int64(norm.MTU))
	}
	return nil
}

// Close closes the PipeDevice, unblocking any pending readers or writers.
func (p *PipeDevice) Close() error {
	p.closeOnce.Do(func() {
		close(p.closed)
	})
	return nil
}

// InjectInbound enqueues a packet to be returned by ReadPacket.
func (p *PipeDevice) InjectInbound(pkt []byte) error {
	if len(pkt) == 0 {
		return errors.New("tun: empty packet")
	}
	select {
	case <-p.closed:
		return os.ErrClosed
	default:
	}

	cp := append([]byte(nil), pkt...)
	select {
	case <-p.closed:
		return os.ErrClosed
	case p.inbound <- cp:
		return nil
	}
}

// ReadOutbound waits for and returns the next packet written via WritePacket.
func (p *PipeDevice) ReadOutbound(ctx context.Context) ([]byte, error) {
	select {
	case pkt := <-p.outbound:
		return pkt, nil
	case <-p.closed:
		return nil, os.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ConfiguredAddr returns the last AddrConfig applied via Configure.
func (p *PipeDevice) ConfiguredAddr() AddrConfig {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.configuredAddr
}

// Configured reports whether Configure has been successfully called.
func (p *PipeDevice) Configured() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.configured
}
