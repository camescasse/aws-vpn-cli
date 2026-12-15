package tun

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

func TestPacketOffsetInvariants(t *testing.T) {
	const (
		linuxVirtioNetHdrLen = 10
		darwinUtunPIHdrLen   = 4
	)
	if PacketOffset != 16 {
		t.Fatalf("PacketOffset = %d, want 16", PacketOffset)
	}
	if PacketOffset < linuxVirtioNetHdrLen {
		t.Fatalf("PacketOffset %d < Linux virtio_net_hdr (%d)", PacketOffset, linuxVirtioNetHdrLen)
	}
	if PacketOffset < darwinUtunPIHdrLen {
		t.Fatalf("PacketOffset %d < Darwin utun PI header (%d)", PacketOffset, darwinUtunPIHdrLen)
	}
}

func TestAddrConfigHelpers(t *testing.T) {
	t.Run("valid dual-stack", func(t *testing.T) {
		cfg := AddrConfig{
			IPv4:     netip.MustParsePrefix("10.8.0.2/22"),
			IPv4Peer: netip.MustParseAddr("10.8.0.1"),
			IPv6:     netip.MustParsePrefix("fd00:1234::2/64"),
			IPv6Peer: netip.MustParseAddr("fd00:1234::1"),
			MTU:      1420,
		}
		if !cfg.HasIPv4() {
			t.Fatal("expected HasIPv4() == true")
		}
		if !cfg.HasIPv6() {
			t.Fatal("expected HasIPv6() == true")
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() unexpected error: %v", err)
		}
		wantMask4 := [4]byte{255, 255, 252, 0}
		if got := cfg.IPv4Mask(); got != wantMask4 {
			t.Fatalf("IPv4Mask() = %v, want %v", got, wantMask4)
		}
		wantMask6 := [16]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
		if got := cfg.IPv6Mask(); got != wantMask6 {
			t.Fatalf("IPv6Mask() = %v, want %v", got, wantMask6)
		}
	})

	t.Run("normalizes v4-in-v6", func(t *testing.T) {
		mapped := netip.MustParseAddr("::ffff:10.0.0.5")
		cfg := AddrConfig{
			IPv4:     netip.PrefixFrom(mapped, 24),
			IPv4Peer: netip.MustParseAddr("::ffff:10.0.0.1"),
		}
		norm := cfg.Normalized()
		if !norm.IPv4.Addr().Is4() || norm.IPv4.String() != "10.0.0.5/24" {
			t.Fatalf("unexpected normalized IPv4: %s", norm.IPv4)
		}
		if !norm.IPv4Peer.Is4() || norm.IPv4Peer.String() != "10.0.0.1" {
			t.Fatalf("unexpected normalized IPv4Peer: %s", norm.IPv4Peer)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() failed for mapped v4: %v", err)
		}
	})

	t.Run("invalid configs", func(t *testing.T) {
		cases := []struct {
			name string
			cfg  AddrConfig
		}{
			{"empty", AddrConfig{}},
			{"negative MTU", AddrConfig{IPv4: netip.MustParsePrefix("10.0.0.2/24"), MTU: -1}},
			{"v6 in IPv4 slot", AddrConfig{IPv4: netip.MustParsePrefix("2001:db8::1/64")}},
			{"v4 in IPv6 slot", AddrConfig{IPv6: netip.MustParsePrefix("10.0.0.2/24")}},
			{"v6 peer in IPv4Peer", AddrConfig{
				IPv4:     netip.MustParsePrefix("10.0.0.2/24"),
				IPv4Peer: netip.MustParseAddr("2001:db8::1"),
			}},
			{"v4 peer in IPv6Peer", AddrConfig{
				IPv6:     netip.MustParsePrefix("2001:db8::2/64"),
				IPv6Peer: netip.MustParseAddr("10.0.0.1"),
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if err := tc.cfg.Validate(); err == nil {
					t.Fatalf("expected Validate() error for %s", tc.name)
				}
			})
		}
	})

	t.Run("masks edge cases", func(t *testing.T) {
		if got := ipv4MaskFromBits(0); got != ([4]byte{0, 0, 0, 0}) {
			t.Fatalf("ipv4MaskFromBits(0) = %v", got)
		}
		if got := ipv4MaskFromBits(32); got != ([4]byte{255, 255, 255, 255}) {
			t.Fatalf("ipv4MaskFromBits(32) = %v", got)
		}
		if got := ipv6MaskFromBits(128); got != ([16]byte{
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		}) {
			t.Fatalf("ipv6MaskFromBits(128) = %v", got)
		}
		if got := ipv6MaskFromBits(36); got != ([16]byte{0xff, 0xff, 0xff, 0xff, 0xf0}) {
			t.Fatalf("ipv6MaskFromBits(36) = %v", got)
		}
	})
}

func TestPipeDeviceRoundTripAndLifecycle(t *testing.T) {
	dev := NewPipeDevice("awsvpn-test0", 1400, 8)
	if dev.Name() != "awsvpn-test0" {
		t.Fatalf("Name() = %q, want awsvpn-test0", dev.Name())
	}
	if dev.MTU() != 1400 {
		t.Fatalf("MTU() = %d, want 1400", dev.MTU())
	}
	if dev.Configured() {
		t.Fatal("expected Configured() == false initially")
	}

	// Configure
	addrCfg := AddrConfig{
		IPv4:     netip.MustParsePrefix("10.10.0.5/24"),
		IPv4Peer: netip.MustParseAddr("10.10.0.1"),
		MTU:      1380,
	}
	if err := dev.Configure(addrCfg); err != nil {
		t.Fatalf("Configure() error: %v", err)
	}
	if !dev.Configured() {
		t.Fatal("expected Configured() == true after Configure")
	}
	if got := dev.ConfiguredAddr(); got != addrCfg {
		t.Fatalf("ConfiguredAddr() = %+v, want %+v", got, addrCfg)
	}
	if dev.MTU() != 1380 {
		t.Fatalf("MTU() = %d after Configure, want 1380", dev.MTU())
	}

	// Inbound -> ReadPacket
	inPkt := []byte{0x45, 0x00, 0x00, 0x14, 0xde, 0xad, 0xbe, 0xef}
	if err := dev.InjectInbound(inPkt); err != nil {
		t.Fatalf("InjectInbound() error: %v", err)
	}
	// Mutating caller slice must not affect queued packet.
	inPkt[4] = 0x00

	buf := make([]byte, 64)
	n, err := dev.ReadPacket(buf)
	if err != nil {
		t.Fatalf("ReadPacket() error: %v", err)
	}
	wantIn := []byte{0x45, 0x00, 0x00, 0x14, 0xde, 0xad, 0xbe, 0xef}
	if !bytes.Equal(buf[:n], wantIn) {
		t.Fatalf("ReadPacket() = %x, want %x", buf[:n], wantIn)
	}

	// Short buffer check
	if err := dev.InjectInbound(wantIn); err != nil {
		t.Fatalf("InjectInbound() error: %v", err)
	}
	if _, err := dev.ReadPacket(make([]byte, 4)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("ReadPacket(short) err = %v, want io.ErrShortBuffer", err)
	}

	// WritePacket -> ReadOutbound
	outPkt := []byte{0x60, 0x00, 0x00, 0x00, 0x00, 0x04, 0x11, 0x40}
	if err := dev.WritePacket(outPkt); err != nil {
		t.Fatalf("WritePacket() error: %v", err)
	}
	outPkt[0] = 0x00

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	gotOut, err := dev.ReadOutbound(ctx)
	if err != nil {
		t.Fatalf("ReadOutbound() error: %v", err)
	}
	wantOut := []byte{0x60, 0x00, 0x00, 0x00, 0x00, 0x04, 0x11, 0x40}
	if !bytes.Equal(gotOut, wantOut) {
		t.Fatalf("ReadOutbound() = %x, want %x", gotOut, wantOut)
	}

	// Empty packet rejected
	if err := dev.WritePacket(nil); err == nil {
		t.Fatal("expected error writing empty packet")
	}

	// Concurrent blocked ReadPacket unblocks on Close
	var wg sync.WaitGroup
	wg.Add(1)
	readErrCh := make(chan error, 1)
	go func() {
		defer wg.Done()
		_, err := dev.ReadPacket(make([]byte, 64))
		readErrCh <- err
	}()

	time.Sleep(15 * time.Millisecond)
	if err := dev.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
	// Idempotent second Close
	if err := dev.Close(); err != nil {
		t.Fatalf("second Close() error: %v", err)
	}
	wg.Wait()

	if err := <-readErrCh; !errors.Is(err, os.ErrClosed) {
		t.Fatalf("blocked ReadPacket after Close err = %v, want os.ErrClosed", err)
	}
	if err := dev.WritePacket(wantOut); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("WritePacket after Close err = %v, want os.ErrClosed", err)
	}
	if err := dev.InjectInbound(wantIn); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("InjectInbound after Close err = %v, want os.ErrClosed", err)
	}
	if err := dev.Configure(addrCfg); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Configure after Close err = %v, want os.ErrClosed", err)
	}
}

type mockWGTun struct {
	batchSize int
	reads     []mockReadBatch
	readIdx   int
	written   [][]byte
	offsets   []int
	closed    bool
}

type mockReadBatch struct {
	pkts [][]byte
	err  error
}

func (m *mockWGTun) File() *os.File              { return nil }
func (m *mockWGTun) MTU() (int, error)           { return 1500, nil }
func (m *mockWGTun) Name() (string, error)       { return "mock0", nil }
func (m *mockWGTun) Events() <-chan wgtun.Event  { return nil }
func (m *mockWGTun) BatchSize() int              { return m.batchSize }
func (m *mockWGTun) Close() error                { m.closed = true; return nil }

func (m *mockWGTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if offset != PacketOffset {
		return 0, errors.New("unexpected offset")
	}
	if len(bufs) < m.batchSize || len(sizes) < m.batchSize {
		return 0, errors.New("insufficient batch capacity")
	}
	if m.readIdx >= len(m.reads) {
		return 0, io.EOF
	}
	batch := m.reads[m.readIdx]
	m.readIdx++
	for i, pkt := range batch.pkts {
		copy(bufs[i][offset:], pkt)
		sizes[i] = len(pkt)
	}
	return len(batch.pkts), batch.err
}

func (m *mockWGTun) Write(bufs [][]byte, offset int) (int, error) {
	m.offsets = append(m.offsets, offset)
	for _, b := range bufs {
		// Verify headroom is present and zeroed.
		if len(b) <= offset {
			return 0, io.ErrShortBuffer
		}
		for i := 0; i < offset; i++ {
			if b[i] != 0 {
				return 0, errors.New("non-zero headroom")
			}
		}
		m.written = append(m.written, append([]byte(nil), b[offset:]...))
	}
	return len(bufs), nil
}

func TestWGDeviceBatchedReadAndOffsetWrite(t *testing.T) {
	errAfterBatch := errors.New("transient read error")
	mock := &mockWGTun{
		batchSize: 4,
		reads: []mockReadBatch{
			{
				pkts: [][]byte{
					{0x45, 0x01, 0x02},
					{0x45, 0x03, 0x04, 0x05},
					{0x60, 0x06},
				},
				err: errAfterBatch,
			},
		},
	}

	var configuredName string
	var configuredCfg AddrConfig
	dev := newWGDevice(mock, "mock0", 1500, func(name string, cfg AddrConfig) error {
		configuredName = name
		configuredCfg = cfg
		return nil
	})

	buf := make([]byte, 128)
	for i, want := range mock.reads[0].pkts {
		n, err := dev.ReadPacket(buf)
		if err != nil {
			t.Fatalf("ReadPacket[%d] unexpected err: %v", i, err)
		}
		if !bytes.Equal(buf[:n], want) {
			t.Fatalf("ReadPacket[%d] = %x, want %x", i, buf[:n], want)
		}
	}

	// Deferred error from the batch must surface after draining all buffered packets.
	if _, err := dev.ReadPacket(buf); !errors.Is(err, errAfterBatch) {
		t.Fatalf("ReadPacket after drained batch err = %v, want %v", err, errAfterBatch)
	}

	// WritePacket must supply PacketOffset zeroed headroom.
	pkt := []byte{0x45, 0x00, 0x00, 0x1c, 0xaa, 0xbb}
	if err := dev.WritePacket(pkt); err != nil {
		t.Fatalf("WritePacket() error: %v", err)
	}
	if len(mock.written) != 1 || !bytes.Equal(mock.written[0], pkt) {
		t.Fatalf("written = %x, want %x", mock.written, pkt)
	}
	if mock.offsets[0] != PacketOffset {
		t.Fatalf("write offset = %d, want %d", mock.offsets[0], PacketOffset)
	}

	// Configure delegates and updates MTU.
	cfg := AddrConfig{
		IPv4: netip.MustParsePrefix("10.20.0.2/24"),
		MTU:  1412,
	}
	if err := dev.Configure(cfg); err != nil {
		t.Fatalf("Configure() error: %v", err)
	}
	if configuredName != "mock0" || configuredCfg != cfg {
		t.Fatalf("configure callback got (%q, %+v), want (mock0, %+v)", configuredName, configuredCfg, cfg)
	}
	if dev.MTU() != 1412 {
		t.Fatalf("MTU() = %d, want 1412", dev.MTU())
	}

	if err := dev.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
	if !mock.closed {
		t.Fatal("expected underlying mock device to be closed")
	}
}
