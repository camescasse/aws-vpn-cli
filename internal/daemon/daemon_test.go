package daemon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/camescasse/aws-vpn-cli/internal/ipc"
	"github.com/camescasse/aws-vpn-cli/internal/netcfg"
	"github.com/camescasse/aws-vpn-cli/internal/netmon"
	"github.com/camescasse/aws-vpn-cli/internal/ovpn"
	"github.com/camescasse/aws-vpn-cli/internal/tun"
)

// ============================================================================
// Test helpers: PKI, fake netcfg backends, in-memory mock OpenVPN server
// ============================================================================

type testPKI struct {
	caPEM         []byte
	serverCert    tls.Certificate
	clientCAPool  *x509.CertPool
	clientCertPEM []byte
	clientKeyPEM  []byte
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()

	now := time.Now().Add(-time.Hour)
	expiry := now.Add(24 * time.Hour)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test AWS Client VPN CA"},
		NotBefore:             now,
		NotAfter:              expiry,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "cvpn-endpoint-test.prod.clientvpn.us-east-1.amazonaws.com"},
		NotBefore:    now,
		NotAfter:     expiry,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	srvCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})
	srvTLSCert, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatalf("load server keypair: %v", err)
	}

	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "client.corp.internal"},
		NotBefore:    now,
		NotAfter:     expiry,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client cert: %v", err)
	}
	cliCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER})
	cliKeyDER, err := x509.MarshalECPrivateKey(cliKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	cliKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER})

	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	return &testPKI{
		caPEM:         caPEM,
		serverCert:    srvTLSCert,
		clientCAPool:  pool,
		clientCertPEM: cliCertPEM,
		clientKeyPEM:  cliKeyPEM,
	}
}

func (p *testPKI) samlConfig(remoteIP string) string {
	return fmt.Sprintf(`client
dev tun
proto udp
remote %s 443
remote-cert-tls server
verify-x509-name cvpn-endpoint-test.prod.clientvpn.us-east-1.amazonaws.com name
cipher AES-256-GCM
auth-federate
<ca>
%s</ca>
`, remoteIP, string(p.caPEM))
}

func (p *testPKI) mtlsConfig(remoteIP string) string {
	return fmt.Sprintf(`client
dev tun
proto udp
remote %s 443
remote-cert-tls server
verify-x509-name cvpn-endpoint-test.prod.clientvpn.us-east-1.amazonaws.com name
cipher AES-256-GCM
<ca>
%s</ca>
<cert>
%s</cert>
<key>
%s</key>
`, remoteIP, string(p.caPEM), string(p.clientCertPEM), string(p.clientKeyPEM))
}

func (p *testPKI) adConfig(remoteIP string) string {
	return fmt.Sprintf(`client
dev tun
proto udp
remote %s 443
remote-cert-tls server
verify-x509-name cvpn-endpoint-test.prod.clientvpn.us-east-1.amazonaws.com name
cipher AES-256-GCM
auth-user-pass
<ca>
%s</ca>
`, remoteIP, string(p.caPEM))
}

// ============================================================================
// Fake netcfg backends
// ============================================================================

type fakeRouteBackend struct {
	mu           sync.Mutex
	defaultGW    netcfg.GatewayInfo
	pinnedRoutes map[netip.Prefix]netcfg.GatewayInfo
	ifaceRoutes  map[string]map[netip.Prefix]bool
	deletedHosts []netip.Prefix
	addHostCount int
	delHostCount int
}

func newFakeRouteBackend() *fakeRouteBackend {
	return &fakeRouteBackend{
		defaultGW: netcfg.GatewayInfo{
			Gateway:   netip.MustParseAddr("192.168.1.1"),
			LinkIndex: 2,
			Iface:     "eth0",
		},
		pinnedRoutes: make(map[netip.Prefix]netcfg.GatewayInfo),
		ifaceRoutes:  make(map[string]map[netip.Prefix]bool),
	}
}

func (f *fakeRouteBackend) LookupDefaultGateway(_ netip.Addr) (netcfg.GatewayInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.defaultGW, nil
}

func (f *fakeRouteBackend) AddHostRoute(prefix netip.Prefix, gw netcfg.GatewayInfo) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pinnedRoutes[prefix] = gw
	f.addHostCount++
	return nil
}

func (f *fakeRouteBackend) DeleteHostRoute(prefix netip.Prefix, _ netcfg.GatewayInfo) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.pinnedRoutes, prefix)
	f.deletedHosts = append(f.deletedHosts, prefix)
	f.delHostCount++
	return nil
}

func (f *fakeRouteBackend) AddInterfaceRoute(iface string, prefix netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ifaceRoutes[iface] == nil {
		f.ifaceRoutes[iface] = make(map[netip.Prefix]bool)
	}
	f.ifaceRoutes[iface][prefix] = true
	return nil
}

func (f *fakeRouteBackend) DeleteInterfaceRoute(iface string, prefix netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ifaceRoutes[iface] != nil {
		delete(f.ifaceRoutes[iface], prefix)
		if len(f.ifaceRoutes[iface]) == 0 {
			delete(f.ifaceRoutes, iface)
		}
	}
	return nil
}

func (f *fakeRouteBackend) counts() (pinned, iface int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	pinned = len(f.pinnedRoutes)
	for _, m := range f.ifaceRoutes {
		iface += len(m)
	}
	return pinned, iface
}

type fakeDNSBackend struct {
	mu          sync.Mutex
	active      bool
	lastCfg     netcfg.DNSConfig
	applyCount  int
	revertCount int
}

func (f *fakeDNSBackend) Name() string { return "fake-dns" }

func (f *fakeDNSBackend) Prepare(_ context.Context, _ netcfg.DNSConfig) (netcfg.DNSState, error) {
	return netcfg.DNSState{Backend: "fake-dns"}, nil
}

func (f *fakeDNSBackend) Apply(_ context.Context, cfg netcfg.DNSConfig) (netcfg.DNSState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active = true
	f.lastCfg = cfg
	f.applyCount++
	return netcfg.DNSState{Backend: "fake-dns"}, nil
}

func (f *fakeDNSBackend) Revert(_ context.Context, _ string, _ netcfg.DNSState) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active = false
	f.revertCount++
	return nil
}

func (f *fakeDNSBackend) state() (active bool, applies, reverts int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active, f.applyCount, f.revertCount
}

// ============================================================================
// Compact in-memory PacketTransport & Mock OpenVPN Server
// ============================================================================

type memTransport struct {
	remote     netip.AddrPort
	proto      ovpn.Proto
	isClient   bool
	recvCh     chan []byte
	sendCh     chan []byte
	closedCh   chan struct{}
	peerClosed chan struct{}

	mu           sync.Mutex
	closed       bool
	failWrites   bool
	readDeadline time.Time
	deadlineSig  chan struct{}
}

func newMemTransportPair(remote netip.AddrPort, proto ovpn.Proto) (*memTransport, *memTransport) {
	c2s := make(chan []byte, 256)
	s2c := make(chan []byte, 256)
	cClosed := make(chan struct{})
	sClosed := make(chan struct{})
	client := &memTransport{
		remote:      remote,
		proto:       proto,
		isClient:    true,
		recvCh:      s2c,
		sendCh:      c2s,
		closedCh:    cClosed,
		peerClosed:  sClosed,
		deadlineSig: make(chan struct{}, 1),
	}
	server := &memTransport{
		remote:      remote,
		proto:       proto,
		isClient:    false,
		recvCh:      c2s,
		sendCh:      s2c,
		closedCh:    sClosed,
		peerClosed:  cClosed,
		deadlineSig: make(chan struct{}, 1),
	}
	return client, server
}

func (m *memTransport) SetFailWrites(fail bool) {
	m.mu.Lock()
	m.failWrites = fail
	m.mu.Unlock()
}

func (m *memTransport) ReadPacket(buf []byte) (int, error) {
	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return 0, net.ErrClosed
		}
		dl := m.readDeadline
		m.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, context.DeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		// Always deliver any already-buffered packet before observing EOF/timeout.
		select {
		case pkt := <-m.recvCh:
			if timer != nil {
				timer.Stop()
			}
			return copy(buf, pkt), nil
		default:
		}

		if m.isClient {
			// Real UDP client sockets do not get EOF when the server stops responding;
			// they only terminate when closed locally.
			select {
			case pkt := <-m.recvCh:
				if timer != nil {
					timer.Stop()
				}
				return copy(buf, pkt), nil
			case <-m.closedCh:
				if timer != nil {
					timer.Stop()
				}
				return 0, net.ErrClosed
			case <-m.deadlineSig:
				if timer != nil {
					timer.Stop()
				}
			case <-timerCh:
				return 0, context.DeadlineExceeded
			}
		} else {
			select {
			case pkt := <-m.recvCh:
				if timer != nil {
					timer.Stop()
				}
				return copy(buf, pkt), nil
			case <-m.closedCh:
				if timer != nil {
					timer.Stop()
				}
				return 0, net.ErrClosed
			case <-m.peerClosed:
				if timer != nil {
					timer.Stop()
				}
				return 0, io.EOF
			case <-m.deadlineSig:
				if timer != nil {
					timer.Stop()
				}
			case <-timerCh:
				return 0, context.DeadlineExceeded
			}
		}
	}
}

func (m *memTransport) WritePacket(pkt []byte) error {
	m.mu.Lock()
	closed := m.closed
	fail := m.failWrites
	m.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	if fail {
		return errors.New("simulated network unreachable")
	}
	cp := append([]byte(nil), pkt...)
	select {
	case m.sendCh <- cp:
		return nil
	case <-m.closedCh:
		return net.ErrClosed
	case <-m.peerClosed:
		return io.EOF
	}
}

func (m *memTransport) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.readDeadline = t
	m.mu.Unlock()
	select {
	case m.deadlineSig <- struct{}{}:
	default:
	}
	return nil
}

func (m *memTransport) RemoteAddr() netip.AddrPort { return m.remote }
func (m *memTransport) Proto() ovpn.Proto          { return m.proto }

func (m *memTransport) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.closedCh)
	}
	m.mu.Unlock()
	return nil
}

// serverCtrlConn wraps OpenVPN control packets as a net.Conn for tls.Server.
type serverCtrlConn struct {
	tr        ovpn.PacketTransport
	localSID  ovpn.SessionID
	remoteSID ovpn.SessionID

	mu         sync.Mutex
	nextSendID uint32
	readBuf    bytes.Buffer
	readSig    chan struct{}
	closed     bool
	closedCh   chan struct{}
}

func newServerCtrlConn(tr ovpn.PacketTransport, localSID, remoteSID ovpn.SessionID) *serverCtrlConn {
	return &serverCtrlConn{
		tr:         tr,
		localSID:   localSID,
		remoteSID:  remoteSID,
		nextSendID: 1, // 0 is reserved for HARD_RESET_SERVER_V2
		readSig:    make(chan struct{}, 1),
		closedCh:   make(chan struct{}),
	}
}

func (s *serverCtrlConn) sendHardReset(ackClientID uint32) error {
	pkt := &ovpn.ControlPacket{
		Opcode:          ovpn.OpcodeControlHardResetServerV2,
		KeyID:           0,
		SessionID:       s.localSID,
		AckPacketIDs:    []uint32{ackClientID},
		RemoteSessionID: s.remoteSID,
		MessagePacketID: 0,
	}
	raw, err := pkt.Marshal()
	if err != nil {
		return err
	}
	return s.tr.WritePacket(raw)
}

func (s *serverCtrlConn) feedPacket(pkt *ovpn.ControlPacket) {
	if pkt.Opcode == ovpn.OpcodeAckV1 {
		return
	}
	// ACK the client's control packet immediately.
	ack := &ovpn.ControlPacket{
		Opcode:          ovpn.OpcodeAckV1,
		KeyID:           0,
		SessionID:       s.localSID,
		AckPacketIDs:    []uint32{pkt.MessagePacketID},
		RemoteSessionID: s.remoteSID,
	}
	if raw, err := ack.Marshal(); err == nil {
		_ = s.tr.WritePacket(raw)
	}

	if len(pkt.Payload) > 0 {
		s.mu.Lock()
		if !s.closed {
			s.readBuf.Write(pkt.Payload)
		}
		s.mu.Unlock()
		select {
		case s.readSig <- struct{}{}:
		default:
		}
	}
}

func (s *serverCtrlConn) Read(p []byte) (int, error) {
	for {
		s.mu.Lock()
		if s.readBuf.Len() > 0 {
			n, _ := s.readBuf.Read(p)
			s.mu.Unlock()
			return n, nil
		}
		if s.closed {
			s.mu.Unlock()
			return 0, io.EOF
		}
		s.mu.Unlock()

		select {
		case <-s.readSig:
		case <-s.closedCh:
			return 0, io.EOF
		}
	}
}

func (s *serverCtrlConn) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		chunk := p
		if len(chunk) > ovpn.MaxControlPayload {
			chunk = p[:ovpn.MaxControlPayload]
		}
		p = p[len(chunk):]

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return 0, net.ErrClosed
		}
		id := s.nextSendID
		s.nextSendID++
		s.mu.Unlock()

		pkt := &ovpn.ControlPacket{
			Opcode:          ovpn.OpcodeControlV1,
			KeyID:           0,
			SessionID:       s.localSID,
			MessagePacketID: id,
			Payload:         append([]byte(nil), chunk...),
		}
		raw, err := pkt.Marshal()
		if err != nil {
			return 0, err
		}
		if err := s.tr.WritePacket(raw); err != nil {
			return 0, err
		}
	}
	return total, nil
}

func (s *serverCtrlConn) Close() error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.closedCh)
	}
	s.mu.Unlock()
	return nil
}

func (s *serverCtrlConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (s *serverCtrlConn) RemoteAddr() net.Addr               { return &net.UDPAddr{} }
func (s *serverCtrlConn) SetDeadline(_ time.Time) error      { return nil }
func (s *serverCtrlConn) SetReadDeadline(_ time.Time) error  { return nil }
func (s *serverCtrlConn) SetWriteDeadline(_ time.Time) error { return nil }

type mockOVPNMode string

const (
	modeSAML  mockOVPNMode = "saml"
	modeMTLS  mockOVPNMode = "mtls"
	modeAD    mockOVPNMode = "ad"
	modeADMFA mockOVPNMode = "ad_mfa"
)

type mockOVPNServer struct {
	pki          *testPKI
	mode         mockOVPNMode
	samlURL      string
	expectedSAML string
	expectedUser string
	expectedPass string
	expectedMFA  string
	mfaPrompt    string
	pushReply    string
	peerID       uint32

	mu             sync.Mutex
	dialCount      int
	lastClientTr   *memTransport
	activeTLS      *tls.Conn
	activeServerTr *memTransport
	echoedPackets  atomic.Int64
	seenACSPort    string
}

func newMockOVPNServer(pki *testPKI, mode mockOVPNMode) *mockOVPNServer {
	return &mockOVPNServer{
		pki:          pki,
		mode:         mode,
		samlURL:      "https://idp.example.com/saml/login?req=abc123",
		expectedSAML: "PHNhbWxwOlJlc3BvbnNlPnRlc3QtdG9rZW4rMTIzPTwvc2FtbHA6UmVzcG9uc2U+",
		expectedUser: "alice",
		expectedPass: "s3cr3t!",
		expectedMFA:  "654321",
		mfaPrompt:    "Enter 6-digit MFA token",
		pushReply:    "PUSH_REPLY,topology subnet,ifconfig 10.8.0.2 255.255.255.0,route 10.20.0.0 255.255.0.0,dhcp-option DNS 10.20.0.2,dhcp-option DOMAIN corp.internal,peer-id 42,cipher AES-256-GCM,echo msg Welcome to AWS VPN",
		peerID:       42,
	}
}

func (s *mockOVPNServer) Dialer() func(ctx context.Context, ep ovpn.ResolvedEndpoint) (ovpn.PacketTransport, error) {
	return func(_ context.Context, ep ovpn.ResolvedEndpoint) (ovpn.PacketTransport, error) {
		clientTr, serverTr := newMemTransportPair(ep.AddrPort, ep.Proto)
		s.mu.Lock()
		s.dialCount++
		s.lastClientTr = clientTr
		s.activeServerTr = serverTr
		s.mu.Unlock()
		go s.serveConn(serverTr)
		return clientTr, nil
	}
}

func (s *mockOVPNServer) DialCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dialCount
}

func (s *mockOVPNServer) LastClientTransport() *memTransport {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastClientTr
}

func (s *mockOVPNServer) SendControlMessage(msg string) error {
	s.mu.Lock()
	tc := s.activeTLS
	s.mu.Unlock()
	if tc == nil {
		return errors.New("no active TLS control connection")
	}
	_, err := tc.Write([]byte(msg + "\x00"))
	return err
}

func (s *mockOVPNServer) serveConn(tr *memTransport) {
	defer tr.Close()

	buf := make([]byte, 64*1024)
	n, err := tr.ReadPacket(buf)
	if err != nil {
		return
	}
	firstPkt, err := ovpn.ParseControlPacket(buf[:n])
	if err != nil || firstPkt.Opcode != ovpn.OpcodeControlHardResetClientV2 {
		return
	}

	serverSID, err := ovpn.NewSessionID()
	if err != nil {
		return
	}
	clientSID := firstPkt.SessionID
	ctrl := newServerCtrlConn(tr, serverSID, clientSID)
	defer ctrl.Close()

	if err := ctrl.sendHardReset(firstPkt.MessagePacketID); err != nil {
		return
	}

	var dataKeyMu sync.RWMutex
	var serverDataKey *ovpn.DataChannelKey

	// Packet demux loop for this connection.
	go func() {
		rbuf := make([]byte, 64*1024)
		for {
			rn, rerr := tr.ReadPacket(rbuf)
			if rerr != nil {
				_ = ctrl.Close()
				return
			}
			raw := rbuf[:rn]
			op, _, ok := ovpn.PeekHeader(raw)
			if !ok {
				continue
			}
			if op == ovpn.OpcodeDataV2 || op == ovpn.OpcodeDataV1 {
				dataKeyMu.RLock()
				dk := serverDataKey
				dataKeyMu.RUnlock()
				if dk == nil {
					continue
				}
				plain, derr := dk.Decrypt(nil, raw)
				if derr != nil {
					continue
				}
				if ovpn.IsKeepalivePing(plain) {
					if reply, eerr := dk.Encrypt(nil, ovpn.KeepalivePingPayload[:]); eerr == nil {
						_ = tr.WritePacket(reply)
					}
					continue
				}
				// Echo IP packet back encrypted to client!
				if sealed, eerr := dk.Encrypt(nil, plain); eerr == nil {
					s.echoedPackets.Add(1)
					_ = tr.WritePacket(sealed)
				}
				continue
			}
			if cpkt, perr := ovpn.ParseControlPacket(raw); perr == nil {
				ctrl.feedPacket(cpkt)
			}
		}
	}()

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{s.pki.serverCert},
		MinVersion:   tls.VersionTLS12,
	}
	if s.mode == modeMTLS {
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		tlsCfg.ClientCAs = s.pki.clientCAPool
	}

	tlsConn := tls.Server(ctrl, tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		return
	}

	reader := bufio.NewReaderSize(tlsConn, 16*1024)
	clientKS, user, pass, err := readClientKM2(reader)
	if err != nil {
		return
	}

	var serverKS ovpn.KeySourceServer
	_, _ = rand.Read(serverKS.Random1[:])
	_, _ = rand.Read(serverKS.Random2[:])
	if err := writeServerKM2(tlsConn, serverKS); err != nil {
		return
	}

	// Wait for PUSH_REQUEST.
	msg, err := readNulString(reader)
	if err != nil || !strings.HasPrefix(msg, "PUSH_REQUEST") {
		return
	}

	const samlStateID = "SAMLSTATE123"
	const mfaStateID = "MFASTATE456"

	switch s.mode {
	case modeSAML:
		if strings.HasPrefix(pass, "ACS::") {
			s.mu.Lock()
			s.seenACSPort = strings.TrimPrefix(pass, "ACS::")
			s.mu.Unlock()
			chal := fmt.Sprintf("AUTH_FAILED,CRV1:R:%s::%s\x00", samlStateID, s.samlURL)
			_, _ = tlsConn.Write([]byte(chal))
			return
		}
		wantPass := fmt.Sprintf("CRV1::%s::%s", samlStateID, url.QueryEscape(s.expectedSAML))
		if user != "N/A" || pass != wantPass {
			_, _ = tlsConn.Write([]byte("AUTH_FAILED,invalid SAML assertion\x00"))
			return
		}

	case modeAD:
		if user != s.expectedUser || pass != s.expectedPass {
			_, _ = tlsConn.Write([]byte("AUTH_FAILED,bad credentials\x00"))
			return
		}

	case modeADMFA:
		if user == s.expectedUser && pass == s.expectedPass {
			b64User := base64.StdEncoding.EncodeToString([]byte(user))
			chal := fmt.Sprintf("AUTH_FAILED,CRV1:R,E:%s:%s:%s\x00", mfaStateID, b64User, s.mfaPrompt)
			_, _ = tlsConn.Write([]byte(chal))
			return
		}
		wantPass := fmt.Sprintf("CRV1::%s::%s", mfaStateID, s.expectedMFA)
		if user != s.expectedUser || pass != wantPass {
			_, _ = tlsConn.Write([]byte("AUTH_FAILED,invalid MFA code\x00"))
			return
		}

	case modeMTLS:
		// Client certificate already verified by tls.Server.
	}

	// Derive matching data-channel keys (server swaps encrypt/decrypt direction).
	km := ovpn.DeriveKeysPRF(clientKS, serverKS, clientSID, serverSID)
	swapped := ovpn.KeyMaterial{
		EncryptCipherKey: km.DecryptCipherKey,
		EncryptHMACKey:   km.DecryptHMACKey,
		DecryptCipherKey: km.EncryptCipherKey,
		DecryptHMACKey:   km.EncryptHMACKey,
	}
	dk, err := ovpn.NewDataChannelKey(0, "AES-256-GCM", swapped, true, s.peerID)
	if err != nil {
		return
	}
	dataKeyMu.Lock()
	serverDataKey = dk
	dataKeyMu.Unlock()

	s.mu.Lock()
	s.activeTLS = tlsConn
	s.mu.Unlock()

	if _, err := tlsConn.Write([]byte(s.pushReply + "\x00")); err != nil {
		return
	}

	// Keep reading control messages until EXIT or transport close.
	for {
		cmsg, rerr := readNulString(reader)
		if rerr != nil {
			return
		}
		if cmsg == "EXIT" {
			return
		}
	}
}

func readClientKM2(r io.Reader) (ovpn.KeySourceClient, string, string, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return ovpn.KeySourceClient{}, "", "", err
	}
	awsLen := binary.LittleEndian.Uint32(hdr[0:4])
	awsExtended := awsLen != 0

	bodyReader := r
	if awsExtended {
		rest := make([]byte, awsLen-5)
		if _, err := io.ReadFull(r, rest); err != nil {
			return ovpn.KeySourceClient{}, "", "", err
		}
		bodyReader = bytes.NewReader(rest)
	}

	var ks ovpn.KeySourceClient
	if _, err := io.ReadFull(bodyReader, ks.PreMaster[:]); err != nil {
		return ks, "", "", err
	}
	if _, err := io.ReadFull(bodyReader, ks.Random1[:]); err != nil {
		return ks, "", "", err
	}
	if _, err := io.ReadFull(bodyReader, ks.Random2[:]); err != nil {
		return ks, "", "", err
	}
	readStr := readLenPrefixedString
	if awsExtended {
		readStr = readLenPrefixedString32
	}
	if _, err := readStr(bodyReader); err != nil { // options
		return ks, "", "", err
	}
	user, err := readStr(bodyReader)
	if err != nil {
		return ks, "", "", err
	}
	pass, err := readStr(bodyReader)
	if err != nil {
		return ks, "", "", err
	}
	if _, err := readStr(bodyReader); err != nil { // peer_info
		return ks, "", "", err
	}
	return ks, user, pass, nil
}

func readLenPrefixedString32(r io.Reader) (string, error) {
	var lb [4]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return "", err
	}
	n := binary.BigEndian.Uint32(lb[:])
	if n == 0 {
		return "", nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return strings.TrimRight(string(buf), "\x00"), nil
}

func writeServerKM2(w io.Writer, ks ovpn.KeySourceServer) error {
	var buf bytes.Buffer
	buf.Write([]byte{0, 0, 0, 0, 2})
	buf.Write(ks.Random1[:])
	buf.Write(ks.Random2[:])
	writeLenPrefixedString(&buf, "V4,dev-type tun,cipher AES-256-GCM")
	writeLenPrefixedString(&buf, "")
	writeLenPrefixedString(&buf, "")
	writeLenPrefixedString(&buf, "")
	_, err := w.Write(buf.Bytes())
	return err
}

func writeLenPrefixedString(buf *bytes.Buffer, s string) {
	if len(s) == 0 {
		buf.Write([]byte{0, 0})
		return
	}
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(s)+1))
	buf.Write(lb[:])
	buf.WriteString(s)
	buf.WriteByte(0)
}

func readLenPrefixedString(r io.Reader) (string, error) {
	var lb [2]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return "", err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n == 0 {
		return "", nil
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\x00"), nil
}

func readNulString(r *bufio.Reader) (string, error) {
	raw, err := r.ReadBytes(0)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(raw), "\x00"), nil
}

func freeLoopbackPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return port
}

// testEnv encapsulates a live Daemon running on a temp Unix socket with
// injectable PipeDevice, fake netcfg, FakeMonitor, and mock OpenVPN server.
type testEnv struct {
	daemon  *Daemon
	client  *ipc.Client
	routes  *fakeRouteBackend
	dns     *fakeDNSBackend
	netMon  *netmon.FakeMonitor
	state   string
	cancel  context.CancelFunc
	runDone chan error

	tunMu   sync.Mutex
	tunDevs []*tun.PipeDevice
}

func startTestDaemon(t *testing.T, server *mockOVPNServer, preSeedState func(statePath string), tweaks ...func(*Options)) *testEnv {
	t.Helper()

	dir := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "avc-d-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "d.sock")
	statePath := filepath.Join(dir, "state.json")

	if preSeedState != nil {
		preSeedState(statePath)
	}

	routes := newFakeRouteBackend()
	dns := &fakeDNSBackend{}
	mgr := netcfg.NewManagerWithBackends(statePath, routes, dns)
	fm := netmon.NewFakeMonitor()

	env := &testEnv{
		routes:  routes,
		dns:     dns,
		netMon:  fm,
		state:   statePath,
		runDone: make(chan error, 1),
	}

	var dialer func(ctx context.Context, ep ovpn.ResolvedEndpoint) (ovpn.PacketTransport, error)
	if server != nil {
		dialer = server.Dialer()
	}

	daemonOpts := Options{
		// The approved-profile check has its own tests.
		AllowUntrustedProfiles: true,
		SocketPath:             sockPath,
		StatePath:              statePath,
		Logger:                 slog.New(slog.NewTextHandler(io.Discard, nil)),
		NetCfg:                 mgr,
		NetMon:                 fm,
		Dialer:                 dialer,
		OpenTUN: func(_ string, mtu int) (tun.Device, error) {
			env.tunMu.Lock()
			defer env.tunMu.Unlock()
			name := fmt.Sprintf("pipe%d", len(env.tunDevs))
			dev := tun.NewPipeDevice(name, mtu, 64)
			env.tunDevs = append(env.tunDevs, dev)
			return dev, nil
		},
	}
	for _, tweak := range tweaks {
		tweak(&daemonOpts)
	}
	d, err := New(daemonOpts)
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	// Speed up backoff for tests.
	d.ctrl.reconnectBaseDelay = 25 * time.Millisecond
	d.ctrl.reconnectMaxDelay = 100 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	env.daemon = d
	env.cancel = cancel
	env.client = ipc.NewClient(d.SocketPath())

	go func() {
		env.runDone <- d.Run(ctx)
	}()

	// Wait until daemon socket is accepting Health calls.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, herr := env.client.Health(ctx); herr == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("daemon failed to start within timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}

	t.Cleanup(func() {
		env.client.CloseIdleConnections()
		cancel()
		select {
		case err := <-env.runDone:
			if err != nil {
				t.Errorf("Daemon.Run returned error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("timed out waiting for Daemon.Run to shut down")
		}
	})

	return env
}

func (e *testEnv) latestTUN() *tun.PipeDevice {
	e.tunMu.Lock()
	defer e.tunMu.Unlock()
	if len(e.tunDevs) == 0 {
		return nil
	}
	return e.tunDevs[len(e.tunDevs)-1]
}

func (e *testEnv) tunCount() int {
	e.tunMu.Lock()
	defer e.tunMu.Unlock()
	return len(e.tunDevs)
}

func waitForStatus(t *testing.T, ch <-chan ipc.Status, timeout time.Duration, pred func(ipc.Status) bool) ipc.Status {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var seen []string
	for {
		select {
		case st, ok := <-ch:
			if !ok {
				t.Fatalf("event stream closed before condition met (seen states: %v)", seen)
			}
			entry := string(st.State)
			if st.LastError != "" {
				entry += "(" + st.LastError + ")"
			}
			seen = append(seen, entry)
			if pred(st) {
				return st
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for status condition (seen states: %v)", seen)
		}
	}
}

func startEventStream(t *testing.T, client *ipc.Client, opts ipc.WatchOptions) (<-chan ipc.Status, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan ipc.Status, 64)
	go func() {
		defer close(ch)
		_ = client.WatchEvents(ctx, opts, func(st ipc.Status) error {
			ch <- st
			return nil
		})
	}()
	t.Cleanup(cancel)
	return ch, cancel
}

// ============================================================================
// Unit Tests: Hub & SAML Callback Server
// ============================================================================

func TestHubBroadcastSlowClientAndStatsTicks(t *testing.T) {
	hub := NewHub()

	// Subscribe with stats disabled (Waybar zero-noise mode).
	var rx, tx atomic.Uint64
	var connected atomic.Bool
	statsFn := func() (uint64, uint64, bool) {
		return rx.Load(), tx.Load(), connected.Load()
	}

	ctx := context.Background()
	quietCh, quietUnsub := hub.Subscribe(ctx, 0, statsFn)
	defer quietUnsub()

	tickCh, tickUnsub := hub.Subscribe(ctx, 20*time.Millisecond, statsFn)
	defer tickUnsub()

	// Slow subscriber that never drains until later.
	slowCh, slowUnsub := hub.Subscribe(ctx, 0, statsFn)
	defer slowUnsub()

	// Immediate initial snapshot on all subscribers.
	initQuiet := <-quietCh
	initTick := <-tickCh
	if initQuiet.State != ipc.StateDisconnected || initTick.State != ipc.StateDisconnected {
		t.Fatalf("expected initial disconnected snapshot, got %q / %q", initQuiet.State, initTick.State)
	}

	// Publish far more snapshots than buffer capacity; must never block slow client.
	const totalPublishes = hubChannelBuffer*4 + 15
	connected.Store(true)
	var lastPublished ipc.Status
	for i := 0; i < totalPublishes; i++ {
		lastPublished = hub.Publish(ipc.Status{
			State:   ipc.StateConnected,
			Profile: fmt.Sprintf("p-%d", i),
		})
	}
	if lastPublished.Seq <= initQuiet.Seq {
		t.Fatalf("expected monotonic Seq > %d, got %d", initQuiet.Seq, lastPublished.Seq)
	}

	// Drain slow subscriber and ensure it receives the newest state.
	wantProfile := fmt.Sprintf("p-%d", totalPublishes-1)
	waitForStatus(t, slowCh, time.Second, func(st ipc.Status) bool {
		return st.Profile == wantProfile
	})

	// Wait for quiet & tick subscribers to catch up to the latest burst event.
	waitForStatus(t, quietCh, time.Second, func(st ipc.Status) bool {
		return st.Profile == wantProfile
	})
	waitForStatus(t, tickCh, time.Second, func(st ipc.Status) bool {
		return st.Profile == wantProfile
	})

	// No byte changes yet -> neither subscriber should emit anything.
	select {
	case st := <-tickCh:
		t.Fatalf("unexpected stats tick when bytes unchanged: %+v", st)
	case <-time.After(70 * time.Millisecond):
	}

	// Now bump bytes: tickCh MUST emit exactly one updated snapshot; quietCh MUST stay silent.
	rx.Store(1024)
	tx.Store(512)

	select {
	case st := <-tickCh:
		if st.RxBytes != 1024 || st.TxBytes != 512 {
			t.Fatalf("unexpected stats tick bytes: rx=%d tx=%d", st.RxBytes, st.TxBytes)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("expected stats tick after byte counter change")
	}

	// Ensure no duplicate tick when bytes stop changing.
	select {
	case st := <-tickCh:
		t.Fatalf("unexpected duplicate stats tick when bytes unchanged: %+v", st)
	case <-time.After(70 * time.Millisecond):
	}

	// Zero-noise subscriber must receive zero ticks.
	select {
	case st := <-quietCh:
		t.Fatalf("zero-noise subscriber received unexpected tick: %+v", st)
	case <-time.After(40 * time.Millisecond):
	}
}

func TestSAMLCallbackServer(t *testing.T) {
	// Reject non-loopback bind IP.
	if _, err := startSAMLCallbackServer("0.0.0.0", 0); err == nil {
		t.Fatalf("expected error for non-loopback bind IP 0.0.0.0")
	}

	srv, err := startSAMLCallbackServer("127.0.0.1", 0)
	if err != nil {
		t.Fatalf("startSAMLCallbackServer: %v", err)
	}
	defer srv.Close()

	if srv.Port() == 0 || !strings.HasPrefix(srv.Addr(), "127.0.0.1:") {
		t.Fatalf("unexpected callback address %q (port %d)", srv.Addr(), srv.Port())
	}

	baseURL := "http://" + srv.Addr()

	// Non-POST rejected with 405.
	resp, err := http.Get(baseURL + "/")
	if err != nil {
		t.Fatalf("GET callback: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", resp.StatusCode)
	}

	// Missing SAMLResponse rejected with 400.
	resp, err = http.PostForm(baseURL+"/", url.Values{"Other": {"x"}})
	if err != nil {
		t.Fatalf("POST empty SAMLResponse: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty SAMLResponse status = %d, want 400", resp.StatusCode)
	}

	// Oversized (>1 MiB) body rejected with 413.
	huge := "SAMLResponse=" + strings.Repeat("A", (1<<20)+1024)
	resp, err = http.Post(baseURL+"/", "application/x-www-form-urlencoded", strings.NewReader(huge))
	if err != nil {
		t.Fatalf("POST huge body: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized POST status = %d, want 413", resp.StatusCode)
	}

	// Valid POST delivers raw SAMLResponse and returns 200 OK HTML.
	wantToken := "PHNhbWw+dGVzdCsxMjM9PC9zYW1sPg=="
	resp, err = http.PostForm(baseURL+"/acs", url.Values{"SAMLResponse": {wantToken}})
	if err != nil {
		t.Fatalf("POST valid SAMLResponse: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid POST status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(string(body), "Authentication complete — you can close this tab and return to aws-vpn-cli.") {
		t.Fatalf("unexpected completion HTML body: %s", string(body))
	}

	select {
	case got := <-srv.Response():
		if got != wantToken {
			t.Fatalf("delivered SAMLResponse = %q, want %q", got, wantToken)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for SAMLResponse delivery")
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Listener must be closed after Close().
	if _, err := http.Get(baseURL + "/"); err == nil {
		t.Fatalf("expected connection failure after Close()")
	}
}

// ============================================================================
// End-to-End Daemon Integration Tests
// ============================================================================

func TestDaemonFullSAMLFlowAndPacketPump(t *testing.T) {
	pki := newTestPKI(t)
	srv := newMockOVPNServer(pki, modeSAML)
	env := startTestDaemon(t, srv, nil)

	// Verify Health endpoint.
	health, err := env.client.Health(context.Background())
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if health.PID != os.Getpid() || health.Version == "" {
		t.Fatalf("unexpected Health response: %+v", health)
	}

	events, cancelEvents := startEventStream(t, env.client, ipc.WatchOptions{
		Format:        ipc.FormatNDJSON,
		StatsInterval: 40 * time.Millisecond,
	})
	defer cancelEvents()

	initSt := waitForStatus(t, events, 2*time.Second, func(st ipc.Status) bool {
		return st.State == ipc.StateDisconnected
	})
	if initSt.Seq == 0 {
		t.Fatalf("expected non-zero initial Seq")
	}

	samlPort := freeLoopbackPort(t)
	connResp, err := env.client.Connect(context.Background(), ipc.ConnectRequest{
		Profile: "corp-saml",
		Config:  pki.samlConfig("52.10.20.30"),
		Options: ipc.ConnectOptions{
			SAMLPort:   samlPort,
			DNSDomains: []string{"override.internal"},
		},
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if connResp.SessionID == "" {
		t.Fatalf("expected non-empty SessionID")
	}

	// Wait for awaiting_auth with AuthURL.
	awaitSt := waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
		return st.State == ipc.StateAwaitingAuth
	})
	if awaitSt.AuthURL != srv.samlURL {
		t.Fatalf("AuthURL = %q, want %q", awaitSt.AuthURL, srv.samlURL)
	}

	// Simulate browser posting SAMLResponse to the daemon's ephemeral 127.0.0.1:<samlPort> server.
	cbURL := fmt.Sprintf("http://127.0.0.1:%d/", samlPort)
	httpResp, err := http.PostForm(cbURL, url.Values{"SAMLResponse": {srv.expectedSAML}})
	if err != nil {
		t.Fatalf("POST SAML callback: %v", err)
	}
	cbBody, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK {
		t.Fatalf("SAML callback status = %d, want 200", httpResp.StatusCode)
	}
	if !strings.Contains(string(cbBody), "Authentication complete") {
		t.Fatalf("unexpected SAML callback body: %s", string(cbBody))
	}

	// Verify transitions: authenticating -> configuring -> connected.
	var sawAuth, sawCfg bool
	connSt := waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
		if st.State == ipc.StateAuthenticating {
			if st.AuthURL != "" {
				t.Errorf("AuthURL should be cleared in authenticating state, got %q", st.AuthURL)
			}
			sawAuth = true
		}
		if st.State == ipc.StateConfiguring {
			sawCfg = true
		}
		return st.State == ipc.StateConnected
	})
	if !sawAuth || !sawCfg {
		t.Fatalf("missing expected transitions: sawAuthenticating=%v sawConfiguring=%v", sawAuth, sawCfg)
	}

	// Ephemeral callback server must be closed immediately once auth completes.
	if _, err := http.Get(cbURL); err == nil {
		t.Fatalf("expected ephemeral SAML callback server to be closed after authenticating")
	}

	// Validate connected Status fields.
	if connSt.ServerIP != "52.10.20.30" || connSt.ServerPort != 443 || connSt.Proto != "udp" {
		t.Fatalf("unexpected endpoint fields: %+v", connSt)
	}
	if connSt.TunnelIP != "10.8.0.2" || connSt.TunnelMode != "split" || connSt.TunIface == "" {
		t.Fatalf("unexpected tunnel fields: %+v", connSt)
	}
	if connSt.ConnectedSince == nil || connSt.ConnectedSince.IsZero() {
		t.Fatalf("expected ConnectedSince to be populated")
	}
	if len(connSt.Routes) == 0 || connSt.Routes[0] != "10.20.0.0/16" {
		t.Fatalf("unexpected Routes: %v", connSt.Routes)
	}
	if len(connSt.DNSServers) != 1 || connSt.DNSServers[0] != "10.20.0.2" {
		t.Fatalf("unexpected DNSServers: %v", connSt.DNSServers)
	}
	if len(connSt.DNSDomains) != 2 || connSt.DNSDomains[0] != "override.internal" || connSt.DNSDomains[1] != "corp.internal" {
		t.Fatalf("unexpected DNSDomains: %v", connSt.DNSDomains)
	}
	if len(connSt.Banners) == 0 || connSt.Banners[0] != "Welcome to AWS VPN" {
		t.Fatalf("unexpected Banners: %v", connSt.Banners)
	}

	// Verify netmon ignored our TUN interface and netcfg applied routes + DNS.
	tunDev := env.latestTUN()
	if tunDev == nil || !tunDev.Configured() {
		t.Fatalf("expected configured PipeDevice")
	}
	if got := env.netMon.IgnoredInterface(); got != tunDev.Name() {
		t.Fatalf("netmon ignored iface = %q, want %q", got, tunDev.Name())
	}
	pinnedCnt, ifaceCnt := env.routes.counts()
	dnsActive, _, _ := env.dns.state()
	if pinnedCnt != 1 || ifaceCnt != 1 || !dnsActive {
		t.Fatalf("expected routes & DNS applied, got pinned=%d iface=%d dnsActive=%v", pinnedCnt, ifaceCnt, dnsActive)
	}

	// Inject a raw IPv4 packet into PipeDevice and verify encrypted echo returns through TUN.
	ipPkt := make([]byte, 40)
	ipPkt[0] = 0x45 // IPv4, IHL=5
	ipPkt[9] = 17   // UDP
	copy(ipPkt[20:], "hello-aws-vpn-tunnel")
	if err := tunDev.InjectInbound(ipPkt); err != nil {
		t.Fatalf("InjectInbound: %v", err)
	}

	outCtx, outCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer outCancel()
	echoed, err := tunDev.ReadOutbound(outCtx)
	if err != nil {
		t.Fatalf("ReadOutbound: %v", err)
	}
	if !bytes.Equal(echoed, ipPkt) {
		t.Fatalf("echoed packet mismatch: got %x, want %x", echoed, ipPkt)
	}

	// Verify live RxBytes/TxBytes increment in Status() AND in WatchEvents stats tick.
	liveSt, err := env.client.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if liveSt.TxBytes < uint64(len(ipPkt)) || liveSt.RxBytes < uint64(len(ipPkt)) {
		t.Fatalf("expected Rx/Tx >= %d, got rx=%d tx=%d", len(ipPkt), liveSt.RxBytes, liveSt.TxBytes)
	}

	waitForStatus(t, events, 2*time.Second, func(st ipc.Status) bool {
		return st.State == ipc.StateConnected && st.RxBytes >= uint64(len(ipPkt)) && st.TxBytes >= uint64(len(ipPkt))
	})

	// Disconnect and verify full revert + clean disconnected state.
	discSt, err := env.client.Disconnect(context.Background())
	if err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if discSt.State != ipc.StateDisconnected {
		t.Fatalf("Disconnect status = %q, want disconnected", discSt.State)
	}
	pinnedCnt, ifaceCnt = env.routes.counts()
	dnsActive, _, reverts := env.dns.state()
	if pinnedCnt != 0 || ifaceCnt != 0 || dnsActive || reverts < 1 {
		t.Fatalf("expected full netcfg revert, got pinned=%d iface=%d dnsActive=%v reverts=%d", pinnedCnt, ifaceCnt, dnsActive, reverts)
	}
	if got := env.netMon.IgnoredInterface(); got != "" {
		t.Fatalf("expected netmon ignored iface cleared, got %q", got)
	}
}

func TestDaemonManualSAMLSubmitAuthFallback(t *testing.T) {
	pki := newTestPKI(t)
	srv := newMockOVPNServer(pki, modeSAML)
	env := startTestDaemon(t, srv, nil)

	events, cancel := startEventStream(t, env.client, ipc.WatchOptions{DisableStats: true})
	defer cancel()
	waitForStatus(t, events, 2*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateDisconnected })

	samlPort := freeLoopbackPort(t)
	connResp, err := env.client.Connect(context.Background(), ipc.ConnectRequest{
		Profile: "manual-saml",
		Config:  pki.samlConfig("52.10.20.31"),
		Options: ipc.ConnectOptions{SAMLPort: samlPort},
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}

	waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
		return st.State == ipc.StateAwaitingAuth && st.AuthURL == srv.samlURL
	})

	// Wrong session ID returns 404 Not Found.
	err = env.client.SubmitAuth(context.Background(), ipc.AuthRequest{
		SessionID:    "wrong-session-id",
		SAMLResponse: srv.expectedSAML,
	})
	var httpErr *ipc.HTTPStatusError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for wrong session_id, got %v", err)
	}

	// Submit raw SAMLResponse over UDS POST /v1/auth instead of browser loopback callback.
	if err := env.client.SubmitAuth(context.Background(), ipc.AuthRequest{
		SessionID:    connResp.SessionID,
		SAMLResponse: srv.expectedSAML,
	}); err != nil {
		t.Fatalf("SubmitAuth manual SAML: %v", err)
	}

	waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
		return st.State == ipc.StateConnected
	})

	// Ephemeral loopback listener must be closed immediately.
	if _, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/", samlPort)); err == nil {
		t.Fatalf("expected loopback SAML listener to be closed after manual SubmitAuth")
	}

	if _, err := env.client.Disconnect(context.Background()); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
}

func TestDaemonInteractiveADAndMFACredentials(t *testing.T) {
	pki := newTestPKI(t)
	srv := newMockOVPNServer(pki, modeADMFA)
	env := startTestDaemon(t, srv, nil)

	events, cancel := startEventStream(t, env.client, ipc.WatchOptions{DisableStats: true})
	defer cancel()
	waitForStatus(t, events, 2*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateDisconnected })

	connResp, err := env.client.Connect(context.Background(), ipc.ConnectRequest{
		Profile: "corp-ad-mfa",
		Config:  pki.adConfig("52.10.20.32"),
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// First prompt: username/password.
	waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
		return st.State == ipc.StateAwaitingCredentials && st.ChallengePrompt == ""
	})
	if err := env.client.SubmitAuth(context.Background(), ipc.AuthRequest{
		SessionID: connResp.SessionID,
		Username:  srv.expectedUser,
		Password:  srv.expectedPass,
	}); err != nil {
		t.Fatalf("SubmitAuth initial AD creds: %v", err)
	}

	// Second prompt: RADIUS MFA CRV1 challenge with prompt & echo flag.
	mfaSt := waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
		return st.State == ipc.StateAwaitingCredentials && st.ChallengePrompt != ""
	})
	if mfaSt.ChallengePrompt != srv.mfaPrompt || !mfaSt.ChallengeEcho {
		t.Fatalf("unexpected MFA challenge status: prompt=%q echo=%v", mfaSt.ChallengePrompt, mfaSt.ChallengeEcho)
	}

	if err := env.client.SubmitAuth(context.Background(), ipc.AuthRequest{
		SessionID: connResp.SessionID,
		Password:  srv.expectedMFA,
	}); err != nil {
		t.Fatalf("SubmitAuth MFA code: %v", err)
	}

	connSt := waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
		return st.State == ipc.StateConnected
	})
	if connSt.AuthMode != string(ovpn.AuthModeUserPass) || connSt.ChallengePrompt != "" {
		t.Fatalf("unexpected connected status after AD+MFA: %+v", connSt)
	}

	if _, err := env.client.Disconnect(context.Background()); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
}

func TestDaemonConflictAndReplace(t *testing.T) {
	pki := newTestPKI(t)
	srv := newMockOVPNServer(pki, modeMTLS)
	env := startTestDaemon(t, srv, nil)

	events, cancel := startEventStream(t, env.client, ipc.WatchOptions{DisableStats: true})
	defer cancel()
	waitForStatus(t, events, 2*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateDisconnected })

	// Invalid config must return 400 Bad Request.
	_, err := env.client.Connect(context.Background(), ipc.ConnectRequest{
		Profile: "bad",
		Config:  "client\ndev tap\n",
	})
	var httpErr *ipc.HTTPStatusError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid config, got %v", err)
	}

	// Connect session 1.
	resp1, err := env.client.Connect(context.Background(), ipc.ConnectRequest{
		Profile: "profile-one",
		Config:  pki.mtlsConfig("52.10.20.40"),
	})
	if err != nil {
		t.Fatalf("Connect 1: %v", err)
	}
	waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
		return st.State == ipc.StateConnected && st.SessionID == resp1.SessionID
	})

	// Second connect without Replace must fail with 409 Conflict (already_connected).
	_, err = env.client.Connect(context.Background(), ipc.ConnectRequest{
		Profile: "profile-two",
		Config:  pki.mtlsConfig("52.10.20.41"),
	})
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusConflict || httpErr.Code != ipc.ErrCodeAlreadyConnected {
		t.Fatalf("expected 409 already_connected, got %v", err)
	}

	// Second connect with Replace=true cleanly replaces session 1.
	resp2, err := env.client.Connect(context.Background(), ipc.ConnectRequest{
		Profile: "profile-two",
		Config:  pki.mtlsConfig("52.10.20.41"),
		Options: ipc.ConnectOptions{Replace: true},
	})
	if err != nil {
		t.Fatalf("Connect 2 (Replace=true): %v", err)
	}
	if resp2.SessionID == resp1.SessionID {
		t.Fatalf("expected new SessionID on replace")
	}

	st2 := waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
		return st.State == ipc.StateConnected && st.SessionID == resp2.SessionID
	})
	if st2.Profile != "profile-two" || st2.ServerIP != "52.10.20.41" {
		t.Fatalf("unexpected replaced session status: %+v", st2)
	}
	if env.tunCount() != 2 {
		t.Fatalf("expected 2 TUN opens across replace, got %d", env.tunCount())
	}
	_, _, dnsReverts := env.dns.state()
	if dnsReverts < 1 {
		t.Fatalf("expected session 1 DNS to be reverted before session 2 connected")
	}
}

func TestDaemonSleepBehaviorSAMLVsMTLS(t *testing.T) {
	t.Run("SAML disconnects cleanly on sleep and stays disconnected on wake", func(t *testing.T) {
		pki := newTestPKI(t)
		srv := newMockOVPNServer(pki, modeSAML)
		env := startTestDaemon(t, srv, nil)

		events, cancel := startEventStream(t, env.client, ipc.WatchOptions{DisableStats: true})
		defer cancel()
		waitForStatus(t, events, 2*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateDisconnected })

		samlPort := freeLoopbackPort(t)
		connResp, err := env.client.Connect(context.Background(), ipc.ConnectRequest{
			Profile: "saml-sleep",
			Config:  pki.samlConfig("52.10.20.50"),
			Options: ipc.ConnectOptions{SAMLPort: samlPort},
		})
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateAwaitingAuth })

		if err := env.client.SubmitAuth(context.Background(), ipc.AuthRequest{
			SessionID:    connResp.SessionID,
			SAMLResponse: srv.expectedSAML,
		}); err != nil {
			t.Fatalf("SubmitAuth: %v", err)
		}
		waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateConnected })

		// Emit system sleep.
		env.netMon.Emit(netmon.Event{Kind: netmon.EventSleep, Reason: "lid closed"})

		discSt := waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
			return st.State == ipc.StateDisconnected
		})
		if discSt.LastError != sleepSAMLLastError {
			t.Fatalf("LastError = %q, want %q", discSt.LastError, sleepSAMLLastError)
		}

		// Zero stale routes or DNS!
		pinnedCnt, ifaceCnt := env.routes.counts()
		dnsActive, _, _ := env.dns.state()
		if pinnedCnt != 0 || ifaceCnt != 0 || dnsActive {
			t.Fatalf("stale network state left after sleep: pinned=%d iface=%d dnsActive=%v", pinnedCnt, ifaceCnt, dnsActive)
		}
		if got := env.netMon.IgnoredInterface(); got != "" {
			t.Fatalf("expected ignored interface cleared on sleep, got %q", got)
		}

		// Emit system wake: SAML must NOT auto-reconnect!
		dialsBeforeWake := srv.DialCount()
		env.netMon.Emit(netmon.Event{Kind: netmon.EventWake, Reason: "lid opened"})
		select {
		case st := <-events:
			t.Fatalf("SAML session should remain disconnected on wake, got event %+v", st)
		case <-time.After(150 * time.Millisecond):
		}
		if srv.DialCount() != dialsBeforeWake {
			t.Fatalf("SAML session unexpectedly redialed on wake")
		}
	})

	t.Run("Mutual TLS disconnects on sleep and auto-reconnects on wake", func(t *testing.T) {
		pki := newTestPKI(t)
		srv := newMockOVPNServer(pki, modeMTLS)
		env := startTestDaemon(t, srv, nil)

		events, cancel := startEventStream(t, env.client, ipc.WatchOptions{DisableStats: true})
		defer cancel()
		waitForStatus(t, events, 2*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateDisconnected })

		resp, err := env.client.Connect(context.Background(), ipc.ConnectRequest{
			Profile: "mtls-sleep",
			Config:  pki.mtlsConfig("52.10.20.51"),
		})
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
			return st.State == ipc.StateConnected && st.SessionID == resp.SessionID
		})

		// Sleep tears down tunnel cleanly.
		env.netMon.Emit(netmon.Event{Kind: netmon.EventSleep, Reason: "suspend"})
		waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
			return st.State == ipc.StateDisconnected
		})
		pinnedCnt, ifaceCnt := env.routes.counts()
		dnsActive, _, _ := env.dns.state()
		if pinnedCnt != 0 || ifaceCnt != 0 || dnsActive {
			t.Fatalf("stale network state after mTLS sleep: pinned=%d iface=%d dnsActive=%v", pinnedCnt, ifaceCnt, dnsActive)
		}

		// Wake automatically reconnects!
		env.netMon.Emit(netmon.Event{Kind: netmon.EventWake, Reason: "resume"})
		reconnSt := waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
			return st.State == ipc.StateConnected
		})
		if reconnSt.Profile != "mtls-sleep" || reconnSt.ServerIP != "52.10.20.51" {
			t.Fatalf("unexpected wake-reconnected status: %+v", reconnSt)
		}
		if srv.DialCount() < 2 {
			t.Fatalf("expected >= 2 dials across sleep+wake, got %d", srv.DialCount())
		}
	})
}

func TestDaemonUnexpectedDropAndNetworkChangeRecovery(t *testing.T) {
	t.Run("Mutual TLS auto-reconnects on server RESTART", func(t *testing.T) {
		pki := newTestPKI(t)
		srv := newMockOVPNServer(pki, modeMTLS)
		env := startTestDaemon(t, srv, nil)

		events, cancel := startEventStream(t, env.client, ipc.WatchOptions{DisableStats: true})
		defer cancel()
		waitForStatus(t, events, 2*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateDisconnected })

		if _, err := env.client.Connect(context.Background(), ipc.ConnectRequest{
			Profile: "mtls-restart",
			Config:  pki.mtlsConfig("52.10.20.60"),
		}); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateConnected })

		// Server sends RESTART control message.
		if err := srv.SendControlMessage("RESTART"); err != nil {
			t.Fatalf("SendControlMessage RESTART: %v", err)
		}

		var sawReconnecting bool
		waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
			if st.State == ipc.StateReconnecting {
				sawReconnecting = true
			}
			return sawReconnecting && st.State == ipc.StateConnected
		})
		if srv.DialCount() < 2 {
			t.Fatalf("expected reconnect dial, got dialCount=%d", srv.DialCount())
		}
	})

	t.Run("Mutual TLS recovers when EventNetworkChange breaks transport", func(t *testing.T) {
		pki := newTestPKI(t)
		srv := newMockOVPNServer(pki, modeMTLS)
		env := startTestDaemon(t, srv, nil)

		events, cancel := startEventStream(t, env.client, ipc.WatchOptions{DisableStats: true})
		defer cancel()
		waitForStatus(t, events, 2*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateDisconnected })

		if _, err := env.client.Connect(context.Background(), ipc.ConnectRequest{
			Profile: "mtls-netchg",
			Config:  pki.mtlsConfig("52.10.20.61"),
		}); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateConnected })

		// Simulate broken underlying socket when network changes.
		srv.LastClientTransport().SetFailWrites(true)
		env.netMon.Emit(netmon.Event{Kind: netmon.EventNetworkChange, Reason: "wifi roam"})

		var sawReconnecting bool
		waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
			if st.State == ipc.StateReconnecting {
				sawReconnecting = true
			}
			return sawReconnecting && st.State == ipc.StateConnected
		})
	})

	t.Run("SAML disconnects cleanly on unexpected drop without looping", func(t *testing.T) {
		pki := newTestPKI(t)
		srv := newMockOVPNServer(pki, modeSAML)
		var logs bytes.Buffer
		env := startTestDaemon(t, srv, nil, func(opts *Options) {
			opts.Logger = slog.New(slog.NewTextHandler(&logs, nil))
		})
		env.daemon.netCfg.SetGuard(&fakeGuard{})

		events, cancel := startEventStream(t, env.client, ipc.WatchOptions{DisableStats: true})
		defer cancel()
		waitForStatus(t, events, 2*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateDisconnected })

		samlPort := freeLoopbackPort(t)
		resp, err := env.client.Connect(context.Background(), ipc.ConnectRequest{
			Profile: "saml-drop",
			Config:  pki.samlConfig("52.10.20.62"),
			Options: ipc.ConnectOptions{SAMLPort: samlPort},
		})
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateAwaitingAuth })
		if err := env.client.SubmitAuth(context.Background(), ipc.AuthRequest{
			SessionID:    resp.SessionID,
			SAMLResponse: srv.expectedSAML,
		}); err != nil {
			t.Fatalf("SubmitAuth: %v", err)
		}
		waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateConnected })

		dialsBeforeDrop := srv.DialCount()
		if err := srv.SendControlMessage("RESTART"); err != nil {
			t.Fatalf("SendControlMessage: %v", err)
		}

		discSt := waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
			return st.State == ipc.StateDisconnected
		})
		for _, field := range []string{"state=disconnected", "reason=server_restart", "kill_switch_active=true"} {
			if !strings.Contains(logs.String(), field) {
				t.Errorf("missing %q in log: %s", field, logs.String())
			}
		}
		if strings.Contains(logs.String(), srv.expectedSAML) {
			t.Error("log contains the SAML response")
		}
		if discSt.LastError == "" || !strings.Contains(discSt.LastError, "re-authenticate") {
			t.Fatalf("expected descriptive SAML re-auth LastError, got %q", discSt.LastError)
		}
		time.Sleep(100 * time.Millisecond)
		if srv.DialCount() != dialsBeforeDrop {
			t.Fatalf("SAML session should never auto-loop reconnects after drop")
		}
	})
}

func TestDaemonStartupReapsPreExistingCrashState(t *testing.T) {
	resolvDir := t.TempDir()
	resolvPath := filepath.Join(resolvDir, "resolv.conf")
	origResolv := "nameserver 1.1.1.1\nsearch home.arpa\n"
	managedResolv := netcfg.ResolvConfMarker + "\nnameserver 10.20.0.2\n"
	if err := os.WriteFile(resolvPath, []byte(managedResolv), 0o644); err != nil {
		t.Fatalf("write managed resolv.conf: %v", err)
	}

	pinnedPrefix := "52.99.88.77/32"

	env := startTestDaemon(t, nil, func(statePath string) {
		crashState := &netcfg.State{
			TunIface: "awsvpn0",
			PinnedRoute: &netcfg.PinnedRoute{
				Prefix:    pinnedPrefix,
				Gateway:   "192.168.1.1",
				LinkIndex: 2,
				Iface:     "eth0",
			},
			DNSBackend:       netcfg.DNSBackendResolvConf,
			ResolvConfPath:   resolvPath,
			ResolvConfBackup: origResolv,
			AppliedAt:        time.Now().Add(-5 * time.Minute).UTC(),
		}
		if err := netcfg.SaveState(statePath, crashState); err != nil {
			t.Fatalf("SaveState: %v", err)
		}
	})

	// State file must have been removed by startup Reap().
	if _, err := os.Stat(env.state); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected crash state.json removed by Reap(), stat err = %v", err)
	}

	// Pinned /32 route must have been deleted.
	env.routes.mu.Lock()
	deleted := append([]netip.Prefix(nil), env.routes.deletedHosts...)
	env.routes.mu.Unlock()
	if len(deleted) != 1 || deleted[0].String() != pinnedPrefix {
		t.Fatalf("expected pinned route %s deleted by Reap(), got %v", pinnedPrefix, deleted)
	}

	// Managed resolv.conf must have been restored from backup.
	restored, err := os.ReadFile(resolvPath)
	if err != nil {
		t.Fatalf("read restored resolv.conf: %v", err)
	}
	if string(restored) != origResolv {
		t.Fatalf("restored resolv.conf = %q, want %q", string(restored), origResolv)
	}
}
