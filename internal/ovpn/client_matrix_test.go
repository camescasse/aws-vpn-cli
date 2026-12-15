package ovpn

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
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ============================================================================
// Dynamic PKI helper for tests
// ============================================================================

type mockPKIOptions struct {
	ServerSubject pkix.Name
	ServerEKU     []x509.ExtKeyUsage // Defaults to []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}.
	ClientCN      string
}

type mockPKI struct {
	caPEM         []byte
	caCert        *x509.Certificate
	caKey         *ecdsa.PrivateKey
	serverCert    tls.Certificate
	clientCAPool  *x509.CertPool
	clientCertPEM []byte
	clientKeyPEM  []byte
	clientKeyDER  []byte
}

func newMockPKI(t *testing.T, opts mockPKIOptions) *mockPKI {
	t.Helper()

	if opts.ServerSubject.CommonName == "" {
		opts.ServerSubject.CommonName = "cvpn-endpoint-default.prod.clientvpn.us-east-1.amazonaws.com"
	}
	if opts.ServerEKU == nil {
		opts.ServerEKU = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if opts.ClientCN == "" {
		opts.ClientCN = "vpn-client.corp.internal"
	}

	now := time.Now().Add(-time.Hour)
	expiry := now.Add(24 * time.Hour)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Mock AWS Client VPN CA", Organization: []string{"Mock AWS"}},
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

	// Server certificate
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      opts.ServerSubject,
		NotBefore:    now,
		NotAfter:     expiry,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  opts.ServerEKU,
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

	// Client certificate (for Mutual TLS)
	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: opts.ClientCN},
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

	return &mockPKI{
		caPEM:         caPEM,
		caCert:        caCert,
		caKey:         caKey,
		serverCert:    srvTLSCert,
		clientCAPool:  pool,
		clientCertPEM: cliCertPEM,
		clientKeyPEM:  cliKeyPEM,
		clientKeyDER:  cliKeyDER,
	}
}

func (p *mockPKI) encryptedClientKeyPEM(t *testing.T, passphrase string) []byte {
	t.Helper()
	//nolint:staticcheck // Matches EasyRSA/OpenSSL legacy RFC 1423 PEM encrypted keys supported by tls.go.
	block, err := x509.EncryptPEMBlock(rand.Reader, "EC PRIVATE KEY", p.clientKeyDER, []byte(passphrase), x509.PEMCipherAES256)
	if err != nil {
		t.Fatalf("encrypt client key: %v", err)
	}
	return pem.EncodeToMemory(block)
}

// ============================================================================
// In-memory UDP PacketTransport pair with optional deterministic drop/reorder
// ============================================================================

type mockUDPImpairment struct {
	mu sync.Mutex

	// Drop the Nth (1-based) packet matching each category per direction.
	dropC2SHardReset map[int]bool
	dropS2CHardReset map[int]bool
	dropC2SCtrlV1    map[int]bool
	dropS2CCtrlV1    map[int]bool

	// Reorder up to N full-size (MaxControlPayload) OpcodeControlV1 packets per direction
	// by holding them until the next fragment of the same flight arrives.
	maxReorderFullC2S int
	maxReorderFullS2C int

	c2sHardResetCnt int
	s2cHardResetCnt int
	c2sCtrlV1Cnt    int
	s2cCtrlV1Cnt    int
	c2sHeldTriggers int
	s2cHeldTriggers int

	heldC2S []byte
	heldS2C []byte

	droppedC2S   atomic.Int64
	droppedS2C   atomic.Int64
	reorderedC2S atomic.Int64
	reorderedS2C atomic.Int64
}

func (imp *mockUDPImpairment) filter(c2s bool, pkt []byte) ([][]byte, bool) {
	if imp == nil {
		return [][]byte{pkt}, false
	}
	imp.mu.Lock()
	defer imp.mu.Unlock()

	op, _, ok := PeekHeader(pkt)
	if !ok {
		return [][]byte{pkt}, false
	}

	var (
		held     *[]byte
		dropCnt  *atomic.Int64
		reordCnt *atomic.Int64
	)
	if c2s {
		held = &imp.heldC2S
		dropCnt = &imp.droppedC2S
		reordCnt = &imp.reorderedC2S
	} else {
		held = &imp.heldS2C
		dropCnt = &imp.droppedS2C
		reordCnt = &imp.reorderedS2C
	}

	// Deterministic drops by opcode category.
	if c2s {
		switch op {
		case OpcodeControlHardResetClientV2, OpcodeControlHardResetClientV1:
			imp.c2sHardResetCnt++
			if imp.dropC2SHardReset[imp.c2sHardResetCnt] {
				dropCnt.Add(1)
				return nil, false
			}
		case OpcodeControlV1:
			imp.c2sCtrlV1Cnt++
			if *held == nil && imp.dropC2SCtrlV1[imp.c2sCtrlV1Cnt] {
				dropCnt.Add(1)
				return nil, false
			}
		}
	} else {
		switch op {
		case OpcodeControlHardResetServerV2, OpcodeControlHardResetServerV1:
			imp.s2cHardResetCnt++
			if imp.dropS2CHardReset[imp.s2cHardResetCnt] {
				dropCnt.Add(1)
				return nil, false
			}
		case OpcodeControlV1:
			imp.s2cCtrlV1Cnt++
			if *held == nil && imp.dropS2CCtrlV1[imp.s2cCtrlV1Cnt] {
				dropCnt.Add(1)
				return nil, false
			}
		}
	}

	// If an earlier fragment was held, deliver the newly arrived packet first and then the held packet.
	if *held != nil {
		prev := *held
		*held = nil
		reordCnt.Add(1)
		return [][]byte{pkt, prev}, false
	}

	// Hold full-size P_CONTROL_V1 fragments (guaranteed to be immediately followed by the next
	// fragment of the same Write() flight) to deterministically inject out-of-order delivery.
	if op == OpcodeControlV1 {
		if parsed, err := ParseControlPacket(pkt); err == nil && len(parsed.Payload) == MaxControlPayload {
			if c2s && imp.c2sHeldTriggers < imp.maxReorderFullC2S {
				imp.c2sHeldTriggers++
				*held = pkt
				return nil, true
			}
			if !c2s && imp.s2cHeldTriggers < imp.maxReorderFullS2C {
				imp.s2cHeldTriggers++
				*held = pkt
				return nil, true
			}
		}
	}

	return [][]byte{pkt}, false
}

func (imp *mockUDPImpairment) flushHeld(c2s bool) []byte {
	if imp == nil {
		return nil
	}
	imp.mu.Lock()
	defer imp.mu.Unlock()
	if c2s {
		pkt := imp.heldC2S
		imp.heldC2S = nil
		return pkt
	}
	pkt := imp.heldS2C
	imp.heldS2C = nil
	return pkt
}

type mockMemPacketTransport struct {
	recvCh     chan []byte
	sendCh     chan []byte
	peerClosed chan struct{}
	remote     netip.AddrPort
	proto      Proto
	impairment *mockUDPImpairment
	isClient   bool

	mu           sync.Mutex
	closed       bool
	closedCh     chan struct{}
	readDeadline time.Time
	deadlineSig  chan struct{}
}

func newMockUDPPair(ep ResolvedEndpoint, imp *mockUDPImpairment) (clientTr, serverTr *mockMemPacketTransport) {
	c2s := make(chan []byte, 512)
	s2c := make(chan []byte, 512)
	cClosed := make(chan struct{})
	sClosed := make(chan struct{})

	clientTr = &mockMemPacketTransport{
		recvCh:      s2c,
		sendCh:      c2s,
		peerClosed:  sClosed,
		remote:      ep.AddrPort,
		proto:       ep.Proto,
		impairment:  imp,
		isClient:    true,
		closedCh:    cClosed,
		deadlineSig: make(chan struct{}, 1),
	}
	serverTr = &mockMemPacketTransport{
		recvCh:      c2s,
		sendCh:      s2c,
		peerClosed:  cClosed,
		remote:      ep.AddrPort,
		proto:       ep.Proto,
		impairment:  imp,
		isClient:    false,
		closedCh:    sClosed,
		deadlineSig: make(chan struct{}, 1),
	}
	return clientTr, serverTr
}

func (m *mockMemPacketTransport) ReadPacket(buf []byte) (int, error) {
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
				return 0, timeoutError{}
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		if m.isClient {
			// UDP client sockets do not receive EOF when peer stops; they only close when closed locally.
			select {
			case pkt := <-m.recvCh:
				if timer != nil {
					timer.Stop()
				}
				n := copy(buf, pkt)
				return n, nil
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
				return 0, timeoutError{}
			}
		} else {
			// Server side exits cleanly once client closes its UDP transport or server shuts down.
			select {
			case pkt := <-m.recvCh:
				if timer != nil {
					timer.Stop()
				}
				n := copy(buf, pkt)
				return n, nil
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
				return 0, timeoutError{}
			}
		}
	}
}

func (m *mockMemPacketTransport) WritePacket(pkt []byte) error {
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return net.ErrClosed
	}

	cp := make([]byte, len(pkt))
	copy(cp, pkt)

	toDeliver, wasHeld := m.impairment.filter(m.isClient, cp)
	if wasHeld {
		// Safety net if a held packet happens to be the final packet of a flight.
		go func() {
			timer := time.NewTimer(80 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
				if held := m.impairment.flushHeld(m.isClient); held != nil {
					select {
					case m.sendCh <- held:
					case <-m.closedCh:
					case <-m.peerClosed:
					}
				}
			case <-m.closedCh:
			case <-m.peerClosed:
			}
		}()
		return nil
	}
	if toDeliver == nil {
		return nil
	}

	for _, p := range toDeliver {
		select {
		case m.sendCh <- p:
		case <-m.closedCh:
			return net.ErrClosed
		case <-m.peerClosed:
			return nil
		default:
			// Simulate UDP buffer drop under saturation.
		}
	}
	return nil
}

func (m *mockMemPacketTransport) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.readDeadline = t
	m.mu.Unlock()
	signalChan(m.deadlineSig)
	return nil
}

func (m *mockMemPacketTransport) RemoteAddr() netip.AddrPort { return m.remote }
func (m *mockMemPacketTransport) Proto() Proto               { return m.proto }

func (m *mockMemPacketTransport) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.closedCh)
	}
	m.mu.Unlock()
	return nil
}

// ============================================================================
// Server-side Reliable Control Channel (implements net.Conn for tls.Server)
// ============================================================================

type mockServerReliable struct {
	keyID          uint8
	localSID       SessionID
	writePacket    func([]byte) error
	baseRetransmit time.Duration
	maxRetransmit  time.Duration
	maxAttempts    int

	mu            sync.Mutex
	remoteSID     SessionID
	resetReceived bool
	nextSendID    uint32
	nextRecvID    uint32
	sendQueue     []*reliableEntry
	pendingWrite  []*reliableEntry
	recvReorder   map[uint32]*ControlPacket
	pendingAcks   []uint32
	readBuf       bytes.Buffer
	readDeadline  time.Time
	writeDeadline time.Time
	closed        bool
	closeErr      error

	readSig  chan struct{}
	writeSig chan struct{}
	resetSig chan struct{}
	closedCh chan struct{}
}

func newMockServerReliable(keyID uint8, localSID, remoteSID SessionID, isTCP bool, writePacket func([]byte) error) *mockServerReliable {
	base := 150 * time.Millisecond
	if isTCP {
		base = 2 * time.Second
	}
	return &mockServerReliable{
		keyID:          keyID,
		localSID:       localSID,
		remoteSID:      remoteSID,
		writePacket:    writePacket,
		baseRetransmit: base,
		maxRetransmit:  2 * time.Second,
		maxAttempts:    20,
		recvReorder:    make(map[uint32]*ControlPacket),
		readSig:        make(chan struct{}, 1),
		writeSig:       make(chan struct{}, 1),
		resetSig:       make(chan struct{}, 1),
		closedCh:       make(chan struct{}),
	}
}

func (rc *mockServerReliable) SendReset(opcode uint8) error {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.closed {
		return rc.closedErrLocked()
	}
	entry := &reliableEntry{
		packetID: 0,
		opcode:   opcode,
		retryIn:  rc.baseRetransmit,
	}
	rc.nextSendID = 1
	rc.sendQueue = append(rc.sendQueue, entry)
	return rc.transmitEntryLocked(entry, time.Now())
}

func (rc *mockServerReliable) WaitReset(ctx context.Context) (SessionID, error) {
	for {
		rc.mu.Lock()
		if rc.resetReceived {
			sid := rc.remoteSID
			rc.mu.Unlock()
			return sid, nil
		}
		if rc.closed {
			err := rc.closedErrLocked()
			rc.mu.Unlock()
			return SessionID{}, err
		}
		rc.mu.Unlock()

		select {
		case <-rc.resetSig:
		case <-rc.closedCh:
		case <-ctx.Done():
			return SessionID{}, ctx.Err()
		}
	}
}

func (rc *mockServerReliable) HandlePacket(pkt *ControlPacket) error {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.closed {
		return nil
	}

	if rc.remoteSID.IsZero() && !pkt.SessionID.IsZero() {
		rc.remoteSID = pkt.SessionID
	} else if !rc.remoteSID.IsZero() && pkt.SessionID != rc.remoteSID {
		return nil
	}

	if len(pkt.AckPacketIDs) > 0 && pkt.RemoteSessionID == rc.localSID {
		rc.processAcksLocked(pkt.AckPacketIDs)
	}
	if pkt.Opcode == OpcodeAckV1 {
		return rc.promotePendingLocked(time.Now())
	}

	rc.queueAckLocked(pkt.MessagePacketID)

	if pkt.MessagePacketID < rc.nextRecvID || pkt.MessagePacketID-rc.nextRecvID >= MaxReorderWindow {
		if err := rc.promotePendingLocked(time.Now()); err != nil {
			return err
		}
		return rc.flushAcksLocked()
	}

	if _, exists := rc.recvReorder[pkt.MessagePacketID]; !exists {
		rc.recvReorder[pkt.MessagePacketID] = pkt
	}

	var wokeRead, wokeReset bool
	for {
		next, ok := rc.recvReorder[rc.nextRecvID]
		if !ok {
			break
		}
		delete(rc.recvReorder, rc.nextRecvID)
		id := rc.nextRecvID
		rc.nextRecvID++

		if id == 0 && (next.Opcode == OpcodeControlHardResetClientV2 ||
			next.Opcode == OpcodeControlHardResetClientV1 ||
			next.Opcode == OpcodeControlSoftResetV1) {
			rc.resetReceived = true
			wokeReset = true
			continue
		}
		if len(next.Payload) > 0 {
			rc.readBuf.Write(next.Payload)
			wokeRead = true
		}
	}

	if err := rc.promotePendingLocked(time.Now()); err != nil {
		return err
	}
	err := rc.flushAcksLocked()

	if wokeReset {
		signalChan(rc.resetSig)
	}
	if wokeRead {
		signalChan(rc.readSig)
	}
	return err
}

func (rc *mockServerReliable) Tick(now time.Time) error {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.closed {
		return nil
	}
	for _, entry := range rc.sendQueue {
		if now.Sub(entry.sentAt) < entry.retryIn {
			continue
		}
		if entry.attempts >= rc.maxAttempts {
			err := fmt.Errorf("server control packet %d exceeded retransmit limit", entry.packetID)
			rc.closeWithErrorLocked(err)
			return err
		}
		entry.retryIn *= 2
		if entry.retryIn > rc.maxRetransmit {
			entry.retryIn = rc.maxRetransmit
		}
		if err := rc.transmitEntryLocked(entry, now); err != nil {
			return err
		}
	}
	if err := rc.promotePendingLocked(now); err != nil {
		return err
	}
	return rc.flushAcksLocked()
}

func (rc *mockServerReliable) CloseWithError(err error) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.closeWithErrorLocked(err)
}

func (rc *mockServerReliable) closeWithErrorLocked(err error) {
	if rc.closed {
		return
	}
	rc.closed = true
	if err != nil {
		rc.closeErr = err
	} else {
		rc.closeErr = net.ErrClosed
	}
	close(rc.closedCh)
	signalChan(rc.readSig)
	signalChan(rc.writeSig)
	signalChan(rc.resetSig)
}

func (rc *mockServerReliable) closedErrLocked() error {
	if rc.closeErr != nil {
		return rc.closeErr
	}
	return net.ErrClosed
}

func (rc *mockServerReliable) processAcksLocked(acks []uint32) {
	if len(rc.sendQueue) == 0 {
		return
	}
	ackSet := make(map[uint32]struct{}, len(acks))
	for _, id := range acks {
		ackSet[id] = struct{}{}
	}
	kept := rc.sendQueue[:0]
	for _, entry := range rc.sendQueue {
		if _, ok := ackSet[entry.packetID]; !ok {
			kept = append(kept, entry)
		}
	}
	if len(kept) != len(rc.sendQueue) {
		rc.sendQueue = kept
		signalChan(rc.writeSig)
	}
}

func (rc *mockServerReliable) queueAckLocked(id uint32) {
	for _, existing := range rc.pendingAcks {
		if existing == id {
			return
		}
	}
	rc.pendingAcks = append(rc.pendingAcks, id)
}

func (rc *mockServerReliable) takeAcksLocked(max int) []uint32 {
	if len(rc.pendingAcks) == 0 || rc.remoteSID.IsZero() {
		return nil
	}
	n := len(rc.pendingAcks)
	if n > max {
		n = max
	}
	out := make([]uint32, n)
	copy(out, rc.pendingAcks[:n])
	rc.pendingAcks = rc.pendingAcks[n:]
	return out
}

func (rc *mockServerReliable) transmitEntryLocked(entry *reliableEntry, now time.Time) error {
	acks := rc.takeAcksLocked(MaxAckPiggyback)
	pkt := &ControlPacket{
		Opcode:          entry.opcode,
		KeyID:           rc.keyID,
		SessionID:       rc.localSID,
		AckPacketIDs:    acks,
		RemoteSessionID: rc.remoteSID,
		MessagePacketID: entry.packetID,
		Payload:         entry.payload,
	}
	raw, err := pkt.Marshal()
	if err != nil {
		return err
	}
	entry.sentAt = now
	entry.attempts++
	return rc.writePacket(raw)
}

func (rc *mockServerReliable) flushAcksLocked() error {
	for len(rc.pendingAcks) > 0 && !rc.remoteSID.IsZero() {
		acks := rc.takeAcksLocked(MaxAckPiggyback)
		pkt := &ControlPacket{
			Opcode:          OpcodeAckV1,
			KeyID:           rc.keyID,
			SessionID:       rc.localSID,
			AckPacketIDs:    acks,
			RemoteSessionID: rc.remoteSID,
		}
		raw, err := pkt.Marshal()
		if err != nil {
			return err
		}
		if err := rc.writePacket(raw); err != nil {
			return err
		}
	}
	return nil
}

func (rc *mockServerReliable) promotePendingLocked(now time.Time) error {
	for len(rc.sendQueue) < MaxInFlightControl && len(rc.pendingWrite) > 0 {
		entry := rc.pendingWrite[0]
		rc.pendingWrite = rc.pendingWrite[1:]
		rc.sendQueue = append(rc.sendQueue, entry)
		if err := rc.transmitEntryLocked(entry, now); err != nil {
			return err
		}
	}
	return nil
}

func (rc *mockServerReliable) Read(p []byte) (int, error) {
	for {
		rc.mu.Lock()
		if rc.readBuf.Len() > 0 {
			n, err := rc.readBuf.Read(p)
			rc.mu.Unlock()
			return n, err
		}
		if rc.closed {
			err := rc.closedErrLocked()
			rc.mu.Unlock()
			if errors.Is(err, net.ErrClosed) {
				return 0, io.EOF
			}
			return 0, err
		}
		dl := rc.readDeadline
		rc.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, timeoutError{}
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		select {
		case <-rc.readSig:
			if timer != nil {
				timer.Stop()
			}
		case <-rc.closedCh:
			if timer != nil {
				timer.Stop()
			}
		case <-timerCh:
			return 0, timeoutError{}
		}
	}
}

func (rc *mockServerReliable) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	for len(p) > 0 {
		chunkLen := len(p)
		if chunkLen > MaxControlPayload {
			chunkLen = MaxControlPayload
		}
		chunk := make([]byte, chunkLen)
		copy(chunk, p[:chunkLen])

		for {
			rc.mu.Lock()
			if rc.closed {
				err := rc.closedErrLocked()
				rc.mu.Unlock()
				return written, err
			}
			if len(rc.sendQueue)+len(rc.pendingWrite) < MaxInFlightControl*4 {
				entry := &reliableEntry{
					packetID: rc.nextSendID,
					opcode:   OpcodeControlV1,
					payload:  chunk,
					retryIn:  rc.baseRetransmit,
				}
				rc.nextSendID++
				rc.pendingWrite = append(rc.pendingWrite, entry)
				err := rc.promotePendingLocked(time.Now())
				rc.mu.Unlock()
				if err != nil {
					return written, err
				}
				written += chunkLen
				p = p[chunkLen:]
				break
			}
			dl := rc.writeDeadline
			rc.mu.Unlock()

			var timer *time.Timer
			var timerCh <-chan time.Time
			if !dl.IsZero() {
				wait := time.Until(dl)
				if wait <= 0 {
					return written, timeoutError{}
				}
				timer = time.NewTimer(wait)
				timerCh = timer.C
			}

			select {
			case <-rc.writeSig:
				if timer != nil {
					timer.Stop()
				}
			case <-rc.closedCh:
				if timer != nil {
					timer.Stop()
				}
			case <-timerCh:
				return written, timeoutError{}
			}
		}
	}
	return written, nil
}

func (rc *mockServerReliable) Close() error {
	rc.CloseWithError(net.ErrClosed)
	return nil
}

func (rc *mockServerReliable) LocalAddr() net.Addr  { return dummyAddr("mock-srv-local") }
func (rc *mockServerReliable) RemoteAddr() net.Addr { return dummyAddr("mock-srv-remote") }

func (rc *mockServerReliable) SetDeadline(t time.Time) error {
	rc.mu.Lock()
	rc.readDeadline = t
	rc.writeDeadline = t
	rc.mu.Unlock()
	signalChan(rc.readSig)
	signalChan(rc.writeSig)
	return nil
}

func (rc *mockServerReliable) SetReadDeadline(t time.Time) error {
	rc.mu.Lock()
	rc.readDeadline = t
	rc.mu.Unlock()
	signalChan(rc.readSig)
	return nil
}

func (rc *mockServerReliable) SetWriteDeadline(t time.Time) error {
	rc.mu.Lock()
	rc.writeDeadline = t
	rc.mu.Unlock()
	signalChan(rc.writeSig)
	return nil
}

// ============================================================================
// Server-side Key Method 2 helpers
// ============================================================================

type mockClientKM2 struct {
	KeyID       uint8
	KeySource   KeySourceClient
	Options     string
	Username    string
	Password    string
	PeerInfo    string
	AWSExtended bool
}

func readKeyMethod2Client(r io.Reader, keyID uint8) (*mockClientKM2, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, fmt.Errorf("read client km2 header: %w", err)
	}
	if header[4]&keyMethodMask != keyMethod2 {
		return nil, fmt.Errorf("unsupported client key method %d", header[4]&keyMethodMask)
	}

	awsLen := binary.LittleEndian.Uint32(header[0:4])
	awsExtended := awsLen != 0

	bodyReader := r
	var bodyBuf *bytes.Reader
	if awsExtended {
		if awsLen < 5+48+32+32+16 || awsLen > (1<<19) {
			return nil, fmt.Errorf("invalid AWS extended km2 length %d", awsLen)
		}
		rest := make([]byte, awsLen-5)
		if _, err := io.ReadFull(r, rest); err != nil {
			return nil, fmt.Errorf("read AWS extended km2 body (%d bytes): %w", len(rest), err)
		}
		bodyBuf = bytes.NewReader(rest)
		bodyReader = bodyBuf
	}

	out := &mockClientKM2{KeyID: keyID, AWSExtended: awsExtended}
	if _, err := io.ReadFull(bodyReader, out.KeySource.PreMaster[:]); err != nil {
		return nil, fmt.Errorf("read client pre_master: %w", err)
	}
	if _, err := io.ReadFull(bodyReader, out.KeySource.Random1[:]); err != nil {
		return nil, fmt.Errorf("read client random1: %w", err)
	}
	if _, err := io.ReadFull(bodyReader, out.KeySource.Random2[:]); err != nil {
		return nil, fmt.Errorf("read client random2: %w", err)
	}

	readStr := readOVPNString
	if awsExtended {
		readStr = readOVPNString32
	}

	var err error
	if out.Options, err = readStr(bodyReader); err != nil {
		return nil, fmt.Errorf("read client options: %w", err)
	}
	if out.Username, err = readStr(bodyReader); err != nil {
		return nil, fmt.Errorf("read client username: %w", err)
	}
	if out.Password, err = readStr(bodyReader); err != nil {
		return nil, fmt.Errorf("read client password: %w", err)
	}
	if out.PeerInfo, err = readStr(bodyReader); err != nil {
		return nil, fmt.Errorf("read client peer_info: %w", err)
	}
	if bodyBuf != nil && bodyBuf.Len() != 0 {
		return nil, fmt.Errorf("AWS extended km2 had %d trailing unread bytes", bodyBuf.Len())
	}
	return out, nil
}

func marshalKeyMethod2Server(ks KeySourceServer) ([]byte, error) {
	var buf bytes.Buffer
	buf.Write([]byte{0, 0, 0, 0, keyMethod2})
	buf.Write(ks.Random1[:])
	buf.Write(ks.Random2[:])
	if err := writeOVPNString(&buf, ks.Options); err != nil {
		return nil, err
	}
	if err := writeOVPNString(&buf, ""); err != nil {
		return nil, err
	}
	if err := writeOVPNString(&buf, ""); err != nil {
		return nil, err
	}
	if err := writeOVPNString(&buf, ks.PeerInfo); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func newKeySourceServer(cipherName string) (KeySourceServer, error) {
	var ks KeySourceServer
	if _, err := rand.Read(ks.Random1[:]); err != nil {
		return ks, err
	}
	if _, err := rand.Read(ks.Random2[:]); err != nil {
		return ks, err
	}
	if cipherName == "" {
		cipherName = "AES-256-GCM"
	}
	ks.Options = fmt.Sprintf("V4,dev-type tun,link-mtu 1550,tun-mtu 1500,proto UDPv4,cipher %s,auth [null-digest],key-method 2,tls-server", cipherName)
	return ks, nil
}

// swapKeyMaterial flips client-encrypt/decrypt halves for the server side.
func swapKeyMaterial(km KeyMaterial) KeyMaterial {
	return KeyMaterial{
		EncryptCipherKey: km.DecryptCipherKey,
		EncryptHMACKey:   km.DecryptHMACKey,
		DecryptCipherKey: km.EncryptCipherKey,
		DecryptHMACKey:   km.EncryptHMACKey,
	}
}

// ============================================================================
// Mock AWS Client VPN Server
// ============================================================================

type mockAuthMode int

const (
	mockAuthMutualTLS mockAuthMode = iota
	mockAuthSAML
	mockAuthAD
	mockAuthADMFA
)

type mockServerConfig struct {
	PKI               *mockPKI
	RequireClientCert bool
	AuthMode          mockAuthMode

	// SAML settings
	ExpectedSAMLPort     uint16
	SAMLStateID          string
	SAMLRedirectURL      string
	ExpectedSAMLResponse string

	// AD & RADIUS MFA settings
	ExpectedUser string
	ExpectedPass string
	MFAStateID   string
	MFAPrompt    string
	ExpectedOTP  string

	// Auth-token validation during key renegotiation
	ExpectedAuthToken     string
	ExpectedAuthTokenUser string

	// Crypto & Data Channel
	KeyDerivation string // "" (classic PRF) or "tls-ekm"
	Cipher        string // "AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"
	UsePeerID     bool
	PeerID        uint32

	// Push replies (1 or more PUSH_REPLY strings; supports push-continuation)
	PushReplies []string

	// Optional overrides / impairments
	ForceAuthFailedMsg string
	SilentAfterConnect bool
	Impairment         *mockUDPImpairment
}

type mockAWSServer struct {
	cfg mockServerConfig

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu                 sync.Mutex
	dialedEndpoints    []ResolvedEndpoint
	challengePinnedIP  netip.AddrPort
	conns              []*mockServerConn
	activeConn         *mockServerConn
	receivedKM2        []mockClientKM2
	receivedDataKeyIDs []uint8
	receivedDataOps    []uint8
	sawClientCert      bool
	renegErrors        []error
}

func newMockAWSServer(t *testing.T, cfg mockServerConfig) *mockAWSServer {
	t.Helper()
	if cfg.Cipher == "" {
		cfg.Cipher = "AES-256-GCM"
	}
	if cfg.ExpectedSAMLPort == 0 {
		cfg.ExpectedSAMLPort = 35001
	}
	if cfg.SAMLStateID == "" {
		cfg.SAMLStateID = "SID-SAML-001"
	}
	if cfg.SAMLRedirectURL == "" {
		cfg.SAMLRedirectURL = "https://idp.example.com/saml?req=123"
	}
	if cfg.MFAStateID == "" {
		cfg.MFAStateID = "SID-MFA-001"
	}
	if cfg.MFAPrompt == "" {
		cfg.MFAPrompt = "Enter MFA code"
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv := &mockAWSServer{
		cfg:    cfg,
		ctx:    ctx,
		cancel: cancel,
	}
	t.Cleanup(srv.Close)
	return srv
}

func (s *mockAWSServer) tlsConfig() *tls.Config {
	tc := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{s.cfg.PKI.serverCert},
	}
	if s.cfg.RequireClientCert {
		tc.ClientAuth = tls.RequireAndVerifyClientCert
		tc.ClientCAs = s.cfg.PKI.clientCAPool
	}
	return tc
}

func (s *mockAWSServer) Dial(ctx context.Context, ep ResolvedEndpoint) (PacketTransport, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	var clientTr, serverTr PacketTransport
	if ep.Proto.IsTCP() {
		cConn, sConn := net.Pipe()
		clientTr = NewTCPTransport(cConn, ep.AddrPort, ep.Proto)
		serverTr = NewTCPTransport(sConn, ep.AddrPort, ep.Proto)
	} else {
		clientTr, serverTr = newMockUDPPair(ep, s.cfg.Impairment)
	}

	serverSID, err := NewSessionID()
	if err != nil {
		_ = clientTr.Close()
		_ = serverTr.Close()
		return nil, err
	}

	connCtx, connCancel := context.WithCancel(s.ctx)
	conn := &mockServerConn{
		server:    s,
		ep:        ep,
		transport: serverTr,
		serverSID: serverSID,
		ctx:       connCtx,
		cancel:    connCancel,
		writeCh:   make(chan []byte, 512),
	}
	rc0 := newMockServerReliable(0, serverSID, SessionID{}, ep.Proto.IsTCP(), conn.enqueueWrite)
	conn.controlChannels[0] = rc0

	s.mu.Lock()
	s.dialedEndpoints = append(s.dialedEndpoints, ep)
	s.conns = append(s.conns, conn)
	s.mu.Unlock()

	s.wg.Add(4)
	go func() {
		defer s.wg.Done()
		conn.writeLoop()
	}()
	go func() {
		defer s.wg.Done()
		conn.readLoop()
	}()
	go func() {
		defer s.wg.Done()
		conn.tickLoop()
	}()
	go func() {
		defer s.wg.Done()
		conn.runKey0Handshake(rc0)
	}()

	return clientTr, nil
}

func (s *mockAWSServer) Close() {
	s.cancel()
	s.mu.Lock()
	conns := append([]*mockServerConn(nil), s.conns...)
	s.mu.Unlock()

	for _, c := range conns {
		c.close()
	}
	s.wg.Wait()
}

func (s *mockAWSServer) DialedEndpoints() []ResolvedEndpoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ResolvedEndpoint, len(s.dialedEndpoints))
	copy(out, s.dialedEndpoints)
	return out
}

func (s *mockAWSServer) ActiveConn() *mockServerConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeConn
}

func (s *mockAWSServer) ReceivedKM2() []mockClientKM2 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]mockClientKM2, len(s.receivedKM2))
	copy(out, s.receivedKM2)
	return out
}

func (s *mockAWSServer) ReceivedDataKeyIDs() []uint8 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]uint8, len(s.receivedDataKeyIDs))
	copy(out, s.receivedDataKeyIDs)
	return out
}

func (s *mockAWSServer) ReceivedDataOpcodes() []uint8 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]uint8, len(s.receivedDataOps))
	copy(out, s.receivedDataOps)
	return out
}

func (s *mockAWSServer) SawClientCert() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sawClientCert
}

func (s *mockAWSServer) RenegErrors() []error {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]error, len(s.renegErrors))
	copy(out, s.renegErrors)
	return out
}

type mockServerConn struct {
	server    *mockAWSServer
	ep        ResolvedEndpoint
	transport PacketTransport
	serverSID SessionID

	ctx    context.Context
	cancel context.CancelFunc

	writeCh chan []byte

	mu              sync.Mutex
	clientSID       SessionID
	controlChannels [8]*mockServerReliable
	dataKeys        [8]*DataChannelKey
	activeTLSConn   *tls.Conn
	tlsWriteMu      sync.Mutex
	closed          bool
}

func (c *mockServerConn) close() {
	c.cancel()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	channels := c.controlChannels
	c.mu.Unlock()

	for _, rc := range channels {
		if rc != nil {
			rc.CloseWithError(net.ErrClosed)
		}
	}
	_ = c.transport.Close()
}

func (c *mockServerConn) enqueueWrite(pkt []byte) error {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case c.writeCh <- cp:
		return nil
	case <-c.ctx.Done():
		return net.ErrClosed
	}
}

func (c *mockServerConn) writeLoop() {
	for {
		select {
		case <-c.ctx.Done():
			return
		case pkt := <-c.writeCh:
			if err := c.transport.WritePacket(pkt); err != nil {
				c.close()
				return
			}
		}
	}
}

func (c *mockServerConn) tickLoop() {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case now := <-ticker.C:
			c.mu.Lock()
			channels := c.controlChannels
			c.mu.Unlock()
			for _, rc := range channels {
				if rc != nil {
					_ = rc.Tick(now)
				}
			}
		}
	}
}

func (c *mockServerConn) readLoop() {
	defer c.close()
	buf := make([]byte, 64*1024)
	for {
		n, err := c.transport.ReadPacket(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])

		opcode, keyID, ok := PeekHeader(raw)
		if !ok {
			continue
		}

		if opcode == OpcodeDataV1 || opcode == OpcodeDataV2 {
			c.handleDataPacket(opcode, keyID, raw)
			continue
		}

		pkt, err := ParseControlPacket(raw)
		if err != nil {
			continue
		}
		c.handleControlPacket(pkt)
	}
}

func (c *mockServerConn) handleDataPacket(opcode, keyID uint8, raw []byte) {
	c.mu.Lock()
	dcKey := c.dataKeys[keyID&0x07]
	c.mu.Unlock()
	if dcKey == nil {
		return
	}
	plain, err := dcKey.Decrypt(nil, raw)
	if err != nil {
		return
	}
	if IsKeepalivePing(plain) {
		return
	}

	c.server.mu.Lock()
	c.server.receivedDataKeyIDs = append(c.server.receivedDataKeyIDs, keyID&0x07)
	c.server.receivedDataOps = append(c.server.receivedDataOps, opcode)
	c.server.mu.Unlock()

	if c.server.cfg.SilentAfterConnect {
		return
	}

	sealed, err := dcKey.Encrypt(nil, plain)
	if err != nil {
		return
	}
	_ = c.enqueueWrite(sealed)
}

func (c *mockServerConn) handleControlPacket(pkt *ControlPacket) {
	keyID := pkt.KeyID & 0x07

	c.mu.Lock()
	rc := c.controlChannels[keyID]
	clientSID := c.clientSID
	if pkt.Opcode == OpcodeControlSoftResetV1 && rc == nil && !clientSID.IsZero() && pkt.SessionID == clientSID {
		// Client-initiated P_CONTROL_SOFT_RESET_V1 on a new key_id.
		newRC := newMockServerReliable(keyID, c.serverSID, clientSID, c.ep.Proto.IsTCP(), c.enqueueWrite)
		c.controlChannels[keyID] = newRC
		rc = newRC
		c.mu.Unlock()

		_ = rc.HandlePacket(pkt)
		c.server.wg.Add(1)
		go func() {
			defer c.server.wg.Done()
			if err := c.runSoftResetHandshake(keyID, rc, false); err != nil {
				c.server.mu.Lock()
				c.server.renegErrors = append(c.server.renegErrors, err)
				c.server.mu.Unlock()
			}
		}()
		return
	}
	c.mu.Unlock()

	if rc != nil {
		_ = rc.HandlePacket(pkt)
	}
}

func (c *mockServerConn) runKey0Handshake(rc *mockServerReliable) {
	clientSID, err := rc.WaitReset(c.ctx)
	if err != nil {
		return
	}
	c.mu.Lock()
	c.clientSID = clientSID
	c.mu.Unlock()

	if err := rc.SendReset(OpcodeControlHardResetServerV2); err != nil {
		return
	}

	tlsConn := tls.Server(rc, c.server.tlsConfig())
	if err := tlsConn.HandshakeContext(c.ctx); err != nil {
		return
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) > 0 {
		c.server.mu.Lock()
		c.server.sawClientCert = true
		c.server.mu.Unlock()
	}

	tlsReader := bufio.NewReaderSize(tlsConn, 32*1024)
	clientKM2, err := readKeyMethod2Client(tlsReader, 0)
	if err != nil {
		return
	}

	c.server.mu.Lock()
	c.server.receivedKM2 = append(c.server.receivedKM2, *clientKM2)
	c.server.mu.Unlock()

	serverKS, err := newKeySourceServer(c.server.cfg.Cipher)
	if err != nil {
		return
	}
	srvKM2Bytes, err := marshalKeyMethod2Server(serverKS)
	if err != nil {
		return
	}
	if _, err := c.writeTLS(tlsConn, srvKM2Bytes); err != nil {
		return
	}

	// Wait for client's PUSH_REQUEST.
	for {
		msg, err := readControlMessage(tlsReader)
		if err != nil {
			return
		}
		if msg == "PUSH_REQUEST" {
			break
		}
	}

	// Evaluate authentication policy.
	authAction, authReply := c.evaluateAuth(clientKM2)
	if authAction != "allow" {
		_, _ = c.writeTLS(tlsConn, []byte(authReply+"\x00"))
		// Keep connection open until the client closes it (avoids racing TCP FIN with client's challenge handling).
		<-c.ctx.Done()
		return
	}

	// Derive data-channel keys for key_id 0.
	dcKey, err := c.deriveServerDataKey(0, clientKM2.KeySource, serverKS, state)
	if err != nil {
		return
	}

	c.mu.Lock()
	c.dataKeys[0] = dcKey
	c.activeTLSConn = tlsConn
	c.mu.Unlock()

	c.server.mu.Lock()
	c.server.activeConn = c
	c.server.mu.Unlock()

	// Send configured PUSH_REPLY message(s) (supports single and multi-part push-continuation).
	for _, reply := range c.server.cfg.PushReplies {
		if _, err := c.writeTLS(tlsConn, []byte(reply+"\x00")); err != nil {
			return
		}
	}

	c.postConnectControlReader(tlsReader)
}

func (c *mockServerConn) evaluateAuth(km2 *mockClientKM2) (action string, reply string) {
	cfg := c.server.cfg
	if cfg.ForceAuthFailedMsg != "" {
		return "reject", cfg.ForceAuthFailedMsg
	}

	switch cfg.AuthMode {
	case mockAuthMutualTLS:
		return "allow", ""

	case mockAuthSAML:
		if !km2.AWSExtended {
			return "reject", "AUTH_FAILED,AWS SAML requires extended Key Method 2 framing"
		}
		expectedACS := fmt.Sprintf("ACS::%d", cfg.ExpectedSAMLPort)
		if km2.Username == "N/A" && km2.Password == expectedACS {
			c.server.mu.Lock()
			c.server.challengePinnedIP = c.ep.AddrPort
			c.server.mu.Unlock()
			b64User := base64.StdEncoding.EncodeToString([]byte("N/A"))
			return "challenge", fmt.Sprintf("AUTH_FAILED,CRV1:R:%s:%s:%s", cfg.SAMLStateID, b64User, cfg.SAMLRedirectURL)
		}
		c.server.mu.Lock()
		pinned := c.server.challengePinnedIP
		c.server.mu.Unlock()
		if pinned.IsValid() && c.ep.AddrPort != pinned {
			return "reject", fmt.Sprintf("AUTH_FAILED,SAML handshake #2 dialed %s instead of pinned %s", c.ep.AddrPort, pinned)
		}
		expectedCRV1 := fmt.Sprintf("CRV1::%s::%s", cfg.SAMLStateID, url.QueryEscape(cfg.ExpectedSAMLResponse))
		if km2.Username == "N/A" && km2.Password == expectedCRV1 {
			return "allow", ""
		}
		return "reject", "AUTH_FAILED,SAML assertion rejected"

	case mockAuthAD:
		if km2.Username == cfg.ExpectedUser && km2.Password == cfg.ExpectedPass {
			return "allow", ""
		}
		return "reject", "AUTH_FAILED,invalid username or password"

	case mockAuthADMFA:
		if km2.Username == cfg.ExpectedUser && km2.Password == cfg.ExpectedPass {
			c.server.mu.Lock()
			c.server.challengePinnedIP = c.ep.AddrPort
			c.server.mu.Unlock()
			b64User := base64.StdEncoding.EncodeToString([]byte(cfg.ExpectedUser))
			return "challenge", fmt.Sprintf("AUTH_FAILED,CRV1:R,E:%s:%s:%s", cfg.MFAStateID, b64User, cfg.MFAPrompt)
		}
		c.server.mu.Lock()
		pinned := c.server.challengePinnedIP
		c.server.mu.Unlock()
		if pinned.IsValid() && c.ep.AddrPort != pinned {
			return "reject", fmt.Sprintf("AUTH_FAILED,MFA handshake #2 dialed %s instead of pinned %s", c.ep.AddrPort, pinned)
		}
		expectedOTPPass := fmt.Sprintf("CRV1::%s::%s", cfg.MFAStateID, cfg.ExpectedOTP)
		if km2.Username == cfg.ExpectedUser && km2.Password == expectedOTPPass {
			return "allow", ""
		}
		return "reject", "AUTH_FAILED,invalid AD or MFA credentials"

	default:
		return "reject", "AUTH_FAILED,unknown auth mode"
	}
}

func (c *mockServerConn) deriveServerDataKey(keyID uint8, clientKS KeySourceClient, serverKS KeySourceServer, state tls.ConnectionState) (*DataChannelKey, error) {
	var (
		km  KeyMaterial
		err error
	)
	if c.server.cfg.KeyDerivation == "tls-ekm" {
		km, err = DeriveKeysEKM(state)
		if err != nil {
			return nil, err
		}
	} else {
		c.mu.Lock()
		clientSID := c.clientSID
		c.mu.Unlock()
		km = DeriveKeysPRF(clientKS, serverKS, clientSID, c.serverSID)
	}
	return NewDataChannelKey(keyID, c.server.cfg.Cipher, swapKeyMaterial(km), c.server.cfg.UsePeerID, c.server.cfg.PeerID)
}

func (c *mockServerConn) runSoftResetHandshake(newKeyID uint8, rc *mockServerReliable, serverInitiated bool) error {
	if serverInitiated {
		if err := rc.SendReset(OpcodeControlSoftResetV1); err != nil {
			return err
		}
		if _, err := rc.WaitReset(c.ctx); err != nil {
			return err
		}
	} else {
		if err := rc.SendReset(OpcodeControlSoftResetV1); err != nil {
			return err
		}
	}

	tlsConn := tls.Server(rc, c.server.tlsConfig())
	if err := tlsConn.HandshakeContext(c.ctx); err != nil {
		return fmt.Errorf("server soft reset tls handshake: %w", err)
	}

	tlsReader := bufio.NewReaderSize(tlsConn, 32*1024)
	clientKM2, err := readKeyMethod2Client(tlsReader, newKeyID)
	if err != nil {
		return fmt.Errorf("server soft reset read client km2: %w", err)
	}

	c.server.mu.Lock()
	c.server.receivedKM2 = append(c.server.receivedKM2, *clientKM2)
	c.server.mu.Unlock()

	if c.server.cfg.ExpectedAuthToken != "" && clientKM2.Password != c.server.cfg.ExpectedAuthToken {
		return fmt.Errorf("soft reset password %q != expected auth-token %q", clientKM2.Password, c.server.cfg.ExpectedAuthToken)
	}
	if c.server.cfg.ExpectedAuthTokenUser != "" && clientKM2.Username != c.server.cfg.ExpectedAuthTokenUser {
		return fmt.Errorf("soft reset username %q != expected auth-token-user %q", clientKM2.Username, c.server.cfg.ExpectedAuthTokenUser)
	}

	serverKS, err := newKeySourceServer(c.server.cfg.Cipher)
	if err != nil {
		return err
	}
	srvKM2Bytes, err := marshalKeyMethod2Server(serverKS)
	if err != nil {
		return err
	}

	// Derive and install the new data-channel key BEFORE sending server KM2, matching
	// real OpenVPN server ordering so packets encrypted under newKeyID are immediately decryptable.
	dcKey, err := c.deriveServerDataKey(newKeyID, clientKM2.KeySource, serverKS, tlsConn.ConnectionState())
	if err != nil {
		return err
	}

	c.mu.Lock()
	c.dataKeys[newKeyID&0x07] = dcKey
	c.activeTLSConn = tlsConn
	c.mu.Unlock()

	if _, err := c.writeTLS(tlsConn, srvKM2Bytes); err != nil {
		return err
	}

	c.server.wg.Add(1)
	go func() {
		defer c.server.wg.Done()
		c.postConnectControlReader(tlsReader)
	}()
	return nil
}

// InitiateSoftReset triggers a server-initiated P_CONTROL_SOFT_RESET_V1 key rotation on newKeyID.
func (c *mockServerConn) InitiateSoftReset(newKeyID uint8) error {
	keyID := newKeyID & 0x07
	c.mu.Lock()
	clientSID := c.clientSID
	rc := newMockServerReliable(keyID, c.serverSID, clientSID, c.ep.Proto.IsTCP(), c.enqueueWrite)
	c.controlChannels[keyID] = rc
	c.mu.Unlock()

	return c.runSoftResetHandshake(keyID, rc, true)
}

// SendControlMessage writes a NUL-terminated control message (e.g. "RESTART", "HALT") on the active TLS control channel.
func (c *mockServerConn) SendControlMessage(msg string) error {
	c.mu.Lock()
	tlsConn := c.activeTLSConn
	c.mu.Unlock()
	if tlsConn == nil {
		return errors.New("no active TLS control connection")
	}
	_, err := c.writeTLS(tlsConn, []byte(msg+"\x00"))
	return err
}

func (c *mockServerConn) writeTLS(tlsConn *tls.Conn, data []byte) (int, error) {
	c.tlsWriteMu.Lock()
	defer c.tlsWriteMu.Unlock()
	return tlsConn.Write(data)
}

func (c *mockServerConn) postConnectControlReader(r *bufio.Reader) {
	for {
		msg, err := readControlMessage(r)
		if err != nil {
			return
		}
		if msg == "EXIT" {
			c.close()
			return
		}
		// Duplicate PUSH_REQUEST retries after PUSH_REPLY are harmlessly ignored.
	}
}

// ============================================================================
// Test helpers: Resolver, AuthHandler, Config builder, IP packet builders
// ============================================================================

type mockDNSQuery struct {
	Network string
	Host    string
}

type mockResolver struct {
	mu      sync.Mutex
	ips     []netip.Addr
	idx     int
	queries []mockDNSQuery
}

func newMockResolver(ips ...string) *mockResolver {
	addrs := make([]netip.Addr, len(ips))
	for i, s := range ips {
		addrs[i] = netip.MustParseAddr(s)
	}
	return &mockResolver{ips: addrs}
}

func (r *mockResolver) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queries = append(r.queries, mockDNSQuery{Network: network, Host: host})
	if len(r.ips) == 0 {
		return nil, errors.New("no mock IPs configured")
	}
	// Rotate IP on every call so any accidental re-resolution would return a different IP.
	chosen := r.ips[r.idx%len(r.ips)]
	r.idx++
	return []netip.Addr{chosen}, nil
}

func (r *mockResolver) Queries() []mockDNSQuery {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]mockDNSQuery, len(r.queries))
	copy(out, r.queries)
	return out
}

type mockAuthHandler struct {
	mu             sync.Mutex
	samlResp       string
	samlErr        error
	samlChallenges []*Challenge

	initialCreds  Credentials
	mfaCreds      Credentials
	credErr       error
	credCalls     int
	mfaChallenges []*Challenge
}

func (h *mockAuthHandler) HandleSAML(_ context.Context, ch *Challenge) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.samlChallenges = append(h.samlChallenges, ch)
	if h.samlErr != nil {
		return "", h.samlErr
	}
	return h.samlResp, nil
}

func (h *mockAuthHandler) HandleCredentials(_ context.Context, ch *Challenge) (Credentials, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.credCalls++
	if h.credErr != nil {
		return Credentials{}, h.credErr
	}
	if ch == nil {
		return h.initialCreds, nil
	}
	h.mfaChallenges = append(h.mfaChallenges, ch)
	return h.mfaCreds, nil
}

func makeLargeSAMLResponse(size int) string {
	raw := make([]byte, (size*3)/4+16)
	for i := range raw {
		raw[i] = byte((i*37 + 11) & 0xFF)
	}
	encoded := base64.StdEncoding.EncodeToString(raw)
	// Ensure URL-escaped special characters (+, /, =) are present to exercise QueryEscape.
	encoded = "SAML+Assertion/Test==" + encoded
	if len(encoded) > size {
		encoded = encoded[:size]
	}
	return encoded
}

func makeTestIPv4UDP(payload []byte) []byte {
	totalLen := 20 + 8 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45 // IPv4, IHL=5
	pkt[2] = byte(totalLen >> 8)
	pkt[3] = byte(totalLen)
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP (untouched by ClampTCPMSS)
	copy(pkt[12:16], []byte{10, 100, 0, 2})
	copy(pkt[16:20], []byte{10, 0, 0, 10})
	// UDP header
	pkt[20] = 0x30
	pkt[21] = 0x39 // src port 12345
	pkt[22] = 0x14
	pkt[23] = 0xE9 // dst port 5353
	udpLen := 8 + len(payload)
	pkt[24] = byte(udpLen >> 8)
	pkt[25] = byte(udpLen)
	copy(pkt[28:], payload)
	return pkt
}

func makeTestIPv6UDP(payload []byte) []byte {
	udpLen := 8 + len(payload)
	pkt := make([]byte, 40+udpLen)
	pkt[0] = 0x60 // IPv6
	pkt[4] = byte(udpLen >> 8)
	pkt[5] = byte(udpLen)
	pkt[6] = 17 // Next Header = UDP
	pkt[7] = 64 // Hop Limit
	src := netip.MustParseAddr("fd00:10::2").As16()
	dst := netip.MustParseAddr("fd00:20::10").As16()
	copy(pkt[8:24], src[:])
	copy(pkt[24:40], dst[:])
	pkt[40] = 0x30
	pkt[41] = 0x39
	pkt[42] = 0x14
	pkt[43] = 0xE9
	pkt[44] = byte(udpLen >> 8)
	pkt[45] = byte(udpLen)
	copy(pkt[48:], payload)
	return pkt
}

func buildOVPNProfile(body string, caPEM, certPEM, keyPEM []byte) string {
	var b strings.Builder
	b.WriteString(body)
	b.WriteString("\n<ca>\n")
	b.Write(bytes.TrimSpace(caPEM))
	b.WriteString("\n</ca>\n")
	if len(certPEM) > 0 && len(keyPEM) > 0 {
		b.WriteString("<cert>\n")
		b.Write(bytes.TrimSpace(certPEM))
		b.WriteString("\n</cert>\n<key>\n")
		b.Write(bytes.TrimSpace(keyPEM))
		b.WriteString("\n</key>\n")
	}
	return b.String()
}

func assertEchoPacket(t *testing.T, client *Client, pkt []byte) {
	t.Helper()
	if err := client.SendIPPacket(pkt); err != nil {
		t.Fatalf("SendIPPacket failed: %v", err)
	}
	readCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := client.ReadIPPacket(readCtx)
	if err != nil {
		t.Fatalf("ReadIPPacket failed: %v", err)
	}
	if !bytes.Equal(got, pkt) {
		t.Fatalf("echoed packet mismatch: got %d bytes, want %d bytes", len(got), len(pkt))
	}
}

func assertPushEqual(t *testing.T, got *PushConfig, want expectedPush) {
	t.Helper()
	if got == nil {
		t.Fatal("PushConfig is nil")
	}
	if got.TunnelMode() != want.tunnelMode {
		t.Errorf("TunnelMode = %q, want %q", got.TunnelMode(), want.tunnelMode)
	}
	if want.topology != "" && got.Topology != want.topology {
		t.Errorf("Topology = %q, want %q", got.Topology, want.topology)
	}
	if want.ipv4Prefix != "" && got.IPv4Prefix.String() != want.ipv4Prefix {
		t.Errorf("IPv4Prefix = %q, want %q", got.IPv4Prefix, want.ipv4Prefix)
	}
	if want.ipv4Peer != "" && got.IPv4Peer.String() != want.ipv4Peer {
		t.Errorf("IPv4Peer = %q, want %q", got.IPv4Peer, want.ipv4Peer)
	}
	if want.ipv6Prefix != "" && got.IPv6Prefix.String() != want.ipv6Prefix {
		t.Errorf("IPv6Prefix = %q, want %q", got.IPv6Prefix, want.ipv6Prefix)
	}
	if want.ipv6Peer != "" && got.IPv6Peer.String() != want.ipv6Peer {
		t.Errorf("IPv6Peer = %q, want %q", got.IPv6Peer, want.ipv6Peer)
	}
	if want.routeGateway != "" && got.RouteGateway.String() != want.routeGateway {
		t.Errorf("RouteGateway = %q, want %q", got.RouteGateway, want.routeGateway)
	}
	if got.RedirectGatewayV4 != want.redirectV4 {
		t.Errorf("RedirectGatewayV4 = %v, want %v", got.RedirectGatewayV4, want.redirectV4)
	}
	if got.RedirectGatewayV6 != want.redirectV6 {
		t.Errorf("RedirectGatewayV6 = %v, want %v", got.RedirectGatewayV6, want.redirectV6)
	}
	if len(got.RoutesV4) != len(want.routesV4) {
		t.Errorf("RoutesV4 = %v, want %v", got.RoutesV4, want.routesV4)
	} else {
		for i, w := range want.routesV4 {
			if got.RoutesV4[i].Prefix.String() != w {
				t.Errorf("RoutesV4[%d].Prefix = %q, want %q", i, got.RoutesV4[i].Prefix, w)
			}
		}
	}
	if len(got.RoutesV6) != len(want.routesV6) {
		t.Errorf("RoutesV6 = %v, want %v", got.RoutesV6, want.routesV6)
	} else {
		for i, w := range want.routesV6 {
			if got.RoutesV6[i].Prefix.String() != w {
				t.Errorf("RoutesV6[%d].Prefix = %q, want %q", i, got.RoutesV6[i].Prefix, w)
			}
		}
	}
	if len(got.DNSServers) != len(want.dnsServers) {
		t.Errorf("DNSServers = %v, want %v", got.DNSServers, want.dnsServers)
	} else {
		for i, w := range want.dnsServers {
			if got.DNSServers[i].String() != w {
				t.Errorf("DNSServers[%d] = %q, want %q", i, got.DNSServers[i], w)
			}
		}
	}
	if len(got.DNSDomains) != len(want.dnsDomains) {
		t.Errorf("DNSDomains = %v, want %v", got.DNSDomains, want.dnsDomains)
	} else {
		for i, w := range want.dnsDomains {
			if got.DNSDomains[i] != w {
				t.Errorf("DNSDomains[%d] = %q, want %q", i, got.DNSDomains[i], w)
			}
		}
	}
	if len(got.Banners) != len(want.banners) {
		t.Errorf("Banners = %v, want %v", got.Banners, want.banners)
	} else {
		for i, w := range want.banners {
			if got.Banners[i] != w {
				t.Errorf("Banners[%d] = %q, want %q", i, got.Banners[i], w)
			}
		}
	}
	if got.HasPeerID != want.hasPeerID {
		t.Errorf("HasPeerID = %v, want %v", got.HasPeerID, want.hasPeerID)
	}
	if want.hasPeerID && got.PeerID != want.peerID {
		t.Errorf("PeerID = %d, want %d", got.PeerID, want.peerID)
	}
	if want.cipher != "" && got.Cipher != want.cipher {
		t.Errorf("Cipher = %q, want %q", got.Cipher, want.cipher)
	}
	if got.KeyDerivation != want.keyDerivation {
		t.Errorf("KeyDerivation = %q, want %q", got.KeyDerivation, want.keyDerivation)
	}
}

type expectedPush struct {
	tunnelMode    string
	topology      string
	ipv4Prefix    string
	ipv4Peer      string
	ipv6Prefix    string
	ipv6Peer      string
	routeGateway  string
	redirectV4    bool
	redirectV6    bool
	routesV4      []string
	routesV6      []string
	dnsServers    []string
	dnsDomains    []string
	banners       []string
	hasPeerID     bool
	peerID        uint32
	cipher        string
	keyDerivation string
}

// ============================================================================
// 1. TestClientMatrix_AllAWSConfigurations
// ============================================================================

func TestClientMatrix_AllAWSConfigurations(t *testing.T) {
	largeSAML := makeLargeSAMLResponse(12 * 1024)
	if len(largeSAML) != 12*1024 {
		t.Fatalf("unexpected SAML payload size: %d", len(largeSAML))
	}

	type matrixCase struct {
		name               string
		pkiOpts            mockPKIOptions
		encryptedKeyPass   string
		profileBody        string
		includeClientCert  bool
		creds              Credentials
		authHandler        func() *mockAuthHandler
		resolverIPs        []string
		expectDNSNetwork   string
		expectRandomHostOf string
		expectAuthMode     AuthMode
		expectDialCount    int
		expectProto        Proto
		expectDataOpcode   uint8
		expectClientCert   bool
		serverCfg          func(pki *mockPKI) mockServerConfig
		wantPush           expectedPush
		testPackets        [][]byte
		extraCheck         func(t *testing.T, client *Client, srv *mockAWSServer, ah *mockAuthHandler, banners []string)
	}

	cases := []matrixCase{
		{
			name: "SAML_UDP_AES256GCM_DataV2_SplitTunnel_12KiB_RandomHost_Pinning_VerifyName",
			pkiOpts: mockPKIOptions{
				ServerSubject: pkix.Name{
					CommonName: "cvpn-endpoint-0123456789abcdef0.prod.clientvpn.us-east-1.amazonaws.com",
				},
			},
			profileBody: `
client
dev tun
proto udp
remote cvpn-endpoint-0123456789abcdef0.prod.clientvpn.us-east-1.amazonaws.com 443
remote-random-hostname
resolv-retry infinite
nobind
remote-cert-tls server
verify-x509-name cvpn-endpoint-0123456789abcdef0.prod.clientvpn.us-east-1.amazonaws.com name
cipher AES-256-GCM
auth-federate
auth-nocache
`,
			authHandler: func() *mockAuthHandler {
				return &mockAuthHandler{samlResp: largeSAML}
			},
			resolverIPs:        []string{"198.51.100.10", "198.51.100.11"},
			expectDNSNetwork:   "ip",
			expectRandomHostOf: "cvpn-endpoint-0123456789abcdef0.prod.clientvpn.us-east-1.amazonaws.com",
			expectAuthMode:     AuthModeSAML,
			expectDialCount:    2,
			expectProto:        ProtoUDP,
			expectDataOpcode:   OpcodeDataV2,
			serverCfg: func(pki *mockPKI) mockServerConfig {
				return mockServerConfig{
					PKI:                  pki,
					AuthMode:             mockAuthSAML,
					ExpectedSAMLPort:     35001,
					SAMLStateID:          "SID-UDP-SAML",
					SAMLRedirectURL:      "https://idp.example.com/saml?req=123",
					ExpectedSAMLResponse: largeSAML,
					Cipher:               "AES-256-GCM",
					UsePeerID:            true,
					PeerID:               7,
					PushReplies: []string{
						"PUSH_REPLY,topology subnet,ifconfig 10.100.0.2 255.255.255.0,route-gateway 10.100.0.1,route 10.0.0.0 255.255.0.0,route 172.16.0.0 255.240.0.0,dhcp-option DNS 10.0.0.2,dhcp-option DOMAIN corp.internal,peer-id 7,cipher AES-256-GCM,ping 10,ping-restart 60",
					},
				}
			},
			wantPush: expectedPush{
				tunnelMode:   "split",
				topology:     "subnet",
				ipv4Prefix:   "10.100.0.2/24",
				routeGateway: "10.100.0.1",
				routesV4:     []string{"10.0.0.0/16", "172.16.0.0/12"},
				dnsServers:   []string{"10.0.0.2"},
				dnsDomains:   []string{"corp.internal"},
				hasPeerID:    true,
				peerID:       7,
				cipher:       "AES-256-GCM",
			},
			testPackets: [][]byte{
				makeTestIPv4UDP([]byte("hello-saml-udp-1")),
				makeTestIPv4UDP([]byte("hello-saml-udp-2")),
			},
			extraCheck: func(t *testing.T, _ *Client, srv *mockAWSServer, ah *mockAuthHandler, _ []string) {
				if len(ah.samlChallenges) != 1 {
					t.Fatalf("expected 1 SAML challenge, got %d", len(ah.samlChallenges))
				}
				if ah.samlChallenges[0].Text != "https://idp.example.com/saml?req=123" {
					t.Errorf("unexpected SAML redirect URL: %q", ah.samlChallenges[0].Text)
				}
				km2s := srv.ReceivedKM2()
				if len(km2s) != 2 {
					t.Fatalf("expected 2 KM2 exchanges, got %d", len(km2s))
				}
				if km2s[0].Username != "N/A" || km2s[0].Password != "ACS::35001" {
					t.Errorf("handshake #1 creds = (%q, %q), want (N/A, ACS::35001)", km2s[0].Username, km2s[0].Password)
				}
				wantPass := "CRV1::SID-UDP-SAML::" + url.QueryEscape(largeSAML)
				if km2s[1].Username != "N/A" || km2s[1].Password != wantPass {
					t.Errorf("handshake #2 SAML credential mismatch (len got=%d want=%d)", len(km2s[1].Password), len(wantPass))
				}
			},
		},
		{
			name: "SAML_TCP_FullTunnel_2DNS_Banner",
			pkiOpts: mockPKIOptions{
				ServerSubject: pkix.Name{
					CommonName: "cvpn-endpoint-tcp.prod.clientvpn.eu-west-1.amazonaws.com",
				},
			},
			profileBody: `
client
dev tun
proto tcp-client
remote cvpn-endpoint-tcp.prod.clientvpn.eu-west-1.amazonaws.com 443
remote-random-hostname
remote-cert-tls server
verify-x509-name cvpn-endpoint-tcp.prod.clientvpn.eu-west-1.amazonaws.com name
data-ciphers AES-256-GCM:AES-128-GCM
auth-federate
`,
			authHandler: func() *mockAuthHandler {
				return &mockAuthHandler{samlResp: "PHNhbWxwOlJlc3BvbnNlPnRjcC10ZXN0K2Fzc2VydGlvbi9vazo9PTwvc2FtbHA6UmVzcG9uc2U+"}
			},
			resolverIPs:        []string{"198.51.100.20", "198.51.100.21"},
			expectDNSNetwork:   "ip",
			expectRandomHostOf: "cvpn-endpoint-tcp.prod.clientvpn.eu-west-1.amazonaws.com",
			expectAuthMode:     AuthModeSAML,
			expectDialCount:    2,
			expectProto:        ProtoTCP,
			expectDataOpcode:   OpcodeDataV2,
			serverCfg: func(pki *mockPKI) mockServerConfig {
				return mockServerConfig{
					PKI:                  pki,
					AuthMode:             mockAuthSAML,
					ExpectedSAMLPort:     35001,
					SAMLStateID:          "SID-TCP-SAML",
					SAMLRedirectURL:      "https://idp.example.com/saml?req=123",
					ExpectedSAMLResponse: "PHNhbWxwOlJlc3BvbnNlPnRjcC10ZXN0K2Fzc2VydGlvbi9vazo9PTwvc2FtbHA6UmVzcG9uc2U+",
					Cipher:               "AES-256-GCM",
					UsePeerID:            true,
					PeerID:               12,
					PushReplies: []string{
						`PUSH_REPLY,topology subnet,ifconfig 10.200.1.5 255.255.255.0,route-gateway 10.200.1.1,redirect-gateway def1,dhcp-option DNS 10.200.0.2,dhcp-option DNS 10.200.0.3,dhcp-option DOMAIN-SEARCH eu.corp.internal,peer-id 12,cipher AES-256-GCM,echo msg "Authorized AWS VPN Access Only"`,
					},
				}
			},
			wantPush: expectedPush{
				tunnelMode:   "full",
				topology:     "subnet",
				ipv4Prefix:   "10.200.1.5/24",
				routeGateway: "10.200.1.1",
				redirectV4:   true,
				dnsServers:   []string{"10.200.0.2", "10.200.0.3"},
				dnsDomains:   []string{"eu.corp.internal"},
				banners:      []string{"Authorized AWS VPN Access Only"},
				hasPeerID:    true,
				peerID:       12,
				cipher:       "AES-256-GCM",
			},
			testPackets: [][]byte{
				makeTestIPv4UDP([]byte("hello-saml-tcp-pipe-1")),
				makeTestIPv4UDP([]byte("hello-saml-tcp-pipe-2")),
			},
			extraCheck: func(t *testing.T, _ *Client, _ *mockAWSServer, _ *mockAuthHandler, banners []string) {
				if len(banners) != 1 || banners[0] != "Authorized AWS VPN Access Only" {
					t.Errorf("OnBanner received %v, want [Authorized AWS VPN Access Only]", banners)
				}
			},
		},
		{
			name: "MutualTLS_Only_AES128GCM_Net30_VerifyNamePrefix",
			pkiOpts: mockPKIOptions{
				ServerSubject: pkix.Name{
					CommonName: "cvpn-endpoint-mtls.prod.clientvpn.us-west-2.amazonaws.com",
				},
			},
			includeClientCert: true,
			profileBody: `
client
dev tun
proto udp
remote cvpn-endpoint-mtls.prod.clientvpn.us-west-2.amazonaws.com 443
remote-cert-tls server
verify-x509-name cvpn-endpoint-mtls. name-prefix
data-ciphers AES-256-GCM:AES-128-GCM
`,
			resolverIPs:      []string{"198.51.100.30"},
			expectDNSNetwork: "ip",
			expectAuthMode:   AuthModeMutualTLS,
			expectDialCount:  1,
			expectProto:      ProtoUDP,
			expectDataOpcode: OpcodeDataV2,
			expectClientCert: true,
			serverCfg: func(pki *mockPKI) mockServerConfig {
				return mockServerConfig{
					PKI:               pki,
					RequireClientCert: true,
					AuthMode:          mockAuthMutualTLS,
					Cipher:            "AES-128-GCM",
					UsePeerID:         true,
					PeerID:            3,
					PushReplies: []string{
						"PUSH_REPLY,topology net30,ifconfig 10.10.0.6 10.10.0.5,route 10.20.0.0 255.255.0.0,dhcp-option DNS 10.20.0.2,peer-id 3,cipher AES-128-GCM",
					},
				}
			},
			wantPush: expectedPush{
				tunnelMode: "split",
				topology:   "net30",
				ipv4Prefix: "10.10.0.6/32",
				ipv4Peer:   "10.10.0.5",
				routesV4:   []string{"10.20.0.0/16"},
				dnsServers: []string{"10.20.0.2"},
				hasPeerID:  true,
				peerID:     3,
				cipher:     "AES-128-GCM",
			},
			testPackets: [][]byte{
				makeTestIPv4UDP([]byte("hello-mtls-aes128-net30")),
			},
		},
		{
			name: "MutualTLS_EncryptedPrivateKey",
			pkiOpts: mockPKIOptions{
				ServerSubject: pkix.Name{
					CommonName: "cvpn-endpoint-enc.prod.clientvpn.us-east-1.amazonaws.com",
				},
			},
			includeClientCert: true,
			encryptedKeyPass:  "s3cr3t-key-passphrase!",
			creds:             Credentials{KeyPassphrase: "s3cr3t-key-passphrase!"},
			profileBody: `
client
dev tun
proto udp
remote 198.51.100.40 443
remote-cert-tls server
verify-x509-name cvpn-endpoint-enc.prod.clientvpn.us-east-1.amazonaws.com name
`,
			expectAuthMode:   AuthModeMutualTLS,
			expectDialCount:  1,
			expectProto:      ProtoUDP,
			expectDataOpcode: OpcodeDataV2,
			expectClientCert: true,
			serverCfg: func(pki *mockPKI) mockServerConfig {
				return mockServerConfig{
					PKI:               pki,
					RequireClientCert: true,
					AuthMode:          mockAuthMutualTLS,
					Cipher:            "AES-256-GCM",
					UsePeerID:         true,
					PeerID:            4,
					PushReplies: []string{
						"PUSH_REPLY,topology subnet,ifconfig 10.40.0.2 255.255.255.0,route-gateway 10.40.0.1,route 10.40.0.0 255.255.0.0,dhcp-option DNS 10.40.0.2,peer-id 4,cipher AES-256-GCM",
					},
				}
			},
			wantPush: expectedPush{
				tunnelMode:   "split",
				topology:     "subnet",
				ipv4Prefix:   "10.40.0.2/24",
				routeGateway: "10.40.0.1",
				routesV4:     []string{"10.40.0.0/16"},
				dnsServers:   []string{"10.40.0.2"},
				hasPeerID:    true,
				peerID:       4,
				cipher:       "AES-256-GCM",
			},
			testPackets: [][]byte{
				makeTestIPv4UDP([]byte("hello-mtls-encrypted-key")),
			},
		},
		{
			name: "ActiveDirectory_ChaCha20Poly1305_TLSEKM_DataV1",
			pkiOpts: mockPKIOptions{
				ServerSubject: pkix.Name{
					CommonName: "cvpn-endpoint-ad.prod.clientvpn.us-east-1.amazonaws.com",
				},
			},
			creds: Credentials{Username: "jdoe@corp.local", Password: "AdPassword#2026"},
			profileBody: `
client
dev tun
proto udp
remote 198.51.100.50 443
remote-cert-tls server
auth-user-pass
data-ciphers CHACHA20-POLY1305:AES-256-GCM
`,
			expectAuthMode:   AuthModeUserPass,
			expectDialCount:  1,
			expectProto:      ProtoUDP,
			expectDataOpcode: OpcodeDataV1, // No peer-id pushed -> P_DATA_V1.
			serverCfg: func(pki *mockPKI) mockServerConfig {
				return mockServerConfig{
					PKI:           pki,
					AuthMode:      mockAuthAD,
					ExpectedUser:  "jdoe@corp.local",
					ExpectedPass:  "AdPassword#2026",
					Cipher:        "CHACHA20-POLY1305",
					KeyDerivation: "tls-ekm",
					UsePeerID:     false,
					PushReplies: []string{
						"PUSH_REPLY,topology subnet,ifconfig 10.50.0.10 255.255.255.0,route-gateway 10.50.0.1,route 10.50.0.0 255.255.0.0,dhcp-option DNS 10.50.0.2,cipher CHACHA20-POLY1305,key-derivation tls-ekm",
					},
				}
			},
			wantPush: expectedPush{
				tunnelMode:    "split",
				topology:      "subnet",
				ipv4Prefix:    "10.50.0.10/24",
				routeGateway:  "10.50.0.1",
				routesV4:      []string{"10.50.0.0/16"},
				dnsServers:    []string{"10.50.0.2"},
				hasPeerID:     false,
				cipher:        "CHACHA20-POLY1305",
				keyDerivation: "tls-ekm",
			},
			testPackets: [][]byte{
				makeTestIPv4UDP([]byte("hello-chacha20-ekm-datav1-1")),
				makeTestIPv4UDP([]byte("hello-chacha20-ekm-datav1-2")),
			},
		},
		{
			name: "ActiveDirectory_RADIUS_MFA_CRV1_VerifySubject",
			pkiOpts: mockPKIOptions{
				ServerSubject: pkix.Name{
					Country:      []string{"US"},
					Organization: []string{"Acme Corp"},
					CommonName:   "cvpn-endpoint-admfa.prod.clientvpn.us-east-1.amazonaws.com",
				},
			},
			profileBody: `
client
dev tun
proto udp
remote cvpn-endpoint-admfa.prod.clientvpn.us-east-1.amazonaws.com 443
remote-cert-tls server
verify-x509-name "C=US, O=Acme Corp, CN=cvpn-endpoint-admfa.prod.clientvpn.us-east-1.amazonaws.com" subject
auth-user-pass
`,
			authHandler: func() *mockAuthHandler {
				return &mockAuthHandler{
					initialCreds: Credentials{Username: "alice@corp.local", Password: "InitialADPassword!"},
					// Leave Username empty in MFA response to verify client inherits challenge.Username.
					mfaCreds: Credentials{Password: "482910"},
				}
			},
			resolverIPs:      []string{"198.51.100.60", "198.51.100.61"},
			expectDNSNetwork: "ip",
			expectAuthMode:   AuthModeUserPass,
			expectDialCount:  2,
			expectProto:      ProtoUDP,
			expectDataOpcode: OpcodeDataV2,
			serverCfg: func(pki *mockPKI) mockServerConfig {
				return mockServerConfig{
					PKI:          pki,
					AuthMode:     mockAuthADMFA,
					ExpectedUser: "alice@corp.local",
					ExpectedPass: "InitialADPassword!",
					MFAStateID:   "SID-MFA-999",
					MFAPrompt:    "Enter MFA code",
					ExpectedOTP:  "482910",
					Cipher:       "AES-256-GCM",
					UsePeerID:    true,
					PeerID:       21,
					PushReplies: []string{
						"PUSH_REPLY,topology subnet,ifconfig 10.60.0.8 255.255.255.0,route-gateway 10.60.0.1,route 10.60.0.0 255.255.0.0,dhcp-option DNS 10.60.0.2,peer-id 21,cipher AES-256-GCM",
					},
				}
			},
			wantPush: expectedPush{
				tunnelMode:   "split",
				topology:     "subnet",
				ipv4Prefix:   "10.60.0.8/24",
				routeGateway: "10.60.0.1",
				routesV4:     []string{"10.60.0.0/16"},
				dnsServers:   []string{"10.60.0.2"},
				hasPeerID:    true,
				peerID:       21,
				cipher:       "AES-256-GCM",
			},
			testPackets: [][]byte{
				makeTestIPv4UDP([]byte("hello-ad-radius-mfa")),
			},
			extraCheck: func(t *testing.T, _ *Client, srv *mockAWSServer, ah *mockAuthHandler, _ []string) {
				if ah.credCalls != 2 {
					t.Errorf("expected 2 HandleCredentials calls, got %d", ah.credCalls)
				}
				if len(ah.mfaChallenges) != 1 {
					t.Fatalf("expected 1 MFA challenge, got %d", len(ah.mfaChallenges))
				}
				ch := ah.mfaChallenges[0]
				if ch.IsSAML() || !ch.Echo || !ch.Response || ch.StateID != "SID-MFA-999" || ch.Username != "alice@corp.local" || ch.Text != "Enter MFA code" {
					t.Errorf("unexpected MFA challenge: %+v", ch)
				}
				km2s := srv.ReceivedKM2()
				if len(km2s) != 2 {
					t.Fatalf("expected 2 KM2 exchanges, got %d", len(km2s))
				}
				if km2s[1].Username != "alice@corp.local" || km2s[1].Password != "CRV1::SID-MFA-999::482910" {
					t.Errorf("handshake #2 MFA creds = (%q, %q)", km2s[1].Username, km2s[1].Password)
				}
			},
		},
		{
			name: "Combined_MutualTLS_SAML_MultiPartPushContinuation",
			pkiOpts: mockPKIOptions{
				ServerSubject: pkix.Name{
					CommonName: "cvpn-endpoint-mtls-saml.prod.clientvpn.us-east-1.amazonaws.com",
				},
			},
			includeClientCert: true,
			profileBody: `
client
dev tun
proto udp
remote cvpn-endpoint-mtls-saml.prod.clientvpn.us-east-1.amazonaws.com 443
remote-cert-tls server
verify-x509-name cvpn-endpoint-mtls-saml.prod.clientvpn.us-east-1.amazonaws.com name
auth-federate
`,
			authHandler: func() *mockAuthHandler {
				return &mockAuthHandler{samlResp: "mTLS+SAML/Combined==Assertion"}
			},
			resolverIPs:      []string{"198.51.100.70", "198.51.100.71"},
			expectDNSNetwork: "ip",
			expectAuthMode:   AuthModeMutualSAML,
			expectDialCount:  2,
			expectProto:      ProtoUDP,
			expectDataOpcode: OpcodeDataV2,
			expectClientCert: true,
			serverCfg: func(pki *mockPKI) mockServerConfig {
				return mockServerConfig{
					PKI:                  pki,
					RequireClientCert:    true,
					AuthMode:             mockAuthSAML,
					ExpectedSAMLPort:     35001,
					SAMLStateID:          "SID-MTLS-SAML",
					SAMLRedirectURL:      "https://idp.example.com/saml?req=123",
					ExpectedSAMLResponse: "mTLS+SAML/Combined==Assertion",
					Cipher:               "AES-256-GCM",
					UsePeerID:            true,
					PeerID:               99,
					PushReplies: []string{
						"PUSH_REPLY,topology subnet,ifconfig 10.70.0.4 255.255.255.0,route-gateway 10.70.0.1,route 10.71.0.0 255.255.0.0,push-continuation 2",
						`PUSH_REPLY,route 10.72.0.0 255.255.0.0,dhcp-option DNS 10.70.0.2,dhcp-option DOMAIN mfa.internal,peer-id 99,cipher AES-256-GCM,echo msg "Welcome mTLS+SAML",push-continuation 1`,
					},
				}
			},
			wantPush: expectedPush{
				tunnelMode:   "split",
				topology:     "subnet",
				ipv4Prefix:   "10.70.0.4/24",
				routeGateway: "10.70.0.1",
				routesV4:     []string{"10.71.0.0/16", "10.72.0.0/16"},
				dnsServers:   []string{"10.70.0.2"},
				dnsDomains:   []string{"mfa.internal"},
				banners:      []string{"Welcome mTLS+SAML"},
				hasPeerID:    true,
				peerID:       99,
				cipher:       "AES-256-GCM",
			},
			testPackets: [][]byte{
				makeTestIPv4UDP([]byte("hello-mtls-saml-continuation")),
			},
		},
		{
			name: "Combined_MutualTLS_AD_ZeroDNS_NoVerifyX509",
			pkiOpts: mockPKIOptions{
				ServerSubject: pkix.Name{
					CommonName: "arbitrary-server-cn.internal",
				},
			},
			includeClientCert: true,
			creds:             Credentials{Username: "bob@corp.local", Password: "BobPassword99!"},
			profileBody: `
client
dev tun
proto udp
remote 198.51.100.80 443
remote-cert-tls server
auth-user-pass
`,
			expectAuthMode:   AuthModeMutualUser,
			expectDialCount:  1,
			expectProto:      ProtoUDP,
			expectDataOpcode: OpcodeDataV2,
			expectClientCert: true,
			serverCfg: func(pki *mockPKI) mockServerConfig {
				return mockServerConfig{
					PKI:               pki,
					RequireClientCert: true,
					AuthMode:          mockAuthAD,
					ExpectedUser:      "bob@corp.local",
					ExpectedPass:      "BobPassword99!",
					Cipher:            "AES-256-GCM",
					UsePeerID:         true,
					PeerID:            88,
					PushReplies: []string{
						"PUSH_REPLY,topology subnet,ifconfig 10.90.0.5 255.255.255.0,route-gateway 10.90.0.1,route 10.90.0.0 255.255.0.0,peer-id 88,cipher AES-256-GCM",
					},
				}
			},
			wantPush: expectedPush{
				tunnelMode:   "split",
				topology:     "subnet",
				ipv4Prefix:   "10.90.0.5/24",
				routeGateway: "10.90.0.1",
				routesV4:     []string{"10.90.0.0/16"},
				dnsServers:   nil, // 0 DNS servers.
				hasPeerID:    true,
				peerID:       88,
				cipher:       "AES-256-GCM",
			},
			testPackets: [][]byte{
				makeTestIPv4UDP([]byte("hello-mtls-ad-zero-dns")),
			},
			extraCheck: func(t *testing.T, client *Client, _ *mockAWSServer, _ *mockAuthHandler, _ []string) {
				if client.cfg.VerifyX509 != nil {
					t.Errorf("expected VerifyX509 to be nil, got %+v", client.cfg.VerifyX509)
				}
			},
		},
		{
			name: "DualStack_IPv4_IPv6_UDP6_RedirectIPv6_DNS6",
			pkiOpts: mockPKIOptions{
				ServerSubject: pkix.Name{
					CommonName: "cvpn-endpoint-v6.prod.clientvpn.us-east-1.amazonaws.com",
				},
			},
			profileBody: `
client
dev tun
proto udp6
remote cvpn-endpoint-v6.prod.clientvpn.us-east-1.amazonaws.com 443
remote-random-hostname
remote-cert-tls server
verify-x509-name cvpn-endpoint-v6.prod.clientvpn.us-east-1.amazonaws.com name
auth-federate
`,
			authHandler: func() *mockAuthHandler {
				return &mockAuthHandler{samlResp: "dual-stack-ipv6-saml-assertion=="}
			},
			resolverIPs:        []string{"2001:db8:4157::1", "2001:db8:4157::2"},
			expectDNSNetwork:   "ip6",
			expectRandomHostOf: "cvpn-endpoint-v6.prod.clientvpn.us-east-1.amazonaws.com",
			expectAuthMode:     AuthModeSAML,
			expectDialCount:    2,
			expectProto:        ProtoUDP6,
			expectDataOpcode:   OpcodeDataV2,
			serverCfg: func(pki *mockPKI) mockServerConfig {
				return mockServerConfig{
					PKI:                  pki,
					AuthMode:             mockAuthSAML,
					ExpectedSAMLPort:     35001,
					SAMLStateID:          "SID-DUALSTACK",
					SAMLRedirectURL:      "https://idp.example.com/saml?req=123",
					ExpectedSAMLResponse: "dual-stack-ipv6-saml-assertion==",
					Cipher:               "AES-256-GCM",
					UsePeerID:            true,
					PeerID:               55,
					PushReplies: []string{
						"PUSH_REPLY,topology subnet,ifconfig 10.80.0.2 255.255.255.0,route-gateway 10.80.0.1,ifconfig-ipv6 fd00:10::2/64 fd00:10::1,route 10.80.0.0 255.255.0.0,route-ipv6 fd00:20::/48 fd00:10::1 100,redirect-gateway ipv6,dhcp-option DNS 10.80.0.2,dhcp-option DNS6 fd00:10::53,peer-id 55,cipher AES-256-GCM",
					},
				}
			},
			wantPush: expectedPush{
				tunnelMode:   "full",
				topology:     "subnet",
				ipv4Prefix:   "10.80.0.2/24",
				routeGateway: "10.80.0.1",
				ipv6Prefix:   "fd00:10::2/64",
				ipv6Peer:     "fd00:10::1",
				redirectV4:   true,
				redirectV6:   true,
				routesV4:     []string{"10.80.0.0/16"},
				routesV6:     []string{"fd00:20::/48"},
				dnsServers:   []string{"10.80.0.2", "fd00:10::53"},
				hasPeerID:    true,
				peerID:       55,
				cipher:       "AES-256-GCM",
			},
			testPackets: [][]byte{
				makeTestIPv4UDP([]byte("dual-stack-ipv4-payload")),
				makeTestIPv6UDP([]byte("dual-stack-ipv6-payload")),
			},
			extraCheck: func(t *testing.T, client *Client, _ *mockAWSServer, _ *mockAuthHandler, _ []string) {
				if !client.Endpoint().AddrPort.Addr().Is6() {
					t.Errorf("expected IPv6 endpoint, got %v", client.Endpoint().AddrPort)
				}
				pc := client.PushConfig()
				if len(pc.RoutesV6) != 1 || pc.RoutesV6[0].Gateway.String() != "fd00:10::1" || pc.RoutesV6[0].Metric != 100 {
					t.Errorf("unexpected IPv6 route details: %+v", pc.RoutesV6)
				}
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			pki := newMockPKI(t, tc.pkiOpts)

			var certPEM, keyPEM []byte
			if tc.includeClientCert {
				certPEM = pki.clientCertPEM
				if tc.encryptedKeyPass != "" {
					keyPEM = pki.encryptedClientKeyPEM(t, tc.encryptedKeyPass)
				} else {
					keyPEM = pki.clientKeyPEM
				}
			}

			rawOVPN := buildOVPNProfile(tc.profileBody, pki.caPEM, certPEM, keyPEM)
			cfg, err := ParseConfig(rawOVPN)
			if err != nil {
				t.Fatalf("ParseConfig failed: %v", err)
			}
			if cfg.EffectiveAuthMode() != tc.expectAuthMode {
				t.Fatalf("EffectiveAuthMode = %q, want %q", cfg.EffectiveAuthMode(), tc.expectAuthMode)
			}

			srv := newMockAWSServer(t, tc.serverCfg(pki))

			// If testing an encrypted private key, first verify that missing/wrong passphrases fail cleanly.
			if tc.encryptedKeyPass != "" {
				noPassClient, err := NewClient(ClientOptions{
					Config:        cfg,
					Dialer:        srv.Dial,
					HandshakeWait: 5 * time.Second,
				})
				if err != nil {
					t.Fatalf("NewClient(no-pass) failed: %v", err)
				}
				if _, err := noPassClient.Connect(context.Background()); !errors.Is(err, ErrKeyPassphraseRequired) {
					t.Fatalf("Connect without passphrase: err = %v, want ErrKeyPassphraseRequired", err)
				}

				badPassClient, err := NewClient(ClientOptions{
					Config:        cfg,
					Credentials:   Credentials{KeyPassphrase: "wrong-passphrase"},
					Dialer:        srv.Dial,
					HandshakeWait: 5 * time.Second,
				})
				if err != nil {
					t.Fatalf("NewClient(bad-pass) failed: %v", err)
				}
				if _, err := badPassClient.Connect(context.Background()); err == nil {
					t.Fatal("Connect with wrong passphrase unexpectedly succeeded")
				}
			}

			var resolver *mockResolver
			if len(tc.resolverIPs) > 0 {
				resolver = newMockResolver(tc.resolverIPs...)
			}
			var ah *mockAuthHandler
			if tc.authHandler != nil {
				ah = tc.authHandler()
			}

			var bannersMu sync.Mutex
			var banners []string

			client, err := NewClient(ClientOptions{
				Config:        cfg,
				Credentials:   tc.creds,
				AuthHandler:   ah,
				Resolver:      resolver,
				Dialer:        srv.Dial,
				HandshakeWait: 10 * time.Second,
				OnBanner: func(msg string) {
					bannersMu.Lock()
					banners = append(banners, msg)
					bannersMu.Unlock()
				},
			})
			if err != nil {
				t.Fatalf("NewClient failed: %v", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			pushCfg, err := client.Connect(ctx)
			if err != nil {
				t.Fatalf("Connect failed: %v", err)
			}
			defer func() {
				if err := client.Close(); err != nil {
					t.Errorf("Close failed: %v", err)
				}
				select {
				case <-client.Done():
				case <-time.After(3 * time.Second):
					t.Errorf("timed out waiting for client.Done() after Close()")
				}
			}()

			// Verify PushConfig fields.
			assertPushEqual(t, pushCfg, tc.wantPush)
			if client.PushConfig() != pushCfg {
				t.Error("client.PushConfig() does not match Connect() return value")
			}

			// Verify DNS resolution, remote-random-hostname, and IP pinning across handshakes.
			if resolver != nil {
				queries := resolver.Queries()
				if len(queries) != 1 {
					t.Fatalf("DNS resolver called %d times, want 1 (must pin resolved IP)", len(queries))
				}
				if tc.expectDNSNetwork != "" && queries[0].Network != tc.expectDNSNetwork {
					t.Errorf("DNS query network = %q, want %q", queries[0].Network, tc.expectDNSNetwork)
				}
				if tc.expectRandomHostOf != "" {
					suffix := "." + tc.expectRandomHostOf
					if !strings.HasSuffix(queries[0].Host, suffix) {
						t.Errorf("DNS query host %q missing random prefix for %q", queries[0].Host, tc.expectRandomHostOf)
					} else {
						prefix := strings.TrimSuffix(queries[0].Host, suffix)
						if len(prefix) != 24 {
							t.Errorf("random hostname prefix %q len = %d, want 24 hex chars", prefix, len(prefix))
						} else if _, err := hex.DecodeString(prefix); err != nil {
							t.Errorf("random hostname prefix %q is not valid hex: %v", prefix, err)
						}
					}
				}
			}

			dialed := srv.DialedEndpoints()
			if len(dialed) != tc.expectDialCount {
				t.Fatalf("dial count = %d, want %d", len(dialed), tc.expectDialCount)
			}
			for i, ep := range dialed {
				if ep.Proto != tc.expectProto {
					t.Errorf("dial[%d].Proto = %q, want %q", i, ep.Proto, tc.expectProto)
				}
				if ep.AddrPort != client.Endpoint().AddrPort {
					t.Errorf("dial[%d].AddrPort = %v, want pinned %v", i, ep.AddrPort, client.Endpoint().AddrPort)
				}
			}

			if tc.expectClientCert && !srv.SawClientCert() {
				t.Error("server did not observe client TLS certificate in mutual TLS profile")
			}

			// Bidirectional encrypted data-channel packet echo + Stats() verification.
			var expectedBytes uint64
			for _, pkt := range tc.testPackets {
				assertEchoPacket(t, client, pkt)
				expectedBytes += uint64(len(pkt))
			}

			// Also verify keepalive ping is accepted and ignored by server without polluting data stats.
			if err := client.SendKeepalive(); err != nil {
				t.Fatalf("SendKeepalive failed: %v", err)
			}

			stats := client.Stats()
			if stats.TxPackets != uint64(len(tc.testPackets)) || stats.RxPackets != uint64(len(tc.testPackets)) {
				t.Errorf("Stats packets = (tx=%d, rx=%d), want (%d, %d)",
					stats.TxPackets, stats.RxPackets, len(tc.testPackets), len(tc.testPackets))
			}
			if stats.TxBytes != expectedBytes || stats.RxBytes != expectedBytes {
				t.Errorf("Stats bytes = (tx=%d, rx=%d), want (%d, %d)",
					stats.TxBytes, stats.RxBytes, expectedBytes, expectedBytes)
			}

			// Verify data opcode (P_DATA_V2 vs P_DATA_V1) seen by the server.
			ops := srv.ReceivedDataOpcodes()
			if len(ops) != len(tc.testPackets) {
				t.Errorf("server received %d data packets, want %d", len(ops), len(tc.testPackets))
			}
			for i, op := range ops {
				if op != tc.expectDataOpcode {
					t.Errorf("data packet[%d] opcode = %d, want %d", i, op, tc.expectDataOpcode)
				}
			}

			if tc.extraCheck != nil {
				bannersMu.Lock()
				bCopy := append([]string(nil), banners...)
				bannersMu.Unlock()
				tc.extraCheck(t, client, srv, ah, bCopy)
			}
		})
	}
}

// ============================================================================
// 2. TestClient_SoftResetKeyRenegotiation
// ============================================================================

func TestClient_SoftResetKeyRenegotiation(t *testing.T) {
	t.Run("ClientInitiated_Key0_To_1_To_2_WithAuthToken", func(t *testing.T) {
		pki := newMockPKI(t, mockPKIOptions{
			ServerSubject: pkix.Name{CommonName: "cvpn-reneg.prod.clientvpn.us-east-1.amazonaws.com"},
		})
		rawOVPN := buildOVPNProfile(`
client
dev tun
proto udp
remote 198.51.100.90 443
remote-cert-tls server
verify-x509-name cvpn-reneg.prod.clientvpn.us-east-1.amazonaws.com name
auth-user-pass
`, pki.caPEM, nil, nil)

		cfg, err := ParseConfig(rawOVPN)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}

		const (
			authToken     = "sess-tok-abc123xyz"
			authTokenUser = "reneg-user@corp.local"
		)
		authTokenUserB64 := base64.StdEncoding.EncodeToString([]byte(authTokenUser))

		srv := newMockAWSServer(t, mockServerConfig{
			PKI:                   pki,
			AuthMode:              mockAuthAD,
			ExpectedUser:          "initial-user@corp.local",
			ExpectedPass:          "InitialPass123",
			ExpectedAuthToken:     authToken,
			ExpectedAuthTokenUser: authTokenUser,
			Cipher:                "AES-256-GCM",
			UsePeerID:             true,
			PeerID:                15,
			PushReplies: []string{
				fmt.Sprintf("PUSH_REPLY,topology subnet,ifconfig 10.120.0.2 255.255.255.0,route-gateway 10.120.0.1,route 10.120.0.0 255.255.0.0,peer-id 15,cipher AES-256-GCM,auth-token %s,auth-token-user %s", authToken, authTokenUserB64),
			},
		})

		renegCh := make(chan uint8, 4)
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			Credentials:   Credentials{Username: "initial-user@corp.local", Password: "InitialPass123"},
			Dialer:        srv.Dial,
			HandshakeWait: 10 * time.Second,
			OnRenegotiate: func(keyID uint8) {
				renegCh <- keyID
			},
		})
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}
		defer func() { _ = client.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		pushCfg, err := client.Connect(ctx)
		if err != nil {
			t.Fatalf("Connect failed: %v", err)
		}
		if pushCfg.AuthToken != authToken || pushCfg.AuthTokenUser != authTokenUser {
			t.Fatalf("pushed auth-token=(%q,%q), want (%q,%q)", pushCfg.AuthToken, pushCfg.AuthTokenUser, authToken, authTokenUser)
		}

		// Phase 0: data exchange on key_id 0.
		if got := client.ActiveKeyID(); got != 0 {
			t.Fatalf("initial ActiveKeyID = %d, want 0", got)
		}
		assertEchoPacket(t, client, makeTestIPv4UDP([]byte("pkt-on-key-0")))

		// Phase 1: rotate key_id 0 -> 1.
		if err := client.Renegotiate(ctx); err != nil {
			t.Fatalf("Renegotiate(0->1) failed: %v", err)
		}
		if got := client.ActiveKeyID(); got != 1 {
			t.Fatalf("ActiveKeyID after 1st renegotiation = %d, want 1", got)
		}
		select {
		case id := <-renegCh:
			if id != 1 {
				t.Fatalf("OnRenegotiate got keyID %d, want 1", id)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for OnRenegotiate(1)")
		}
		assertEchoPacket(t, client, makeTestIPv4UDP([]byte("pkt-on-key-1")))

		// Phase 2: rotate key_id 1 -> 2.
		if err := client.Renegotiate(ctx); err != nil {
			t.Fatalf("Renegotiate(1->2) failed: %v", err)
		}
		if got := client.ActiveKeyID(); got != 2 {
			t.Fatalf("ActiveKeyID after 2nd renegotiation = %d, want 2", got)
		}
		select {
		case id := <-renegCh:
			if id != 2 {
				t.Fatalf("OnRenegotiate got keyID %d, want 2", id)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for OnRenegotiate(2)")
		}
		assertEchoPacket(t, client, makeTestIPv4UDP([]byte("pkt-on-key-2")))

		if errs := srv.RenegErrors(); len(errs) > 0 {
			t.Fatalf("server reported renegotiation errors: %v", errs)
		}

		// Confirm server observed data packets encrypted under key_id 0, 1, and 2 in order.
		gotKeys := srv.ReceivedDataKeyIDs()
		wantKeys := []uint8{0, 1, 2}
		if len(gotKeys) != len(wantKeys) {
			t.Fatalf("server saw data key_ids %v, want %v", gotKeys, wantKeys)
		}
		for i, w := range wantKeys {
			if gotKeys[i] != w {
				t.Errorf("data packet[%d] key_id = %d, want %d", i, gotKeys[i], w)
			}
		}

		// Confirm server received auth-token credentials in both soft-reset KM2 messages.
		km2s := srv.ReceivedKM2()
		if len(km2s) != 3 {
			t.Fatalf("expected 3 KM2 exchanges (initial + 2 soft resets), got %d", len(km2s))
		}
		for i := 1; i <= 2; i++ {
			if km2s[i].KeyID != uint8(i) {
				t.Errorf("km2[%d].KeyID = %d, want %d", i, km2s[i].KeyID, i)
			}
			if km2s[i].Username != authTokenUser || km2s[i].Password != authToken {
				t.Errorf("km2[%d] creds = (%q, %q), want (%q, %q)", i, km2s[i].Username, km2s[i].Password, authTokenUser, authToken)
			}
		}

		stats := client.Stats()
		if stats.TxPackets != 3 || stats.RxPackets != 3 {
			t.Errorf("Stats packets = (tx=%d, rx=%d), want (3, 3)", stats.TxPackets, stats.RxPackets)
		}
	})

	t.Run("ServerInitiated_Key0_To_1_WithTLSEKM", func(t *testing.T) {
		pki := newMockPKI(t, mockPKIOptions{
			ServerSubject: pkix.Name{CommonName: "cvpn-srv-reneg.prod.clientvpn.us-east-1.amazonaws.com"},
		})
		rawOVPN := buildOVPNProfile(`
client
dev tun
proto udp
remote 198.51.100.91 443
remote-cert-tls server
`, pki.caPEM, pki.clientCertPEM, pki.clientKeyPEM)

		cfg, err := ParseConfig(rawOVPN)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}

		srv := newMockAWSServer(t, mockServerConfig{
			PKI:               pki,
			RequireClientCert: true,
			AuthMode:          mockAuthMutualTLS,
			KeyDerivation:     "tls-ekm",
			Cipher:            "AES-256-GCM",
			UsePeerID:         true,
			PeerID:            33,
			PushReplies: []string{
				"PUSH_REPLY,topology subnet,ifconfig 10.121.0.2 255.255.255.0,route-gateway 10.121.0.1,route 10.121.0.0 255.255.0.0,peer-id 33,cipher AES-256-GCM,key-derivation tls-ekm",
			},
		})

		renegCh := make(chan uint8, 4)
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			Dialer:        srv.Dial,
			HandshakeWait: 10 * time.Second,
			OnRenegotiate: func(keyID uint8) {
				renegCh <- keyID
			},
		})
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}
		defer func() { _ = client.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		if _, err := client.Connect(ctx); err != nil {
			t.Fatalf("Connect failed: %v", err)
		}

		// Data exchange on key_id 0 before server-initiated rotation.
		assertEchoPacket(t, client, makeTestIPv4UDP([]byte("before-server-soft-reset")))

		// Server initiates P_CONTROL_SOFT_RESET_V1 on key_id 1.
		srvErrCh := make(chan error, 1)
		go func() {
			srvErrCh <- srv.ActiveConn().InitiateSoftReset(1)
		}()

		select {
		case id := <-renegCh:
			if id != 1 {
				t.Fatalf("OnRenegotiate got keyID %d, want 1", id)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for server-initiated renegotiation on client")
		}

		select {
		case err := <-srvErrCh:
			if err != nil {
				t.Fatalf("server InitiateSoftReset(1) failed: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for server InitiateSoftReset(1) to finish")
		}

		if got := client.ActiveKeyID(); got != 1 {
			t.Fatalf("ActiveKeyID = %d, want 1", got)
		}

		// Uninterrupted data exchange on newly rotated key_id 1.
		assertEchoPacket(t, client, makeTestIPv4UDP([]byte("after-server-soft-reset-1")))
		assertEchoPacket(t, client, makeTestIPv4UDP([]byte("after-server-soft-reset-2")))

		gotKeys := srv.ReceivedDataKeyIDs()
		wantKeys := []uint8{0, 1, 1}
		if len(gotKeys) != len(wantKeys) {
			t.Fatalf("server saw data key_ids %v, want %v", gotKeys, wantKeys)
		}
		for i, w := range wantKeys {
			if gotKeys[i] != w {
				t.Errorf("data packet[%d] key_id = %d, want %d", i, gotKeys[i], w)
			}
		}
	})
}

// ============================================================================
// 3. TestClient_UnreliableUDP
// ============================================================================

func TestClient_UnreliableUDP(t *testing.T) {
	pki := newMockPKI(t, mockPKIOptions{
		ServerSubject: pkix.Name{CommonName: "cvpn-lossy.prod.clientvpn.us-east-1.amazonaws.com"},
	})
	rawOVPN := buildOVPNProfile(`
client
dev tun
proto udp
remote cvpn-lossy.prod.clientvpn.us-east-1.amazonaws.com 443
remote-random-hostname
remote-cert-tls server
verify-x509-name cvpn-lossy.prod.clientvpn.us-east-1.amazonaws.com name
auth-federate
`, pki.caPEM, nil, nil)

	cfg, err := ParseConfig(rawOVPN)
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}

	largeSAML := makeLargeSAMLResponse(12 * 1024)

	// Deterministic packet loss + out-of-order delivery across both handshakes (including
	// the multi-fragment 12 KiB SAMLResponse flight and a multi-fragment PUSH_REPLY).
	imp := &mockUDPImpairment{
		dropC2SHardReset: map[int]bool{
			1: true, // Drop initial HARD_RESET_CLIENT_V2 -> exercises client retransmit.
		},
		dropC2SCtrlV1: map[int]bool{
			8: true, // Drop a fragment inside the 12 KiB SAMLResponse flight -> exercises client retransmit.
		},
		maxReorderFullC2S: 2, // Swap two pairs of fragments in the 12 KiB SAMLResponse flight.
		dropS2CHardReset: map[int]bool{
			1: true, // Drop initial HARD_RESET_SERVER_V2 -> exercises server retransmit.
		},
		dropS2CCtrlV1: map[int]bool{
			3: true, // Drop a server control fragment -> exercises server retransmit.
		},
		maxReorderFullS2C: 2, // Swap fragments of server TLS flight & multi-fragment PUSH_REPLY -> exercises client recvReorder.
	}

	// Build a realistic multi-route PUSH_REPLY exceeding MaxControlPayload (1000 bytes) so the
	// server transmits multiple back-to-back P_CONTROL_V1 fragments that can be deterministically reordered.
	var pushBuilder strings.Builder
	pushBuilder.WriteString("PUSH_REPLY,topology subnet,ifconfig 10.130.0.2 255.255.255.0,route-gateway 10.130.0.1")
	wantRoutes := make([]string, 0, 36)
	for i := 0; i < 36; i++ {
		fmt.Fprintf(&pushBuilder, ",route 10.%d.0.0 255.255.0.0", 130+i)
		wantRoutes = append(wantRoutes, fmt.Sprintf("10.%d.0.0/16", 130+i))
	}
	pushBuilder.WriteString(",dhcp-option DNS 10.130.0.2,peer-id 42,cipher AES-256-GCM")

	srv := newMockAWSServer(t, mockServerConfig{
		PKI:                  pki,
		AuthMode:             mockAuthSAML,
		ExpectedSAMLPort:     35001,
		SAMLStateID:          "SID-LOSSY-UDP",
		SAMLRedirectURL:      "https://idp.example.com/saml?req=123",
		ExpectedSAMLResponse: largeSAML,
		Cipher:               "AES-256-GCM",
		UsePeerID:            true,
		PeerID:               42,
		Impairment:           imp,
		PushReplies:          []string{pushBuilder.String()},
	})

	resolver := newMockResolver("198.51.100.120", "198.51.100.121")
	ah := &mockAuthHandler{samlResp: largeSAML}

	client, err := NewClient(ClientOptions{
		Config:        cfg,
		AuthHandler:   ah,
		Resolver:      resolver,
		Dialer:        srv.Dial,
		HandshakeWait: 20 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	pushCfg, err := client.Connect(ctx)
	if err != nil {
		t.Fatalf("Connect over unreliable UDP failed: %v", err)
	}

	assertPushEqual(t, pushCfg, expectedPush{
		tunnelMode:   "split",
		topology:     "subnet",
		ipv4Prefix:   "10.130.0.2/24",
		routeGateway: "10.130.0.1",
		routesV4:     wantRoutes,
		dnsServers:   []string{"10.130.0.2"},
		hasPeerID:    true,
		peerID:       42,
		cipher:       "AES-256-GCM",
	})

	// Confirm deterministic drops and reorderings actually occurred in both directions.
	t.Logf("unreliable UDP stats: droppedC2S=%d droppedS2C=%d reorderedC2S=%d reorderedS2C=%d",
		imp.droppedC2S.Load(), imp.droppedS2C.Load(), imp.reorderedC2S.Load(), imp.reorderedS2C.Load())
	if imp.droppedC2S.Load() < 2 {
		t.Errorf("expected >=2 dropped C2S packets, got %d", imp.droppedC2S.Load())
	}
	if imp.droppedS2C.Load() < 2 {
		t.Errorf("expected >=2 dropped S2C packets, got %d", imp.droppedS2C.Load())
	}
	if imp.reorderedC2S.Load() < 1 {
		t.Errorf("expected >=1 reordered C2S packet, got %d", imp.reorderedC2S.Load())
	}
	if imp.reorderedS2C.Load() < 1 {
		t.Errorf("expected >=1 reordered S2C packet, got %d", imp.reorderedS2C.Load())
	}

	// Verify data channel works cleanly after lossy/reordered control handshake.
	assertEchoPacket(t, client, makeTestIPv4UDP([]byte("after-unreliable-udp-1")))
	assertEchoPacket(t, client, makeTestIPv4UDP([]byte("after-unreliable-udp-2")))

	stats := client.Stats()
	if stats.TxPackets != 2 || stats.RxPackets != 2 {
		t.Errorf("Stats packets = (tx=%d, rx=%d), want (2, 2)", stats.TxPackets, stats.RxPackets)
	}
}

// ============================================================================
// 4. TestClient_NegativeAndLifecycle
// ============================================================================

func TestClient_NegativeAndLifecycle(t *testing.T) {
	t.Run("VerifyX509Name_CNMismatch", func(t *testing.T) {
		pki := newMockPKI(t, mockPKIOptions{
			ServerSubject: pkix.Name{CommonName: "wrong.vpn.example.com"},
		})
		rawOVPN := buildOVPNProfile(`
client
dev tun
proto udp
remote 198.51.100.200 443
remote-cert-tls server
verify-x509-name expected.vpn.example.com name
auth-user-pass
`, pki.caPEM, nil, nil)

		cfg, err := ParseConfig(rawOVPN)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		srv := newMockAWSServer(t, mockServerConfig{
			PKI:          pki,
			AuthMode:     mockAuthAD,
			ExpectedUser: "user",
			ExpectedPass: "pass",
		})
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			Credentials:   Credentials{Username: "user", Password: "pass"},
			Dialer:        srv.Dial,
			HandshakeWait: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err = client.Connect(ctx)
		if err == nil {
			_ = client.Close()
			t.Fatal("expected verify-x509-name CN mismatch error, got nil")
		}
		if !strings.Contains(err.Error(), "verify-x509-name") {
			t.Errorf("error %q does not mention verify-x509-name", err.Error())
		}
	})

	t.Run("RemoteCertTLS_RejectsMissingServerAuthEKU", func(t *testing.T) {
		pki := newMockPKI(t, mockPKIOptions{
			ServerSubject: pkix.Name{CommonName: "cvpn-no-eku.prod.clientvpn.us-east-1.amazonaws.com"},
			// Explicitly omit ExtKeyUsageServerAuth (only ClientAuth EKU present).
			ServerEKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		})
		rawOVPN := buildOVPNProfile(`
client
dev tun
proto udp
remote 198.51.100.201 443
remote-cert-tls server
auth-user-pass
`, pki.caPEM, nil, nil)

		cfg, err := ParseConfig(rawOVPN)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		srv := newMockAWSServer(t, mockServerConfig{
			PKI:          pki,
			AuthMode:     mockAuthAD,
			ExpectedUser: "user",
			ExpectedPass: "pass",
		})
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			Credentials:   Credentials{Username: "user", Password: "pass"},
			Dialer:        srv.Dial,
			HandshakeWait: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err = client.Connect(ctx)
		if err == nil {
			_ = client.Close()
			t.Fatal("expected remote-cert-tls server EKU rejection, got nil")
		}
		if !strings.Contains(err.Error(), "verify server certificate chain") {
			t.Errorf("unexpected error for missing ServerAuth EKU: %v", err)
		}
	})

	t.Run("InvalidCredentials_ReturnsErrAuthFailed", func(t *testing.T) {
		pki := newMockPKI(t, mockPKIOptions{})
		rawOVPN := buildOVPNProfile(`
client
dev tun
proto udp
remote 198.51.100.202 443
remote-cert-tls server
auth-user-pass
`, pki.caPEM, nil, nil)

		cfg, err := ParseConfig(rawOVPN)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		srv := newMockAWSServer(t, mockServerConfig{
			PKI:          pki,
			AuthMode:     mockAuthAD,
			ExpectedUser: "alice",
			ExpectedPass: "correct-password",
		})
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			Credentials:   Credentials{Username: "alice", Password: "wrong-password"},
			Dialer:        srv.Dial,
			HandshakeWait: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err = client.Connect(ctx)
		if !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("Connect error = %v, want ErrAuthFailed", err)
		}
	})

	t.Run("RejectedSAML_ReturnsErrAuthFailed", func(t *testing.T) {
		pki := newMockPKI(t, mockPKIOptions{})
		rawOVPN := buildOVPNProfile(`
client
dev tun
proto udp
remote 198.51.100.203 443
remote-cert-tls server
auth-federate
`, pki.caPEM, nil, nil)

		cfg, err := ParseConfig(rawOVPN)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		srv := newMockAWSServer(t, mockServerConfig{
			PKI:                  pki,
			AuthMode:             mockAuthSAML,
			ExpectedSAMLResponse: "expected-valid-assertion",
		})
		ah := &mockAuthHandler{samlResp: "tampered-invalid-assertion"}
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			AuthHandler:   ah,
			Dialer:        srv.Dial,
			HandshakeWait: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err = client.Connect(ctx)
		if !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("Connect error = %v, want ErrAuthFailed", err)
		}
		if len(srv.DialedEndpoints()) != 2 {
			t.Errorf("expected 2 handshake attempts for SAML rejection, got %d", len(srv.DialedEndpoints()))
		}
	})

	t.Run("ServerRestart_EndsSessionWithErrServerRestart", func(t *testing.T) {
		pki := newMockPKI(t, mockPKIOptions{})
		rawOVPN := buildOVPNProfile(`
client
dev tun
proto udp
remote 198.51.100.204 443
remote-cert-tls server
`, pki.caPEM, pki.clientCertPEM, pki.clientKeyPEM)

		cfg, err := ParseConfig(rawOVPN)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		srv := newMockAWSServer(t, mockServerConfig{
			PKI:               pki,
			RequireClientCert: true,
			AuthMode:          mockAuthMutualTLS,
			Cipher:            "AES-256-GCM",
			UsePeerID:         true,
			PeerID:            1,
			PushReplies: []string{
				"PUSH_REPLY,topology subnet,ifconfig 10.140.0.2 255.255.255.0,route-gateway 10.140.0.1,peer-id 1,cipher AES-256-GCM",
			},
		})
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			Dialer:        srv.Dial,
			HandshakeWait: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}
		defer func() { _ = client.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := client.Connect(ctx); err != nil {
			t.Fatalf("Connect failed: %v", err)
		}

		if err := srv.ActiveConn().SendControlMessage("RESTART"); err != nil {
			t.Fatalf("SendControlMessage(RESTART) failed: %v", err)
		}

		select {
		case <-client.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for client.Done() after server RESTART")
		}

		if !errors.Is(client.Err(), ErrServerRestart) {
			t.Fatalf("client.Err() = %v, want ErrServerRestart", client.Err())
		}
		if _, err := client.ReadIPPacket(ctx); !errors.Is(err, ErrServerRestart) {
			t.Errorf("ReadIPPacket after RESTART = %v, want ErrServerRestart", err)
		}
	})

	t.Run("ServerHalt_EndsSessionWithErrServerHalt", func(t *testing.T) {
		pki := newMockPKI(t, mockPKIOptions{})
		rawOVPN := buildOVPNProfile(`
client
dev tun
proto udp
remote 198.51.100.205 443
remote-cert-tls server
`, pki.caPEM, pki.clientCertPEM, pki.clientKeyPEM)

		cfg, err := ParseConfig(rawOVPN)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		srv := newMockAWSServer(t, mockServerConfig{
			PKI:               pki,
			RequireClientCert: true,
			AuthMode:          mockAuthMutualTLS,
			Cipher:            "AES-256-GCM",
			UsePeerID:         true,
			PeerID:            2,
			PushReplies: []string{
				"PUSH_REPLY,topology subnet,ifconfig 10.141.0.2 255.255.255.0,route-gateway 10.141.0.1,peer-id 2,cipher AES-256-GCM",
			},
		})
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			Dialer:        srv.Dial,
			HandshakeWait: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}
		defer func() { _ = client.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := client.Connect(ctx); err != nil {
			t.Fatalf("Connect failed: %v", err)
		}

		if err := srv.ActiveConn().SendControlMessage("HALT,session terminated by admin"); err != nil {
			t.Fatalf("SendControlMessage(HALT) failed: %v", err)
		}

		select {
		case <-client.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for client.Done() after server HALT")
		}

		if !errors.Is(client.Err(), ErrServerHalt) {
			t.Fatalf("client.Err() = %v, want ErrServerHalt", client.Err())
		}
	})

	t.Run("PingRestart_SilenceTimeout_EndsSessionWithErrPingTimeout", func(t *testing.T) {
		pki := newMockPKI(t, mockPKIOptions{})
		rawOVPN := buildOVPNProfile(`
client
dev tun
proto udp
remote 198.51.100.206 443
remote-cert-tls server
ping-restart 1
`, pki.caPEM, pki.clientCertPEM, pki.clientKeyPEM)

		cfg, err := ParseConfig(rawOVPN)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		srv := newMockAWSServer(t, mockServerConfig{
			PKI:                pki,
			RequireClientCert:  true,
			AuthMode:           mockAuthMutualTLS,
			Cipher:             "AES-256-GCM",
			UsePeerID:          true,
			PeerID:             6,
			SilentAfterConnect: true,
			PushReplies: []string{
				"PUSH_REPLY,topology subnet,ifconfig 10.142.0.2 255.255.255.0,route-gateway 10.142.0.1,peer-id 6,cipher AES-256-GCM",
			},
		})
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			Dialer:        srv.Dial,
			HandshakeWait: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}
		defer func() { _ = client.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := client.Connect(ctx); err != nil {
			t.Fatalf("Connect failed: %v", err)
		}

		select {
		case <-client.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for ping-restart timeout")
		}

		if !errors.Is(client.Err(), ErrPingTimeout) {
			t.Fatalf("client.Err() = %v, want ErrPingTimeout", client.Err())
		}
	})

	t.Run("ServerMidSessionAuthFailed_EndsSessionWithErrAuthFailed", func(t *testing.T) {
		pki := newMockPKI(t, mockPKIOptions{})
		rawOVPN := buildOVPNProfile(`
client
dev tun
proto udp
remote 198.51.100.207 443
remote-cert-tls server
`, pki.caPEM, pki.clientCertPEM, pki.clientKeyPEM)

		cfg, err := ParseConfig(rawOVPN)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		srv := newMockAWSServer(t, mockServerConfig{
			PKI:               pki,
			RequireClientCert: true,
			AuthMode:          mockAuthMutualTLS,
			Cipher:            "AES-256-GCM",
			UsePeerID:         true,
			PeerID:            7,
			PushReplies: []string{
				"PUSH_REPLY,topology subnet,ifconfig 10.143.0.2 255.255.255.0,route-gateway 10.143.0.1,peer-id 7,cipher AES-256-GCM",
			},
		})
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			Dialer:        srv.Dial,
			HandshakeWait: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}
		defer func() { _ = client.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := client.Connect(ctx); err != nil {
			t.Fatalf("Connect failed: %v", err)
		}

		if err := srv.ActiveConn().SendControlMessage("AUTH_FAILED,session token expired"); err != nil {
			t.Fatalf("SendControlMessage(AUTH_FAILED) failed: %v", err)
		}

		select {
		case <-client.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for client.Done() after server AUTH_FAILED")
		}

		if !errors.Is(client.Err(), ErrAuthFailed) {
			t.Fatalf("client.Err() = %v, want ErrAuthFailed", client.Err())
		}
	})

	t.Run("ZeroGoroutineLeak_AfterFullLifecycle", func(t *testing.T) {
		// Allow any prior subtest cleanup goroutines to settle before sampling baseline.
		time.Sleep(50 * time.Millisecond)
		baseline := runtime.NumGoroutine()

		pki := newMockPKI(t, mockPKIOptions{})
		rawOVPN := buildOVPNProfile(`
client
dev tun
proto udp
remote cvpn-leak.prod.clientvpn.us-east-1.amazonaws.com 443
remote-random-hostname
remote-cert-tls server
auth-federate
`, pki.caPEM, nil, nil)

		cfg, err := ParseConfig(rawOVPN)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		srv := newMockAWSServer(t, mockServerConfig{
			PKI:                  pki,
			AuthMode:             mockAuthSAML,
			ExpectedSAMLResponse: "leak-check-saml-assertion",
			Cipher:               "AES-256-GCM",
			UsePeerID:            true,
			PeerID:               19,
			PushReplies: []string{
				"PUSH_REPLY,topology subnet,ifconfig 10.144.0.2 255.255.255.0,route-gateway 10.144.0.1,peer-id 19,cipher AES-256-GCM",
			},
		})
		ah := &mockAuthHandler{samlResp: "leak-check-saml-assertion"}
		resolver := newMockResolver("198.51.100.208")
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			AuthHandler:   ah,
			Resolver:      resolver,
			Dialer:        srv.Dial,
			HandshakeWait: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := client.Connect(ctx); err != nil {
			t.Fatalf("Connect failed: %v", err)
		}
		assertEchoPacket(t, client, makeTestIPv4UDP([]byte("leak-check-pkt")))
		if err := client.Renegotiate(ctx); err != nil {
			t.Fatalf("Renegotiate failed: %v", err)
		}
		assertEchoPacket(t, client, makeTestIPv4UDP([]byte("leak-check-pkt-key1")))

		_ = client.Close()
		<-client.Done()
		srv.Close()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if runtime.NumGoroutine() <= baseline {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("goroutine leak detected: before=%d after=%d", baseline, runtime.NumGoroutine())
	})
}

func TestClientMatrix_PostConnectPushReply_RenewsAuthToken(t *testing.T) {
	pki := newMockPKI(t, mockPKIOptions{})
	rawOVPN := buildOVPNProfile(`
client
dev tun
proto udp
remote 198.51.100.209 443
remote-cert-tls server
auth-user-pass
reneg-sec 0
`, pki.caPEM, nil, nil)

	cfg, err := ParseConfig(rawOVPN)
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}

	const initialToken = "SESS_ID_initial_token_v0"
	const renewedToken = "SESS_ID_renewed_token_v1"
	const renewedUser = "renewed-bob@corp.internal"
	renewedUserB64 := base64.StdEncoding.EncodeToString([]byte(renewedUser))

	srv := newMockAWSServer(t, mockServerConfig{
		PKI:          pki,
		AuthMode:     mockAuthAD,
		ExpectedUser: "bob@corp.internal",
		ExpectedPass: "initial-pass",
		Cipher:       "AES-256-GCM",
		UsePeerID:    true,
		PeerID:       21,
		PushReplies: []string{
			fmt.Sprintf("PUSH_REPLY,topology subnet,ifconfig 10.145.0.2 255.255.255.0,route-gateway 10.145.0.1,peer-id 21,cipher AES-256-GCM,auth-token %s", initialToken),
		},
	})

	client, err := NewClient(ClientOptions{
		Config:        cfg,
		Credentials:   Credentials{Username: "bob@corp.internal", Password: "initial-pass"},
		Dialer:        srv.Dial,
		HandshakeWait: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}

	// First soft-reset uses the initial pushed auth-token.
	if err := client.Renegotiate(ctx); err != nil {
		t.Fatalf("first Renegotiate failed: %v", err)
	}

	// Simulate OpenVPN --auth-gen-token pushing a refreshed auth-token post-connect.
	if err := srv.ActiveConn().SendControlMessage(fmt.Sprintf("PUSH_REPLY,auth-token %s,auth-token-user %s", renewedToken, renewedUserB64)); err != nil {
		t.Fatalf("SendControlMessage(renewed PUSH_REPLY) failed: %v", err)
	}

	// Wait for controlMessageLoop to ingest the refreshed auth-token.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		client.mu.Lock()
		gotTok := client.authToken
		client.mu.Unlock()
		if gotTok == renewedToken {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Second soft-reset must transmit the renewed auth-token and renewed user.
	if err := client.Renegotiate(ctx); err != nil {
		t.Fatalf("second Renegotiate failed: %v", err)
	}
	assertEchoPacket(t, client, makeTestIPv4UDP([]byte("after-token-renewal")))

	km2s := srv.ReceivedKM2()
	if len(km2s) != 3 {
		t.Fatalf("expected 3 KM2 exchanges, got %d", len(km2s))
	}
	if km2s[1].Password != initialToken {
		t.Errorf("km2[1].Password = %q, want %q", km2s[1].Password, initialToken)
	}
	if km2s[2].Password != renewedToken {
		t.Errorf("km2[2].Password = %q, want %q", km2s[2].Password, renewedToken)
	}
	if km2s[2].Username != renewedUser {
		t.Errorf("km2[2].Username = %q, want %q", km2s[2].Username, renewedUser)
	}
}
