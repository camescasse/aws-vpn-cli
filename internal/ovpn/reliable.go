package ovpn

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	// MaxControlPayload bounds each P_CONTROL_V1 fragment to stay safely below path MTU.
	MaxControlPayload = 1000
	// MaxInFlightControl matches OpenVPN's reliable send window size.
	MaxInFlightControl = 8
	// MaxReorderWindow bounds buffered out-of-order incoming control packets.
	MaxReorderWindow = 64
	// MaxAckPiggyback is the max ACK IDs carried per outgoing control/ACK packet.
	MaxAckPiggyback = 4
)

type reliableEntry struct {
	packetID  uint32
	opcode    uint8
	payload   []byte
	sentAt    time.Time
	retryIn   time.Duration
	attempts  int
}

// ReliableChannel implements OpenVPN's reliable control-channel framing, ACK tracking,
// retransmission, and in-order byte-stream delivery for a single key_id handshake.
// It implements net.Conn so Go's crypto/tls can run directly over it.
type ReliableChannel struct {
	keyID           uint8
	localSID        SessionID
	writePacket     func([]byte) error
	baseRetransmit  time.Duration
	maxRetransmit   time.Duration
	maxAttempts     int

	mu              sync.Mutex
	remoteSID       SessionID
	resetReceived   bool
	nextSendID      uint32
	nextRecvID      uint32
	sendQueue       []*reliableEntry
	pendingWrite    []*reliableEntry // Queued when sendQueue is at MaxInFlightControl.
	recvReorder     map[uint32]*ControlPacket
	pendingAcks     []uint32
	readBuf         bytes.Buffer
	readDeadline    time.Time
	writeDeadline   time.Time
	closed          bool
	closeErr        error

	// Signal channels (buffered size 1) to wake blocked Read/Write/Reset waiters.
	readSig   chan struct{}
	writeSig  chan struct{}
	resetSig  chan struct{}
	closedCh  chan struct{}
}

// ReliableOptions configures a ReliableChannel.
type ReliableOptions struct {
	KeyID          uint8
	LocalSID       SessionID
	RemoteSID      SessionID // Optional (known already for SOFT_RESET_V1).
	IsTCP          bool
	WritePacket    func([]byte) error
	BaseRetransmit time.Duration
	MaxRetransmit  time.Duration
	MaxAttempts    int
}

// NewReliableChannel creates a reliable control stream for a given key_id.
func NewReliableChannel(opts ReliableOptions) *ReliableChannel {
	base := opts.BaseRetransmit
	if base <= 0 {
		if opts.IsTCP {
			base = 5 * time.Second
		} else {
			base = 1 * time.Second
		}
	}
	maxR := opts.MaxRetransmit
	if maxR <= 0 {
		maxR = 16 * time.Second
	}
	maxAtt := opts.MaxAttempts
	if maxAtt <= 0 {
		maxAtt = 10
	}

	return &ReliableChannel{
		keyID:          opts.KeyID,
		localSID:       opts.LocalSID,
		remoteSID:      opts.RemoteSID,
		writePacket:    opts.WritePacket,
		baseRetransmit: base,
		maxRetransmit:  maxR,
		maxAttempts:    maxAtt,
		recvReorder:    make(map[uint32]*ControlPacket),
		readSig:        make(chan struct{}, 1),
		writeSig:       make(chan struct{}, 1),
		resetSig:       make(chan struct{}, 1),
		closedCh:       make(chan struct{}),
	}
}

// KeyID returns the control channel's key ID (0..7).
func (rc *ReliableChannel) KeyID() uint8 { return rc.keyID }

// RemoteSessionID returns the peer's session ID once learned from the server's reset packet.
func (rc *ReliableChannel) RemoteSessionID() SessionID {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.remoteSID
}

// SendReset enqueues packet ID 0 (HARD_RESET_CLIENT_V2 or SOFT_RESET_V1) and transmits it immediately.
func (rc *ReliableChannel) SendReset(opcode uint8) error {
	rc.mu.Lock()
	defer rc.mu.Unlock()

	if rc.closed {
		return rc.closedErrLocked()
	}
	if rc.nextSendID != 0 {
		return errors.New("reset already sent on this channel")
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

// WaitReset waits until the server's reset packet (packet ID 0) is received or the channel closes / deadline expires.
func (rc *ReliableChannel) WaitReset(timeout time.Duration) (SessionID, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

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
		case <-timer.C:
			return SessionID{}, errors.New("timed out waiting for server control reset")
		}
	}
}

// HandlePacket processes an incoming parsed control or ACK packet destined for this key_id.
func (rc *ReliableChannel) HandlePacket(pkt *ControlPacket) error {
	rc.mu.Lock()
	defer rc.mu.Unlock()

	if rc.closed {
		return nil
	}

	// Learn remote session ID on initial reset packet if not yet known.
	if rc.remoteSID.IsZero() && !pkt.SessionID.IsZero() {
		rc.remoteSID = pkt.SessionID
	} else if !rc.remoteSID.IsZero() && pkt.SessionID != rc.remoteSID {
		// Packet belongs to a different peer session; ignore safely.
		return nil
	}

	// Process piggybacked or standalone ACKs targeted at our local session ID.
	if len(pkt.AckPacketIDs) > 0 && pkt.RemoteSessionID == rc.localSID {
		rc.processAcksLocked(pkt.AckPacketIDs)
	}

	if pkt.Opcode == OpcodeAckV1 {
		return rc.promotePendingLocked(time.Now())
	}

	// Queue ACK for every non-ACK control packet (including duplicates so the peer stops retransmitting).
	rc.queueAckLocked(pkt.MessagePacketID)

	// Ignore duplicates or packets beyond reorder window.
	if pkt.MessagePacketID < rc.nextRecvID {
		if err := rc.promotePendingLocked(time.Now()); err != nil {
			return err
		}
		return rc.flushAcksLocked()
	}
	if pkt.MessagePacketID-rc.nextRecvID >= MaxReorderWindow {
		if err := rc.promotePendingLocked(time.Now()); err != nil {
			return err
		}
		return rc.flushAcksLocked()
	}

	if _, exists := rc.recvReorder[pkt.MessagePacketID]; !exists {
		rc.recvReorder[pkt.MessagePacketID] = pkt
	}

	// Drain in-order packets.
	var wokeRead, wokeReset bool
	for {
		next, ok := rc.recvReorder[rc.nextRecvID]
		if !ok {
			break
		}
		delete(rc.recvReorder, rc.nextRecvID)
		id := rc.nextRecvID
		rc.nextRecvID++

		if id == 0 && (next.Opcode == OpcodeControlHardResetServerV2 ||
			next.Opcode == OpcodeControlHardResetServerV1 ||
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

	// Promote any waiting outgoing fragments if send window opened up.
	if err := rc.promotePendingLocked(time.Now()); err != nil {
		return err
	}

	// Flush remaining pending ACKs promptly so peer advances its TLS flight immediately.
	err := rc.flushAcksLocked()

	if wokeReset {
		signalChan(rc.resetSig)
	}
	if wokeRead {
		signalChan(rc.readSig)
	}
	return err
}

// Tick checks for timed-out unACKed control packets and retransmits them.
func (rc *ReliableChannel) Tick(now time.Time) error {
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
			err := fmt.Errorf("control packet %d exceeded %d retransmit attempts", entry.packetID, rc.maxAttempts)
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

// FlushAcks forces any pending ACKs to be sent immediately.
func (rc *ReliableChannel) FlushAcks() error {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.closed {
		return nil
	}
	if err := rc.promotePendingLocked(time.Now()); err != nil {
		return err
	}
	return rc.flushAcksLocked()
}

// HasUnacked reports whether any outgoing control packets are awaiting acknowledgement.
func (rc *ReliableChannel) HasUnacked() bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return len(rc.sendQueue) > 0 || len(rc.pendingWrite) > 0
}

// CloseWithError closes the reliable channel and wakes all blocked readers/writers with err.
func (rc *ReliableChannel) CloseWithError(err error) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.closeWithErrorLocked(err)
}

func (rc *ReliableChannel) closeWithErrorLocked(err error) {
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

func (rc *ReliableChannel) closedErrLocked() error {
	if rc.closeErr != nil {
		return rc.closeErr
	}
	return net.ErrClosed
}

func (rc *ReliableChannel) processAcksLocked(acks []uint32) {
	if len(rc.sendQueue) == 0 {
		return
	}
	ackSet := make(map[uint32]struct{}, len(acks))
	for _, id := range acks {
		ackSet[id] = struct{}{}
	}
	kept := rc.sendQueue[:0]
	for _, entry := range rc.sendQueue {
		if _, acked := ackSet[entry.packetID]; !acked {
			kept = append(kept, entry)
		}
	}
	if len(kept) != len(rc.sendQueue) {
		rc.sendQueue = kept
		signalChan(rc.writeSig)
	}
}

func (rc *ReliableChannel) queueAckLocked(id uint32) {
	for _, existing := range rc.pendingAcks {
		if existing == id {
			return
		}
	}
	rc.pendingAcks = append(rc.pendingAcks, id)
}

func (rc *ReliableChannel) takeAcksLocked(max int) []uint32 {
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

func (rc *ReliableChannel) transmitEntryLocked(entry *reliableEntry, now time.Time) error {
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

func (rc *ReliableChannel) flushAcksLocked() error {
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

func (rc *ReliableChannel) promotePendingLocked(now time.Time) error {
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

// --- net.Conn implementation for crypto/tls ---

func (rc *ReliableChannel) Read(p []byte) (int, error) {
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

		var timerCh <-chan time.Time
		var timer *time.Timer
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

func (rc *ReliableChannel) Write(p []byte) (int, error) {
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

			var timerCh <-chan time.Time
			var timer *time.Timer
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

func (rc *ReliableChannel) Close() error {
	rc.CloseWithError(net.ErrClosed)
	return nil
}

func (rc *ReliableChannel) LocalAddr() net.Addr  { return dummyAddr("ovpn-local") }
func (rc *ReliableChannel) RemoteAddr() net.Addr { return dummyAddr("ovpn-remote") }

func (rc *ReliableChannel) SetDeadline(t time.Time) error {
	rc.mu.Lock()
	rc.readDeadline = t
	rc.writeDeadline = t
	rc.mu.Unlock()
	signalChan(rc.readSig)
	signalChan(rc.writeSig)
	return nil
}

func (rc *ReliableChannel) SetReadDeadline(t time.Time) error {
	rc.mu.Lock()
	rc.readDeadline = t
	rc.mu.Unlock()
	signalChan(rc.readSig)
	return nil
}

func (rc *ReliableChannel) SetWriteDeadline(t time.Time) error {
	rc.mu.Lock()
	rc.writeDeadline = t
	rc.mu.Unlock()
	signalChan(rc.writeSig)
	return nil
}

type dummyAddr string

func (d dummyAddr) Network() string { return "ovpn" }
func (d dummyAddr) String() string  { return string(d) }

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func signalChan(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
