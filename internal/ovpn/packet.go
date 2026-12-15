package ovpn

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

// OpenVPN packet opcodes (top 5 bits of byte 0).
const (
	OpcodeControlHardResetClientV1 uint8 = 1
	OpcodeControlHardResetServerV1 uint8 = 2
	OpcodeControlSoftResetV1       uint8 = 3
	OpcodeControlV1                uint8 = 4
	OpcodeAckV1                    uint8 = 5
	OpcodeDataV1                   uint8 = 6
	OpcodeControlHardResetClientV2 uint8 = 7
	OpcodeControlHardResetServerV2 uint8 = 8
	OpcodeDataV2                   uint8 = 9
)

// SessionID is the 64-bit OpenVPN control-channel session identifier.
type SessionID [8]byte

// NewSessionID generates a cryptographically random non-zero 8-byte session ID.
func NewSessionID() (SessionID, error) {
	var sid SessionID
	for {
		if _, err := rand.Read(sid[:]); err != nil {
			return sid, fmt.Errorf("generate session id: %w", err)
		}
		if sid != (SessionID{}) {
			return sid, nil
		}
	}
}

// IsZero reports whether the SessionID is all zeroes.
func (s SessionID) IsZero() bool {
	return s == (SessionID{})
}

// PeekHeader inspects the first byte of an OpenVPN packet, returning its opcode and key_id.
func PeekHeader(raw []byte) (opcode uint8, keyID uint8, ok bool) {
	if len(raw) == 0 {
		return 0, 0, false
	}
	return raw[0] >> 3, raw[0] & 0x07, true
}

// ControlPacket represents a parsed OpenVPN control-channel or ACK packet.
type ControlPacket struct {
	Opcode          uint8
	KeyID           uint8
	SessionID       SessionID
	AckPacketIDs    []uint32
	RemoteSessionID SessionID // Valid only when len(AckPacketIDs) > 0.
	MessagePacketID uint32    // Valid only when Opcode != OpcodeAckV1.
	Payload         []byte    // Valid only when Opcode != OpcodeAckV1.
}

// Marshal serializes a ControlPacket into OpenVPN wire format.
func (p *ControlPacket) Marshal() ([]byte, error) {
	if p.Opcode == OpcodeDataV1 || p.Opcode == OpcodeDataV2 || p.Opcode > 31 {
		return nil, fmt.Errorf("invalid control opcode %d", p.Opcode)
	}
	if p.KeyID > 7 {
		return nil, fmt.Errorf("invalid key id %d", p.KeyID)
	}
	if len(p.AckPacketIDs) > 255 {
		return nil, fmt.Errorf("too many ack packet IDs: %d", len(p.AckPacketIDs))
	}

	size := 1 + 8 + 1 // header + local session_id + ack_len
	if len(p.AckPacketIDs) > 0 {
		size += 4*len(p.AckPacketIDs) + 8 // ack IDs + remote session_id
	}
	if p.Opcode != OpcodeAckV1 {
		size += 4 + len(p.Payload) // message_packet_id + payload
	}

	buf := make([]byte, size)
	pos := 0
	buf[pos] = (p.Opcode << 3) | (p.KeyID & 0x07)
	pos++

	copy(buf[pos:pos+8], p.SessionID[:])
	pos += 8

	buf[pos] = uint8(len(p.AckPacketIDs))
	pos++

	if len(p.AckPacketIDs) > 0 {
		for _, id := range p.AckPacketIDs {
			binary.BigEndian.PutUint32(buf[pos:pos+4], id)
			pos += 4
		}
		copy(buf[pos:pos+8], p.RemoteSessionID[:])
		pos += 8
	}

	if p.Opcode != OpcodeAckV1 {
		binary.BigEndian.PutUint32(buf[pos:pos+4], p.MessagePacketID)
		pos += 4
		copy(buf[pos:], p.Payload)
	}

	return buf, nil
}

// ParseControlPacket parses an OpenVPN control or ACK packet from wire bytes.
func ParseControlPacket(raw []byte) (*ControlPacket, error) {
	if len(raw) < 10 {
		return nil, errors.New("control packet too short")
	}

	opcode := raw[0] >> 3
	keyID := raw[0] & 0x07
	if opcode == OpcodeDataV1 || opcode == OpcodeDataV2 {
		return nil, fmt.Errorf("expected control packet, got data opcode %d", opcode)
	}

	p := &ControlPacket{
		Opcode: opcode,
		KeyID:  keyID,
	}
	pos := 1
	copy(p.SessionID[:], raw[pos:pos+8])
	pos += 8

	ackLen := int(raw[pos])
	pos++

	if ackLen > 0 {
		needed := ackLen*4 + 8
		if len(raw)-pos < needed {
			return nil, fmt.Errorf("control packet truncated in ack array (need %d, have %d)", needed, len(raw)-pos)
		}
		p.AckPacketIDs = make([]uint32, ackLen)
		for i := 0; i < ackLen; i++ {
			p.AckPacketIDs[i] = binary.BigEndian.Uint32(raw[pos : pos+4])
			pos += 4
		}
		copy(p.RemoteSessionID[:], raw[pos:pos+8])
		pos += 8
	}

	if opcode != OpcodeAckV1 {
		if len(raw)-pos < 4 {
			return nil, errors.New("control packet missing message_packet_id")
		}
		p.MessagePacketID = binary.BigEndian.Uint32(raw[pos : pos+4])
		pos += 4
		if pos < len(raw) {
			p.Payload = make([]byte, len(raw)-pos)
			copy(p.Payload, raw[pos:])
		}
	}

	return p, nil
}
