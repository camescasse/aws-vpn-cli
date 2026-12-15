package ovpn

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

const aeadTagSize = 16

// KeepalivePingPayload is the 16-byte OpenVPN data-channel ping magic payload.
var KeepalivePingPayload = [16]byte{
	0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb,
	0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
}

// IsKeepalivePing reports whether a decrypted data-channel payload is an OpenVPN ping packet.
func IsKeepalivePing(payload []byte) bool {
	return len(payload) == len(KeepalivePingPayload) && bytes.Equal(payload, KeepalivePingPayload[:])
}

// DataChannelKey handles AEAD encryption, decryption, and anti-replay for a single key_id.
type DataChannelKey struct {
	keyID     uint8
	usePeerID bool
	peerID    uint32
	cipherName string

	encAEAD       cipher.AEAD
	encImplicitIV [8]byte
	decAEAD       cipher.AEAD
	decImplicitIV [8]byte

	encMu     sync.Mutex
	sendSeq   uint32

	decMu     sync.Mutex
	replay    replayWindow
}

// NewDataChannelKey constructs a DataChannelKey for AES-256-GCM, AES-128-GCM, or CHACHA20-POLY1305.
func NewDataChannelKey(keyID uint8, cipherName string, km KeyMaterial, usePeerID bool, peerID uint32) (*DataChannelKey, error) {
	encAEAD, err := newAEAD(cipherName, km.EncryptCipherKey[:])
	if err != nil {
		return nil, fmt.Errorf("init encrypt cipher: %w", err)
	}
	decAEAD, err := newAEAD(cipherName, km.DecryptCipherKey[:])
	if err != nil {
		return nil, fmt.Errorf("init decrypt cipher: %w", err)
	}

	k := &DataChannelKey{
		keyID:      keyID & 0x07,
		usePeerID:  usePeerID,
		peerID:     peerID & 0x00FFFFFF,
		cipherName: strings.ToUpper(strings.TrimSpace(cipherName)),
		encAEAD:    encAEAD,
		decAEAD:    decAEAD,
	}
	copy(k.encImplicitIV[:], km.EncryptHMACKey[:8])
	copy(k.decImplicitIV[:], km.DecryptHMACKey[:8])
	return k, nil
}

func newAEAD(cipherName string, rawKey []byte) (cipher.AEAD, error) {
	switch strings.ToUpper(strings.TrimSpace(cipherName)) {
	case "AES-256-GCM":
		blk, err := aes.NewCipher(rawKey[:32])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	case "AES-128-GCM":
		blk, err := aes.NewCipher(rawKey[:16])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	case "CHACHA20-POLY1305":
		return chacha20poly1305.New(rawKey[:32])
	default:
		return nil, fmt.Errorf("unsupported AEAD cipher %q", cipherName)
	}
}

// KeyID returns the 3-bit key_id (0..7) for this key generation.
func (k *DataChannelKey) KeyID() uint8 { return k.keyID }

// CipherName returns the active AEAD cipher name.
func (k *DataChannelKey) CipherName() string { return k.cipherName }

// Encrypt seals plaintext into an OpenVPN P_DATA_V2 (if peer-id is enabled) or P_DATA_V1 packet.
//
// Wire layout:
//   P_DATA_V2: [opcode|keyID (1B)][peerID (3B)][packetID (4B)][tag (16B)][ciphertext]
//              AAD = [opcode|keyID, peerID, packetID] (8 bytes)
//   P_DATA_V1: [opcode|keyID (1B)][packetID (4B)][tag (16B)][ciphertext]
//              AAD = [packetID] (4 bytes)
func (k *DataChannelKey) Encrypt(dst, plaintext []byte) ([]byte, error) {
	k.encMu.Lock()
	if k.sendSeq == 0xFFFFFFFF {
		k.encMu.Unlock()
		return nil, errors.New("data channel packet ID overflow")
	}
	k.sendSeq++
	pid := k.sendSeq
	k.encMu.Unlock()

	headerLen := 1
	if k.usePeerID {
		headerLen = 4
	}
	totalLen := headerLen + 4 + aeadTagSize + len(plaintext)
	if cap(dst) < totalLen {
		dst = make([]byte, totalLen)
	} else {
		dst = dst[:totalLen]
	}

	if k.usePeerID {
		dst[0] = (OpcodeDataV2 << 3) | k.keyID
		dst[1] = byte(k.peerID >> 16)
		dst[2] = byte(k.peerID >> 8)
		dst[3] = byte(k.peerID)
	} else {
		dst[0] = (OpcodeDataV1 << 3) | k.keyID
	}

	binary.BigEndian.PutUint32(dst[headerLen:headerLen+4], pid)

	var nonce [12]byte
	copy(nonce[0:4], dst[headerLen:headerLen+4])
	copy(nonce[4:12], k.encImplicitIV[:])

	var aad []byte
	if k.usePeerID {
		aad = dst[:headerLen+4] // 8 bytes: opcode|keyID + peerID + packetID
	} else {
		aad = dst[1 : headerLen+4] // 4 bytes: packetID only
	}

	// Go's AEAD.Seal appends the 16-byte tag AFTER the ciphertext, whereas OpenVPN places
	// the 16-byte tag BEFORE the ciphertext. Seal into dst[headerLen+4:] then move the tag in place.
	ctAndTag := k.encAEAD.Seal(dst[headerLen+4:headerLen+4], nonce[:], plaintext, aad)
	ctLen := len(plaintext)
	var tag [aeadTagSize]byte
	copy(tag[:], ctAndTag[ctLen:ctLen+aeadTagSize])
	copy(dst[headerLen+4+aeadTagSize:], ctAndTag[:ctLen])
	copy(dst[headerLen+4:headerLen+4+aeadTagSize], tag[:])

	return dst, nil
}

// Decrypt authenticates, decrypts, and replay-checks an incoming P_DATA_V2 or P_DATA_V1 packet.
func (k *DataChannelKey) Decrypt(dst, packet []byte) ([]byte, error) {
	if len(packet) == 0 {
		return nil, errors.New("empty data packet")
	}

	opcode := packet[0] >> 3
	keyID := packet[0] & 0x07
	if keyID != k.keyID {
		return nil, fmt.Errorf("data packet key_id %d != expected %d", keyID, k.keyID)
	}

	var (
		headerLen int
		aad       []byte
	)
	switch opcode {
	case OpcodeDataV2:
		headerLen = 4
		if len(packet) < headerLen+4+aeadTagSize {
			return nil, errors.New("truncated P_DATA_V2 packet")
		}
		aad = packet[:8]
	case OpcodeDataV1:
		headerLen = 1
		if len(packet) < headerLen+4+aeadTagSize {
			return nil, errors.New("truncated P_DATA_V1 packet")
		}
		aad = packet[1:5]
	default:
		return nil, fmt.Errorf("unexpected opcode %d for data decrypt", opcode)
	}

	pidBytes := packet[headerLen : headerLen+4]
	pid := binary.BigEndian.Uint32(pidBytes)
	if pid == 0 {
		return nil, errors.New("data packet has invalid packet_id 0")
	}

	var nonce [12]byte
	copy(nonce[0:4], pidBytes)
	copy(nonce[4:12], k.decImplicitIV[:])

	tag := packet[headerLen+4 : headerLen+4+aeadTagSize]
	ct := packet[headerLen+4+aeadTagSize:]

	// Reassemble [ciphertext][tag] for Go's AEAD.Open without mutating the input packet slice.
	combined := make([]byte, len(ct)+aeadTagSize)
	copy(combined, ct)
	copy(combined[len(ct):], tag)

	plain, err := k.decAEAD.Open(dst[:0], nonce[:], combined, aad)
	if err != nil {
		return nil, fmt.Errorf("data packet AEAD auth failed: %w", err)
	}

	// Perform anti-replay check only AFTER AEAD authentication succeeds.
	k.decMu.Lock()
	ok := k.replay.checkAndUpdate(pid)
	k.decMu.Unlock()
	if !ok {
		return nil, fmt.Errorf("replayed data packet_id %d", pid)
	}

	return plain, nil
}

// replayWindow implements a 256-packet sliding anti-replay bitmap window.
type replayWindow struct {
	highest uint32
	bitmap  [4]uint64 // 256 bits covering [highest-255 .. highest]
}

func (w *replayWindow) checkAndUpdate(seq uint32) bool {
	if seq == 0 {
		return false
	}
	if w.highest == 0 {
		w.highest = seq
		w.bitmap[0] = 1
		return true
	}
	if seq > w.highest {
		shift := seq - w.highest
		w.shiftLeft(shift)
		w.highest = seq
		w.bitmap[0] |= 1
		return true
	}

	diff := w.highest - seq
	if diff >= 256 {
		return false
	}
	word := diff / 64
	bit := uint64(1) << (diff % 64)
	if w.bitmap[word]&bit != 0 {
		return false
	}
	w.bitmap[word] |= bit
	return true
}

func (w *replayWindow) shiftLeft(shift uint32) {
	if shift >= 256 {
		w.bitmap = [4]uint64{}
		return
	}
	wordShift := shift / 64
	bitShift := shift % 64
	var next [4]uint64
	for i := int(3); i >= 0; i-- {
		src := i - int(wordShift)
		if src < 0 {
			continue
		}
		v := w.bitmap[src] << bitShift
		if bitShift > 0 && src-1 >= 0 {
			v |= w.bitmap[src-1] >> (64 - bitShift)
		}
		next[i] = v
	}
	w.bitmap = next
}
