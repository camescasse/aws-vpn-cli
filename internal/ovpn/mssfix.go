package ovpn

import (
	"encoding/binary"
	"math/bits"
)

// ClampTCPMSS inspects an IPv4 or IPv6 packet in place and clamps the TCP MSS option
// on SYN packets to maxMSS if it exceeds maxMSS, updating the TCP checksum incrementally
// per RFC 1624. This prevents path-MTU blackholes on lower-MTU Wi-Fi/cellular links.
func ClampTCPMSS(pkt []byte, maxMSS uint16) {
	if maxMSS == 0 || len(pkt) < 20 {
		return
	}

	version := pkt[0] >> 4
	var tcpOffset int
	switch version {
	case 4:
		ihl := int(pkt[0]&0x0F) * 4
		if ihl < 20 || len(pkt) < ihl+20 {
			return
		}
		// Only handle non-fragmented TCP (proto 6).
		if pkt[9] != 6 {
			return
		}
		fragOff := binary.BigEndian.Uint16(pkt[6:8]) & 0x1FFF
		if fragOff != 0 {
			return
		}
		tcpOffset = ihl

	case 6:
		if len(pkt) < 40+20 {
			return
		}
		// Fast path: Next Header == TCP (6).
		if pkt[6] != 6 {
			return
		}
		tcpOffset = 40

	default:
		return
	}

	tcp := pkt[tcpOffset:]
	// SYN flag is bit 1 (0x02) of byte 13.
	if tcp[13]&0x02 == 0 {
		return
	}
	dataOff := int(tcp[12]>>4) * 4
	if dataOff <= 20 || len(tcp) < dataOff {
		return
	}

	// Walk TCP options looking for MSS (kind=2, len=4).
	opts := tcp[20:dataOff]
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 { // EOL
			break
		}
		if kind == 1 { // NOP
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			break
		}
		if kind == 2 && optLen == 4 {
			oldMSS := binary.BigEndian.Uint16(opts[i+2 : i+4])
			if oldMSS > maxMSS {
				binary.BigEndian.PutUint16(opts[i+2:i+4], maxMSS)
				// RFC 1624 incremental checksum update. If the option starts at an odd
				// byte offset (e.g. preceded by a single NOP), the 16-bit MSS field
				// straddles two 16-bit checksum words, so swap its bytes in 1's-complement math.
				oldWord, newWord := oldMSS, maxMSS
				if i%2 == 1 {
					oldWord = bits.RotateLeft16(oldWord, 8)
					newWord = bits.RotateLeft16(newWord, 8)
				}
				oldCsum := binary.BigEndian.Uint16(tcp[16:18])
				newCsum := rfc1624Update16(oldCsum, oldWord, newWord)
				binary.BigEndian.PutUint16(tcp[16:18], newCsum)
			}
			return
		}
		i += optLen
	}
}

func rfc1624Update16(oldCsum, oldVal, newVal uint16) uint16 {
	// HC' = ~(~HC + ~m + m')
	sum := uint32(^oldCsum) + uint32(^oldVal) + uint32(newVal)
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}
