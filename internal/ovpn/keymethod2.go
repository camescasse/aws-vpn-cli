package ovpn

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"runtime"
	"strings"
)

const (
	keyMethod2        = 2
	keyMethodMask     = 0x0F
	keyExpansionLabel = "OpenVPN key expansion"
	masterSecretLabel = "OpenVPN master secret"
	tlsEKMLabel       = "EXPORTER-OpenVPN-datakeys"
	key2TotalBytes    = 256

	// IV_PROTO bitmask flags (from OpenVPN ssl.h).
	ivProtoDataV2       = 1 << 1 // 2: P_DATA_V2 support
	ivProtoRequestPush  = 1 << 2 // 4: server may send PUSH_REPLY proactively
	ivProtoTLSKeyExport = 1 << 3 // 8: RFC 5705 TLS key material exporter
	ivProtoCCExitNotify = 1 << 7 // 128: control-channel EXIT notification
)

// KeySourceClient holds the client's Key Method 2 entropy.
type KeySourceClient struct {
	PreMaster [48]byte
	Random1   [32]byte
	Random2   [32]byte
}

// KeySourceServer holds the server's Key Method 2 entropy.
type KeySourceServer struct {
	Random1  [32]byte
	Random2  [32]byte
	Options  string
	PeerInfo string
}

// KeyMaterial holds the derived 256-byte OpenVPN key2 block split into client-send
// (encrypt) and server-send (decrypt) raw key + implicit IV material.
type KeyMaterial struct {
	EncryptCipherKey [64]byte // key2[0:64]
	EncryptHMACKey   [64]byte // key2[64:128] (first 8 bytes used as AEAD implicit IV)
	DecryptCipherKey [64]byte // key2[128:192]
	DecryptHMACKey   [64]byte // key2[192:256] (first 8 bytes used as AEAD implicit IV)
}

// NewKeySourceClient generates cryptographically random Key Method 2 entropy.
func NewKeySourceClient() (KeySourceClient, error) {
	var ks KeySourceClient
	if _, err := rand.Read(ks.PreMaster[:]); err != nil {
		return ks, fmt.Errorf("generate pre_master: %w", err)
	}
	if _, err := rand.Read(ks.Random1[:]); err != nil {
		return ks, fmt.Errorf("generate random1: %w", err)
	}
	if _, err := rand.Read(ks.Random2[:]); err != nil {
		return ks, fmt.Errorf("generate random2: %w", err)
	}
	return ks, nil
}

// BuildLocalOptions formats the OpenVPN V4 OCC options string sent in Key Method 2.
func BuildLocalOptions(cfg *Config, ep ResolvedEndpoint) string {
	protoStr := "UDPv4"
	switch {
	case ep.Proto.IsTCP() && ep.AddrPort.Addr().Is6():
		protoStr = "TCPv6_CLIENT"
	case ep.Proto.IsTCP():
		protoStr = "TCPv4_CLIENT"
	case ep.AddrPort.Addr().Is6():
		protoStr = "UDPv6"
	}

	cipherName := "AES-256-GCM"
	keyBits := 256
	if ciphers := cfg.AllowedCiphers(); len(ciphers) > 0 {
		cipherName = ciphers[0]
		if cipherName == "AES-128-GCM" {
			keyBits = 128
		}
	}

	tunMTU := cfg.TunMTU
	if tunMTU <= 0 {
		tunMTU = 1500
	}

	return fmt.Sprintf(
		"V4,dev-type tun,link-mtu %d,tun-mtu %d,proto %s,cipher %s,auth [null-digest],keysize %d,key-method 2,tls-client",
		tunMTU+50, tunMTU, protoStr, cipherName, keyBits,
	)
}

// BuildPeerInfo builds the newline-delimited IV_* peer info block for Key Method 2.
func BuildPeerInfo(cfg *Config, versionStr string) string {
	plat := runtime.GOOS
	if plat == "darwin" {
		plat = "mac"
	}
	if versionStr == "" {
		versionStr = "aws-vpn-cli"
	}

	ivProto := ivProtoDataV2 | ivProtoRequestPush | ivProtoTLSKeyExport | ivProtoCCExitNotify

	var b strings.Builder
	b.WriteString("IV_VER=2.6.0\n")
	b.WriteString("IV_PLAT=" + plat + "\n")
	b.WriteString("IV_TCPNL=1\n")
	b.WriteString("IV_NCP=2\n")
	b.WriteString("IV_CIPHERS=" + strings.Join(cfg.AllowedCiphers(), ":") + "\n")
	fmt.Fprintf(&b, "IV_PROTO=%d\n", ivProto)
	b.WriteString("IV_GUI_VER=aws-vpn-cli_" + versionStr + "\n")
	return b.String()
}

// MarshalKeyMethod2Client serializes the standard OpenVPN client Key Method 2 payload
// (leading uint32(0) + uint16 big-endian string length prefixes).
func MarshalKeyMethod2Client(ks KeySourceClient, options, username, password, peerInfo string) ([]byte, error) {
	return marshalKeyMethod2Client(ks, options, username, password, peerInfo, false)
}

// MarshalKeyMethod2ClientAWS serializes the AWS Client VPN extended Key Method 2 payload
// required for SAML federated authentication (large CRV1 SAMLResponse assertions > 2 KiB).
// Matches AWS's patched OpenVPN ssl.c:
//   - options, username, password, peer_info use 4-byte big-endian uint32 length prefixes
//   - bytes [0:4] contain the total message length as a little-endian uint32.
func MarshalKeyMethod2ClientAWS(ks KeySourceClient, options, username, password, peerInfo string) ([]byte, error) {
	return marshalKeyMethod2Client(ks, options, username, password, peerInfo, true)
}

func marshalKeyMethod2Client(ks KeySourceClient, options, username, password, peerInfo string, awsExtended bool) ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(4 + 1 + 48 + 32 + 32 + len(options) + len(username) + len(password) + len(peerInfo) + 32)

	// Placeholder 4-byte prefix (0 for standard OpenVPN, total LE length for AWS extended) + key_method(2).
	buf.Write([]byte{0, 0, 0, 0, keyMethod2})
	buf.Write(ks.PreMaster[:])
	buf.Write(ks.Random1[:])
	buf.Write(ks.Random2[:])

	writeStr := writeOVPNString
	if awsExtended {
		writeStr = writeOVPNString32
	}

	if err := writeStr(&buf, options); err != nil {
		return nil, fmt.Errorf("write options: %w", err)
	}
	if err := writeStr(&buf, username); err != nil {
		return nil, fmt.Errorf("write username: %w", err)
	}
	if err := writeStr(&buf, password); err != nil {
		return nil, fmt.Errorf("write password: %w", err)
	}
	if err := writeStr(&buf, peerInfo); err != nil {
		return nil, fmt.Errorf("write peer_info: %w", err)
	}

	out := buf.Bytes()
	if awsExtended {
		binary.LittleEndian.PutUint32(out[0:4], uint32(len(out)))
	}
	return out, nil
}

// ReadKeyMethod2Server parses the server's Key Method 2 payload from the TLS stream.
func ReadKeyMethod2Server(r io.Reader) (*KeySourceServer, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, fmt.Errorf("read key_method_2 header: %w", err)
	}
	method := header[4] & keyMethodMask
	if method != keyMethod2 {
		return nil, fmt.Errorf("unsupported server key method %d", method)
	}

	out := &KeySourceServer{}
	if _, err := io.ReadFull(r, out.Random1[:]); err != nil {
		return nil, fmt.Errorf("read server random1: %w", err)
	}
	if _, err := io.ReadFull(r, out.Random2[:]); err != nil {
		return nil, fmt.Errorf("read server random2: %w", err)
	}

	opts, err := readOVPNString(r)
	if err != nil {
		return nil, fmt.Errorf("read server options: %w", err)
	}
	out.Options = opts

	// Server key_method_2_write always follows options with username, password, and peer_info
	// (each encoded as uint16(0) when empty).
	if _, err := readOVPNString(r); err != nil {
		return nil, fmt.Errorf("read server username field: %w", err)
	}
	if _, err := readOVPNString(r); err != nil {
		return nil, fmt.Errorf("read server password field: %w", err)
	}
	peerInfo, err := readOVPNString(r)
	if err != nil {
		return nil, fmt.Errorf("read server peer_info field: %w", err)
	}
	out.PeerInfo = peerInfo

	return out, nil
}

// DeriveKeysPRF computes the 256-byte OpenVPN Key Method 2 key expansion using the
// RFC 2246 TLS 1.0 PRF (MD5 XOR SHA1).
func DeriveKeysPRF(client KeySourceClient, server KeySourceServer, clientSID, serverSID SessionID) KeyMaterial {
	master := openvpnPRF(
		client.PreMaster[:],
		masterSecretLabel,
		client.Random1[:],
		server.Random1[:],
		nil, nil,
		48,
	)
	raw := openvpnPRF(
		master,
		keyExpansionLabel,
		client.Random2[:],
		server.Random2[:],
		&clientSID,
		&serverSID,
		key2TotalBytes,
	)
	// Wipe intermediate master secret.
	clear(master)
	return splitKey2(raw)
}

// DeriveKeysEKM derives the 256-byte OpenVPN key2 block using RFC 5705 TLS Keying Material Exporter
// when the server negotiates `key-derivation tls-ekm`.
func DeriveKeysEKM(state tls.ConnectionState) (KeyMaterial, error) {
	raw, err := state.ExportKeyingMaterial(tlsEKMLabel, nil, key2TotalBytes)
	if err != nil {
		return KeyMaterial{}, fmt.Errorf("export TLS keying material: %w", err)
	}
	return splitKey2(raw), nil
}

func splitKey2(raw []byte) KeyMaterial {
	var km KeyMaterial
	copy(km.EncryptCipherKey[:], raw[0:64])
	copy(km.EncryptHMACKey[:], raw[64:128])
	copy(km.DecryptCipherKey[:], raw[128:192])
	copy(km.DecryptHMACKey[:], raw[192:256])
	return km
}

// openvpnPRF implements OpenVPN's openvpn_PRF (RFC 2246 TLS 1.0 PRF).
func openvpnPRF(secret []byte, label string, clientSeed, serverSeed []byte, clientSID, serverSID *SessionID, outLen int) []byte {
	seedLen := len(label) + len(clientSeed) + len(serverSeed)
	if clientSID != nil {
		seedLen += len(clientSID)
	}
	if serverSID != nil {
		seedLen += len(serverSID)
	}

	seed := make([]byte, 0, seedLen)
	seed = append(seed, label...)
	seed = append(seed, clientSeed...)
	seed = append(seed, serverSeed...)
	if clientSID != nil {
		seed = append(seed, clientSID[:]...)
	}
	if serverSID != nil {
		seed = append(seed, serverSID[:]...)
	}

	half := (len(secret) + 1) / 2
	s1 := secret[:half]
	s2 := secret[len(secret)-half:]

	pMD5 := pHash(md5.New, s1, seed, outLen)
	pSHA1 := pHash(sha1.New, s2, seed, outLen)

	out := make([]byte, outLen)
	for i := 0; i < outLen; i++ {
		out[i] = pMD5[i] ^ pSHA1[i]
	}
	return out
}

func pHash(hFn func() hash.Hash, secret, seed []byte, outLen int) []byte {
	out := make([]byte, 0, outLen+32)
	a := seed // A(0) = seed

	for len(out) < outLen {
		// A(i) = HMAC(secret, A(i-1))
		macA := hmac.New(hFn, secret)
		macA.Write(a)
		a = macA.Sum(nil)

		// HMAC(secret, A(i) || seed)
		mac := hmac.New(hFn, secret)
		mac.Write(a)
		mac.Write(seed)
		out = mac.Sum(out)
	}
	return out[:outLen]
}

func writeOVPNString(w *bytes.Buffer, s string) error {
	if len(s) == 0 {
		w.Write([]byte{0, 0})
		return nil
	}
	totalLen := len(s) + 1 // includes NUL terminator
	if totalLen > 0xFFFF {
		return fmt.Errorf("string length %d exceeds uint16 max", totalLen)
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(totalLen))
	w.Write(lenBuf[:])
	w.WriteString(s)
	w.WriteByte(0)
	return nil
}

func writeOVPNString32(w *bytes.Buffer, s string) error {
	if len(s) == 0 {
		w.Write([]byte{0, 0, 0, 0})
		return nil
	}
	totalLen := len(s) + 1 // includes NUL terminator
	if totalLen > (1 << 18) {
		return fmt.Errorf("string length %d exceeds AWS Client VPN 256 KiB limit", totalLen)
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(totalLen))
	w.Write(lenBuf[:])
	w.WriteString(s)
	w.WriteByte(0)
	return nil
}

func readOVPNString(r io.Reader) (string, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return "", err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n == 0 {
		return "", nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	if buf[len(buf)-1] != 0 {
		return "", errors.New("openvpn string missing NUL terminator")
	}
	return string(buf[:len(buf)-1]), nil
}

func readOVPNString32(r io.Reader) (string, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return "", err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 {
		return "", nil
	}
	if n > (1 << 18) {
		return "", fmt.Errorf("aws openvpn string length %d exceeds 256 KiB limit", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	if buf[len(buf)-1] != 0 {
		return "", errors.New("aws openvpn string missing NUL terminator")
	}
	return string(buf[:len(buf)-1]), nil
}
