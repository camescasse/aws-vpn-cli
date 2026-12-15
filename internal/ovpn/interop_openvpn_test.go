//go:build interop

package ovpn

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// ============================================================================
// Ephemeral PKI & Real OpenVPN Process Harness
// ============================================================================

type interopPKIOptions struct {
	ServerSubject pkix.Name
	ServerEKU     []x509.ExtKeyUsage // Defaults to ServerAuth.
	ClientCN      string
	KeyPassphrase string // Passphrase for legacy RFC 1423 encrypted client key.
}

type interopPKI struct {
	dir              string
	caPath           string
	serverCertPath   string
	serverKeyPath    string
	caPEM            []byte
	clientCertPEM    []byte
	clientKeyPEM     []byte
	clientEncKeyPEM  []byte
	serverSubject    pkix.Name
	serverCommonName string
}

func newInteropPKI(t *testing.T, opts interopPKIOptions) *interopPKI {
	t.Helper()

	if opts.ServerSubject.CommonName == "" {
		opts.ServerSubject = pkix.Name{
			Country:      []string{"US"},
			Organization: []string{"Interop Test Org"},
			CommonName:   "vpn-interop-server.test.internal",
		}
	}
	if opts.ServerEKU == nil {
		opts.ServerEKU = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if opts.ClientCN == "" {
		opts.ClientCN = "vpn-interop-client.test.internal"
	}
	if opts.KeyPassphrase == "" {
		opts.KeyPassphrase = "interop-passphrase-123!"
	}

	now := time.Now().Add(-time.Hour)
	expiry := now.Add(24 * time.Hour)

	// Generate ECDSA P-256 CA.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caPubBytes, err := x509.MarshalPKIXPublicKey(&caKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal CA pubkey: %v", err)
	}
	caSKI := sha1.Sum(caPubBytes)

	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "OpenVPN Interop Test CA", Organization: []string{"Interop Test Org"}},
		NotBefore:             now,
		NotAfter:              expiry,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          caSKI[:],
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

	// Generate ECDSA P-256 Server cert/key.
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvPubBytes, err := x509.MarshalPKIXPublicKey(&srvKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal server pubkey: %v", err)
	}
	srvSKI := sha1.Sum(srvPubBytes)

	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               opts.ServerSubject,
		NotBefore:             now,
		NotAfter:              expiry,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           opts.ServerEKU,
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          srvSKI[:],
		AuthorityKeyId:        caSKI[:],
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

	// Generate ECDSA P-256 Client cert/key (unencrypted + legacy RFC 1423 encrypted).
	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	cliPubBytes, err := x509.MarshalPKIXPublicKey(&cliKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal client pubkey: %v", err)
	}
	cliSKI := sha1.Sum(cliPubBytes)

	cliTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: opts.ClientCN, Organization: []string{"Interop Test Org"}},
		NotBefore:             now,
		NotAfter:              expiry,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          cliSKI[:],
		AuthorityKeyId:        caSKI[:],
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

	//nolint:staticcheck // Deliberately testing legacy RFC 1423 PEM encrypted keys.
	encBlock, err := x509.EncryptPEMBlock(rand.Reader, "EC PRIVATE KEY", cliKeyDER, []byte(opts.KeyPassphrase), x509.PEMCipherAES256)
	if err != nil {
		t.Fatalf("encrypt client key PEM: %v", err)
	}
	cliEncKeyPEM := pem.EncodeToMemory(encBlock)

	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	srvCertPath := filepath.Join(dir, "server.crt")
	srvKeyPath := filepath.Join(dir, "server.key")

	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	if err := os.WriteFile(srvCertPath, srvCertPEM, 0o600); err != nil {
		t.Fatalf("write server.crt: %v", err)
	}
	if err := os.WriteFile(srvKeyPath, srvKeyPEM, 0o600); err != nil {
		t.Fatalf("write server.key: %v", err)
	}

	return &interopPKI{
		dir:              dir,
		caPath:           caPath,
		serverCertPath:   srvCertPath,
		serverKeyPath:    srvKeyPath,
		caPEM:            caPEM,
		clientCertPEM:    cliCertPEM,
		clientKeyPEM:     cliKeyPEM,
		clientEncKeyPEM:  cliEncKeyPEM,
		serverSubject:    opts.ServerSubject,
		serverCommonName: opts.ServerSubject.CommonName,
	}
}

type interopServerOpts struct {
	Proto      string   // e.g. "udp4", "tcp4-server", "udp6"
	BindAddr   string   // e.g. "127.0.0.1", "::1"
	ExtraLines []string // Extra OpenVPN server config directives
}

type interopServer struct {
	t       *testing.T
	port    uint16
	addr    string
	proto   string
	cfgText string
	cmd     *exec.Cmd

	logMu  sync.Mutex
	logBuf bytes.Buffer
	doneCh chan error
}

func startInteropServer(t *testing.T, pki *interopPKI, opts interopServerOpts) *interopServer {
	t.Helper()

	ovpnBin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatalf("openvpn binary not found in PATH: %v", err)
	}

	if opts.Proto == "" {
		opts.Proto = "udp4"
	}
	if opts.BindAddr == "" {
		opts.BindAddr = "127.0.0.1"
	}

	var lastLogs string
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		port, err := reserveEphemeralPort(opts.Proto, opts.BindAddr)
		if err != nil {
			t.Fatalf("reserve ephemeral port (%s %s): %v", opts.Proto, opts.BindAddr, err)
		}

		srv, startErr := launchOpenVPNOnce(t, ovpnBin, pki, opts, port)
		if startErr == nil {
			return srv
		}
		lastErr = startErr
		if srv != nil {
			lastLogs = srv.Logs()
		}
		// Retry only if the ephemeral port was grabbed concurrently.
		if strings.Contains(lastLogs, "Address already in use") || strings.Contains(lastLogs, "Socket bind failed") {
			continue
		}
		t.Fatalf("start openvpn server failed: %v\n--- server config ---\n%s\n--- openvpn logs ---\n%s",
			startErr, srv.cfgText, lastLogs)
	}
	t.Fatalf("start openvpn server failed after retries: %v\n--- openvpn logs ---\n%s", lastErr, lastLogs)
	return nil
}

func launchOpenVPNOnce(t *testing.T, ovpnBin string, pki *interopPKI, opts interopServerOpts, port uint16) (*interopServer, error) {
	t.Helper()

	var cfg strings.Builder
	cfg.WriteString("dev null\n")
	cfg.WriteString("ignore-unknown-option disable-dco\n")
	cfg.WriteString("disable-dco\n")
	cfg.WriteString("ifconfig-noexec\n")
	cfg.WriteString("route-noexec\n")
	cfg.WriteString("verb 3\n")
	cfg.WriteString("dh none\n")
	fmt.Fprintf(&cfg, "ca %s\n", pki.caPath)
	fmt.Fprintf(&cfg, "cert %s\n", pki.serverCertPath)
	fmt.Fprintf(&cfg, "key %s\n", pki.serverKeyPath)
	fmt.Fprintf(&cfg, "local %s\n", opts.BindAddr)
	fmt.Fprintf(&cfg, "port %d\n", port)
	fmt.Fprintf(&cfg, "proto %s\n", opts.Proto)
	cfg.WriteString("persist-tun\n")
	for _, line := range opts.ExtraLines {
		cfg.WriteString(line)
		cfg.WriteByte('\n')
	}

	cfgPath := filepath.Join(t.TempDir(), "server.conf")
	if err := os.WriteFile(cfgPath, []byte(cfg.String()), 0o600); err != nil {
		return nil, fmt.Errorf("write server.conf: %w", err)
	}

	cmd := exec.Command(ovpnBin, "--config", cfgPath)
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create output pipe: %w", err)
	}
	cmd.Stdout = pw
	cmd.Stderr = pw

	srv := &interopServer{
		t:       t,
		port:    port,
		addr:    opts.BindAddr,
		proto:   opts.Proto,
		cfgText: cfg.String(),
		cmd:     cmd,
		doneCh:  make(chan error, 1),
	}

	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return srv, fmt.Errorf("exec openvpn: %w", err)
	}
	_ = pw.Close()

	readyCh := make(chan struct{})
	var readyOnce sync.Once
	readerDone := make(chan struct{})

	go func() {
		defer close(readerDone)
		defer pr.Close()
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			srv.logMu.Lock()
			srv.logBuf.WriteString(line)
			srv.logBuf.WriteByte('\n')
			srv.logMu.Unlock()
			if strings.Contains(line, "Initialization Sequence Completed") {
				readyOnce.Do(func() { close(readyCh) })
			}
		}
	}()

	go func() {
		waitErr := cmd.Wait()
		<-readerDone
		srv.doneCh <- waitErr
	}()

	stopChild := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
		select {
		case <-srv.doneCh:
		case <-time.After(2 * time.Second):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-srv.doneCh
		}
	}

	select {
	case <-readyCh:
		t.Cleanup(func() {
			stopChild()
			if t.Failed() {
				t.Logf("=== OpenVPN server config (%s %s:%d) ===\n%s", opts.Proto, opts.BindAddr, port, srv.cfgText)
				t.Logf("=== OpenVPN server logs (%s %s:%d) ===\n%s", opts.Proto, opts.BindAddr, port, srv.Logs())
			}
		})
		return srv, nil
	case exitErr := <-srv.doneCh:
		return srv, fmt.Errorf("openvpn exited before ready: %v", exitErr)
	case <-time.After(10 * time.Second):
		stopChild()
		return srv, errors.New("timed out waiting for openvpn Initialization Sequence Completed")
	}
}

func (s *interopServer) Logs() string {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	return s.logBuf.String()
}

func (s *interopServer) WaitForLog(substr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if strings.Contains(s.Logs(), substr) {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return strings.Contains(s.Logs(), substr)
}

func reserveEphemeralPort(proto, bindAddr string) (uint16, error) {
	isTCP := strings.HasPrefix(proto, "tcp")
	isV6 := strings.Contains(proto, "6") || strings.Contains(bindAddr, ":")
	hostPort := net.JoinHostPort(bindAddr, "0")

	if isTCP {
		netName := "tcp4"
		if isV6 {
			netName = "tcp6"
		}
		ln, err := net.Listen(netName, hostPort)
		if err != nil {
			return 0, err
		}
		port := uint16(ln.Addr().(*net.TCPAddr).Port)
		_ = ln.Close()
		return port, nil
	}

	netName := "udp4"
	if isV6 {
		netName = "udp6"
	}
	pc, err := net.ListenPacket(netName, hostPort)
	if err != nil {
		return 0, err
	}
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	_ = pc.Close()
	return port, nil
}

func assertNoServerCryptoErrors(t *testing.T, srv *interopServer) {
	t.Helper()
	logs := srv.Logs()
	badPatterns := []string{
		"AEAD Decrypt error",
		"Authenticate/Decrypt packet error",
		"cipher final failed",
		"TLS Error",
		"TLS handshake failed",
		"Assertion failed",
		"Exiting due to fatal error",
		"MULTI: bad source address",
		"Replay-window backtrack",
		"bad source address from client",
	}
	for _, pat := range badPatterns {
		if strings.Contains(logs, pat) {
			t.Errorf("OpenVPN server logged protocol/crypto error matching %q", pat)
		}
	}
}

type interopDebugCollector struct {
	mu   sync.Mutex
	msgs []string
}

func (d *interopDebugCollector) Record(msg string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.msgs = append(d.msgs, msg)
}

func (d *interopDebugCollector) Snapshot() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, len(d.msgs))
	copy(out, d.msgs)
	return out
}

func (d *interopDebugCollector) AssertNoDecryptErrors(t *testing.T) {
	t.Helper()
	for _, m := range d.Snapshot() {
		if strings.Contains(m, "decrypt failed") || strings.Contains(m, "dropped (no key)") {
			t.Errorf("client reported data-channel rx error: %s", m)
		}
	}
}

func (d *interopDebugCollector) WaitForMessage(substr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, m := range d.Snapshot() {
			if strings.Contains(m, substr) {
				return true
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func buildInteropClientConfig(t *testing.T, pki *interopPKI, proto, host string, port uint16, extraLines []string, includeCert bool, keyPEM []byte) *Config {
	t.Helper()
	var b strings.Builder
	b.WriteString("client\n")
	b.WriteString("dev tun\n")
	fmt.Fprintf(&b, "proto %s\n", proto)
	fmt.Fprintf(&b, "remote %s %d\n", host, port)
	b.WriteString("nobind\n")
	b.WriteString("remote-cert-tls server\n")
	for _, line := range extraLines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteString("<ca>\n")
	b.Write(pki.caPEM)
	b.WriteString("</ca>\n")
	if includeCert {
		b.WriteString("<cert>\n")
		b.Write(pki.clientCertPEM)
		b.WriteString("</cert>\n")
		b.WriteString("<key>\n")
		if len(keyPEM) > 0 {
			b.Write(keyPEM)
		} else {
			b.Write(pki.clientKeyPEM)
		}
		b.WriteString("</key>\n")
	}

	cfg, err := ParseConfig(b.String())
	if err != nil {
		t.Fatalf("ParseConfig failed: %v\nconfig:\n%s", err, b.String())
	}
	return cfg
}

// buildInteropIPv4UDPPacket builds a minimal valid 28-byte IPv4/UDP packet.
func buildInteropIPv4UDPPacket(src, dst netip.Addr) []byte {
	pkt := make([]byte, 28)
	pkt[0] = 0x45 // IPv4, IHL=5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP
	s4 := src.As4()
	d4 := dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])

	// Compute IPv4 header checksum.
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[10:12], ^uint16(sum))

	// Minimal 8-byte UDP header (srcPort=40000, dstPort=53, len=8, csum=0).
	binary.BigEndian.PutUint16(pkt[20:22], 40000)
	binary.BigEndian.PutUint16(pkt[22:24], 53)
	binary.BigEndian.PutUint16(pkt[24:26], 8)
	return pkt
}

// buildInteropIPv6UDPPacket builds a minimal valid 48-byte IPv6/UDP packet.
func buildInteropIPv6UDPPacket(src, dst netip.Addr) []byte {
	pkt := make([]byte, 48)
	pkt[0] = 0x60 // IPv6
	binary.BigEndian.PutUint16(pkt[4:6], 8)
	pkt[6] = 17 // Next Header: UDP
	pkt[7] = 64 // Hop Limit
	s16 := src.As16()
	d16 := dst.As16()
	copy(pkt[8:24], s16[:])
	copy(pkt[24:40], d16[:])
	binary.BigEndian.PutUint16(pkt[40:42], 40000)
	binary.BigEndian.PutUint16(pkt[42:44], 53)
	binary.BigEndian.PutUint16(pkt[44:46], 8)
	return pkt
}

func containsRouteV4(routes []Route, want string) bool {
	wantPfx := netip.MustParsePrefix(want).Masked()
	for _, r := range routes {
		if r.Prefix.Masked() == wantPfx {
			return true
		}
	}
	return false
}

func containsRouteV6(routes []Route, want string) bool {
	wantPfx := netip.MustParsePrefix(want).Masked()
	for _, r := range routes {
		if r.Prefix.Masked() == wantPfx {
			return true
		}
	}
	return false
}

func containsAddr(addrs []netip.Addr, want string) bool {
	wantAddr := netip.MustParseAddr(want)
	for _, a := range addrs {
		if a == wantAddr {
			return true
		}
	}
	return false
}

func containsString(items []string, want string) bool {
	for _, s := range items {
		if s == want {
			return true
		}
	}
	return false
}

// ============================================================================
// Scenario 1: Mutual TLS + UDP + AES-256-GCM + Subnet + TLS-EKM + VerifyName
// ============================================================================

func TestInterop_MutualTLS_UDP_AES256GCM_Subnet_TLSEKM_VerifyName(t *testing.T) {
	pki := newInteropPKI(t, interopPKIOptions{})
	srv := startInteropServer(t, pki, interopServerOpts{
		Proto:    "udp4",
		BindAddr: "127.0.0.1",
		ExtraLines: []string{
			"topology subnet",
			"server 10.77.0.0 255.255.255.0",
			"data-ciphers AES-256-GCM",
			`push "route 10.88.0.0 255.255.0.0"`,
			`push "dhcp-option DNS 10.77.0.2"`,
			`push "dhcp-option DOMAIN corp.internal"`,
			"ping 1",
			"ping-restart 20",
			`push "ping 1"`,
			`push "ping-restart 10"`,
		},
	})

	cfg := buildInteropClientConfig(t, pki, "udp4", "127.0.0.1", srv.port, []string{
		"cipher AES-256-GCM",
		fmt.Sprintf("verify-x509-name %s name", pki.serverCommonName),
	}, true, nil)

	dbg := &interopDebugCollector{}
	client, err := NewClient(ClientOptions{
		Config:        cfg,
		HandshakeWait: 10 * time.Second,
		OnDebug:       dbg.Record,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	push, err := client.Connect(ctx)
	if err != nil {
		t.Fatalf("Connect failed: %v", err)
	}

	// Verify negotiated tunnel & pushed options.
	if push.Topology != "subnet" {
		t.Errorf("Topology = %q, want subnet", push.Topology)
	}
	subnet := netip.MustParsePrefix("10.77.0.0/24")
	if !push.IPv4Prefix.IsValid() || push.IPv4Prefix.Bits() != 24 || !subnet.Contains(push.IPv4Prefix.Addr()) {
		t.Errorf("IPv4Prefix = %v, want host in 10.77.0.0/24 with /24 mask", push.IPv4Prefix)
	}
	if push.Cipher != "AES-256-GCM" {
		t.Errorf("Cipher = %q, want AES-256-GCM", push.Cipher)
	}
	if !push.HasPeerID {
		t.Errorf("HasPeerID = false, want true")
	}
	if push.KeyDerivation != "tls-ekm" {
		t.Errorf("KeyDerivation = %q, want tls-ekm", push.KeyDerivation)
	}
	if push.TunnelMode() != "split" {
		t.Errorf("TunnelMode() = %q, want split", push.TunnelMode())
	}
	if push.Ping != 1 || push.PingRestart != 10 {
		t.Errorf("Ping=%d PingRestart=%d, want 1/10", push.Ping, push.PingRestart)
	}
	if !containsRouteV4(push.RoutesV4, "10.88.0.0/16") {
		t.Errorf("RoutesV4 = %+v, missing 10.88.0.0/16", push.RoutesV4)
	}
	if !containsAddr(push.DNSServers, "10.77.0.2") {
		t.Errorf("DNSServers = %+v, missing 10.77.0.2", push.DNSServers)
	}
	if !containsString(push.DNSDomains, "corp.internal") {
		t.Errorf("DNSDomains = %+v, missing corp.internal", push.DNSDomains)
	}

	// Exercise encrypted data channel (both keepalive pings and IPv4 packets).
	for i := 0; i < 3; i++ {
		if err := client.SendKeepalive(); err != nil {
			t.Fatalf("SendKeepalive #%d: %v", i, err)
		}
		pkt := buildInteropIPv4UDPPacket(push.IPv4Prefix.Addr(), netip.MustParseAddr("10.88.0.1"))
		if err := client.SendIPPacket(pkt); err != nil {
			t.Fatalf("SendIPPacket #%d: %v", i, err)
		}
	}

	// Wait until our client decrypts at least one real encrypted keepalive ping from OpenVPN server.
	if !dbg.WaitForMessage("rx keepalive ping: key_id=0", 5*time.Second) {
		t.Errorf("did not receive/decrypt keepalive ping from real OpenVPN server; debug=%v", dbg.Snapshot())
	}

	select {
	case <-client.Done():
		t.Fatalf("client unexpectedly closed while session should stay alive: err=%v", client.Err())
	default:
	}

	if st := client.Stats(); st.TxPackets != 3 {
		t.Errorf("Stats().TxPackets = %d, want 3", st.TxPackets)
	}

	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	time.Sleep(200 * time.Millisecond)

	dbg.AssertNoDecryptErrors(t)
	assertNoServerCryptoErrors(t, srv)
}

// ============================================================================
// Scenario 2: Mutual TLS + TCP + Full Tunnel + AES-128-GCM + VerifyNamePrefix
// ============================================================================

func TestInterop_MutualTLS_TCP_FullTunnel_AES128GCM_VerifyNamePrefix(t *testing.T) {
	pki := newInteropPKI(t, interopPKIOptions{
		ServerSubject: pkix.Name{
			Country:      []string{"US"},
			Organization: []string{"Interop Test Org"},
			CommonName:   "cvpn-tcp-gateway-01.prod.internal",
		},
	})
	srv := startInteropServer(t, pki, interopServerOpts{
		Proto:    "tcp4-server",
		BindAddr: "127.0.0.1",
		ExtraLines: []string{
			"topology subnet",
			"server 10.78.0.0 255.255.255.0",
			"data-ciphers AES-128-GCM",
			`push "redirect-gateway def1"`,
			`push "dhcp-option DNS 10.78.0.2"`,
			`push "dhcp-option DNS 10.78.0.3"`,
			"ping 1",
			"ping-restart 20",
			`push "ping 1"`,
			`push "ping-restart 10"`,
		},
	})

	cfg := buildInteropClientConfig(t, pki, "tcp-client", "127.0.0.1", srv.port, []string{
		"data-ciphers AES-256-GCM:AES-128-GCM",
		"verify-x509-name cvpn-tcp-gateway- name-prefix",
	}, true, nil)

	dbg := &interopDebugCollector{}
	client, err := NewClient(ClientOptions{
		Config:        cfg,
		HandshakeWait: 10 * time.Second,
		OnDebug:       dbg.Record,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	push, err := client.Connect(ctx)
	if err != nil {
		t.Fatalf("TCP Connect failed: %v", err)
	}

	if push.TunnelMode() != "full" {
		t.Errorf("TunnelMode() = %q, want full", push.TunnelMode())
	}
	if !push.RedirectGatewayV4 {
		t.Errorf("RedirectGatewayV4 = false, want true")
	}
	if push.Cipher != "AES-128-GCM" {
		t.Errorf("Cipher = %q, want AES-128-GCM", push.Cipher)
	}
	if len(push.DNSServers) != 2 || !containsAddr(push.DNSServers, "10.78.0.2") || !containsAddr(push.DNSServers, "10.78.0.3") {
		t.Errorf("DNSServers = %+v, want [10.78.0.2, 10.78.0.3]", push.DNSServers)
	}

	if err := client.SendKeepalive(); err != nil {
		t.Fatalf("SendKeepalive over TCP: %v", err)
	}
	pkt := buildInteropIPv4UDPPacket(push.IPv4Prefix.Addr(), netip.MustParseAddr("1.1.1.1"))
	if err := client.SendIPPacket(pkt); err != nil {
		t.Fatalf("SendIPPacket over TCP: %v", err)
	}

	if !dbg.WaitForMessage("rx keepalive ping: key_id=0", 5*time.Second) {
		t.Errorf("did not receive/decrypt TCP keepalive ping from server; debug=%v", dbg.Snapshot())
	}

	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	time.Sleep(200 * time.Millisecond)

	dbg.AssertNoDecryptErrors(t)
	assertNoServerCryptoErrors(t, srv)
}

// ============================================================================
// Scenario 3: Encrypted Client Key + ChaCha20-Poly1305 + VerifySubject
// ============================================================================

func TestInterop_MutualTLS_EncryptedClientKey_ChaCha20Poly1305_VerifySubject(t *testing.T) {
	const passphrase = "chacha-encrypted-key-secret!"
	pki := newInteropPKI(t, interopPKIOptions{
		ServerSubject: pkix.Name{
			Country:      []string{"US"},
			Organization: []string{"Interop ChaCha Org"},
			CommonName:   "chacha-server.test.internal",
		},
		KeyPassphrase: passphrase,
	})
	srv := startInteropServer(t, pki, interopServerOpts{
		Proto:    "udp4",
		BindAddr: "127.0.0.1",
		ExtraLines: []string{
			"topology subnet",
			"server 10.79.0.0 255.255.255.0",
			"data-ciphers CHACHA20-POLY1305",
			"ping 1",
			"ping-restart 20",
			`push "ping 1"`,
			`push "ping-restart 10"`,
		},
	})

	expectedSubject := "C=US, O=Interop ChaCha Org, CN=chacha-server.test.internal"
	cfg := buildInteropClientConfig(t, pki, "udp4", "127.0.0.1", srv.port, []string{
		"data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
		fmt.Sprintf(`verify-x509-name "%s" subject`, expectedSubject),
	}, true, pki.clientEncKeyPEM)

	// Step A: Missing passphrase must return ErrKeyPassphraseRequired.
	noPassClient, err := NewClient(ClientOptions{
		Config:        cfg,
		HandshakeWait: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient (no pass): %v", err)
	}
	if _, err := noPassClient.Connect(context.Background()); !errors.Is(err, ErrKeyPassphraseRequired) {
		t.Fatalf("Connect without passphrase: err = %v, want ErrKeyPassphraseRequired", err)
	}

	// Step B: Wrong passphrase must fail before connecting.
	wrongPassClient, err := NewClient(ClientOptions{
		Config:        cfg,
		Credentials:   Credentials{KeyPassphrase: "totally-wrong-pass"},
		HandshakeWait: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient (wrong pass): %v", err)
	}
	if _, err := wrongPassClient.Connect(context.Background()); err == nil {
		t.Fatalf("Connect with wrong passphrase unexpectedly succeeded")
	}

	// Step C: Correct passphrase succeeds with CHACHA20-POLY1305 + full subject verification.
	dbg := &interopDebugCollector{}
	client, err := NewClient(ClientOptions{
		Config:        cfg,
		Credentials:   Credentials{KeyPassphrase: passphrase},
		HandshakeWait: 10 * time.Second,
		OnDebug:       dbg.Record,
	})
	if err != nil {
		t.Fatalf("NewClient (valid pass): %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	push, err := client.Connect(ctx)
	if err != nil {
		t.Fatalf("Connect with encrypted key failed: %v", err)
	}
	if push.Cipher != "CHACHA20-POLY1305" {
		t.Errorf("Cipher = %q, want CHACHA20-POLY1305", push.Cipher)
	}

	if err := client.SendKeepalive(); err != nil {
		t.Fatalf("SendKeepalive: %v", err)
	}
	if err := client.SendIPPacket(buildInteropIPv4UDPPacket(push.IPv4Prefix.Addr(), netip.MustParseAddr("10.79.0.1"))); err != nil {
		t.Fatalf("SendIPPacket: %v", err)
	}
	if !dbg.WaitForMessage("rx keepalive ping: key_id=0", 5*time.Second) {
		t.Errorf("did not receive/decrypt ChaCha20-Poly1305 keepalive ping from server; debug=%v", dbg.Snapshot())
	}

	_ = client.Close()
	time.Sleep(200 * time.Millisecond)

	dbg.AssertNoDecryptErrors(t)
	assertNoServerCryptoErrors(t, srv)
}

// ============================================================================
// Scenario 4: Auth User/Pass (Invalid, Pure AD, and Combined mTLS+AD)
// ============================================================================

func TestInterop_AuthUserPass_ValidAndInvalid_WithRealVerifyScript(t *testing.T) {
	pki := newInteropPKI(t, interopPKIOptions{})

	verifyScript := filepath.Join(t.TempDir(), "verify-auth.sh")
	scriptBody := `#!/bin/sh
if [ "$username" = "alice" ] && [ "$password" = "hunter2-interop" ]; then
  exit 0
fi
exit 1
`
	if err := os.WriteFile(verifyScript, []byte(scriptBody), 0o755); err != nil {
		t.Fatalf("write verify script: %v", err)
	}

	t.Run("PureUserPass_InvalidAndValid", func(t *testing.T) {
		srv := startInteropServer(t, pki, interopServerOpts{
			Proto:    "udp4",
			BindAddr: "127.0.0.1",
			ExtraLines: []string{
				"topology subnet",
				"server 10.81.0.0 255.255.255.0",
				"data-ciphers AES-256-GCM",
				"script-security 3",
				fmt.Sprintf("auth-user-pass-verify %s via-env", verifyScript),
				"verify-client-cert none",
				"username-as-common-name",
				"ping 1",
				"ping-restart 20",
				`push "ping 1"`,
				`push "ping-restart 10"`,
			},
		})

		cfg := buildInteropClientConfig(t, pki, "udp4", "127.0.0.1", srv.port, []string{
			"auth-user-pass",
		}, false, nil)
		if cfg.EffectiveAuthMode() != AuthModeUserPass {
			t.Fatalf("EffectiveAuthMode() = %q, want %q", cfg.EffectiveAuthMode(), AuthModeUserPass)
		}

		// Invalid password -> ErrAuthFailed.
		badClient, err := NewClient(ClientOptions{
			Config:        cfg,
			Credentials:   Credentials{Username: "alice", Password: "wrong-password"},
			HandshakeWait: 10 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient (bad creds): %v", err)
		}
		ctxBad, cancelBad := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancelBad()
		if _, err := badClient.Connect(ctxBad); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("Connect with invalid password: err = %v, want ErrAuthFailed", err)
		}
		_ = badClient.Close()

		// Valid username + password (pure AD, no client cert) -> succeeds.
		dbg := &interopDebugCollector{}
		goodClient, err := NewClient(ClientOptions{
			Config:        cfg,
			Credentials:   Credentials{Username: "alice", Password: "hunter2-interop"},
			HandshakeWait: 10 * time.Second,
			OnDebug:       dbg.Record,
		})
		if err != nil {
			t.Fatalf("NewClient (valid creds): %v", err)
		}
		defer goodClient.Close()

		ctxGood, cancelGood := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancelGood()
		push, err := goodClient.Connect(ctxGood)
		if err != nil {
			t.Fatalf("Connect with valid pure user/pass failed: %v", err)
		}
		if !push.IPv4Prefix.IsValid() {
			t.Errorf("expected valid IPv4Prefix, got %v", push.IPv4Prefix)
		}
		if err := goodClient.SendKeepalive(); err != nil {
			t.Fatalf("SendKeepalive: %v", err)
		}
		if err := goodClient.SendIPPacket(buildInteropIPv4UDPPacket(push.IPv4Prefix.Addr(), netip.MustParseAddr("10.81.0.1"))); err != nil {
			t.Fatalf("SendIPPacket: %v", err)
		}
		if !dbg.WaitForMessage("rx keepalive ping: key_id=0", 5*time.Second) {
			t.Errorf("did not receive/decrypt keepalive ping from server; debug=%v", dbg.Snapshot())
		}

		_ = goodClient.Close()
		time.Sleep(200 * time.Millisecond)
		dbg.AssertNoDecryptErrors(t)
	})

	t.Run("CombinedMutualTLS_And_UserPass", func(t *testing.T) {
		srv := startInteropServer(t, pki, interopServerOpts{
			Proto:    "udp4",
			BindAddr: "127.0.0.1",
			ExtraLines: []string{
				"topology subnet",
				"server 10.82.0.0 255.255.255.0",
				"data-ciphers AES-256-GCM",
				"script-security 3",
				fmt.Sprintf("auth-user-pass-verify %s via-env", verifyScript),
				"verify-client-cert require",
				"ping 1",
				"ping-restart 20",
				`push "ping 1"`,
				`push "ping-restart 10"`,
			},
		})

		cfg := buildInteropClientConfig(t, pki, "udp4", "127.0.0.1", srv.port, []string{
			"auth-user-pass",
		}, true, nil)
		if cfg.EffectiveAuthMode() != AuthModeMutualUser {
			t.Fatalf("EffectiveAuthMode() = %q, want %q", cfg.EffectiveAuthMode(), AuthModeMutualUser)
		}

		dbg := &interopDebugCollector{}
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			Credentials:   Credentials{Username: "alice", Password: "hunter2-interop"},
			HandshakeWait: 10 * time.Second,
			OnDebug:       dbg.Record,
		})
		if err != nil {
			t.Fatalf("NewClient (mTLS+AD): %v", err)
		}
		defer client.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		push, err := client.Connect(ctx)
		if err != nil {
			t.Fatalf("Connect with mTLS+user/pass failed: %v", err)
		}
		if err := client.SendKeepalive(); err != nil {
			t.Fatalf("SendKeepalive: %v", err)
		}
		if err := client.SendIPPacket(buildInteropIPv4UDPPacket(push.IPv4Prefix.Addr(), netip.MustParseAddr("10.82.0.1"))); err != nil {
			t.Fatalf("SendIPPacket: %v", err)
		}
		if !dbg.WaitForMessage("rx keepalive ping: key_id=0", 5*time.Second) {
			t.Errorf("did not receive/decrypt keepalive ping from server; debug=%v", dbg.Snapshot())
		}

		_ = client.Close()
		time.Sleep(200 * time.Millisecond)
		dbg.AssertNoDecryptErrors(t)
		assertNoServerCryptoErrors(t, srv)
	})
}

// ============================================================================
// Scenario 5: Topology Net30 + TLS 1.2 + Classic Key Method 2 PRF
// ============================================================================

func TestInterop_Topology_Net30_ClassicPRF_And_TLS12(t *testing.T) {
	pki := newInteropPKI(t, interopPKIOptions{})
	srv := startInteropServer(t, pki, interopServerOpts{
		Proto:    "udp4",
		BindAddr: "127.0.0.1",
		ExtraLines: []string{
			"topology net30",
			"server 10.83.0.0 255.255.255.0",
			"data-ciphers AES-256-GCM",
			"tls-version-min 1.2",
			"tls-version-max 1.2",
			"ping 1",
			"ping-restart 20",
			`push "ping 1"`,
			`push "ping-restart 10"`,
		},
	})

	t.Run("Net30_TLS12_EKM", func(t *testing.T) {
		cfg := buildInteropClientConfig(t, pki, "udp4", "127.0.0.1", srv.port, []string{
			"cipher AES-256-GCM",
		}, true, nil)

		dbg := &interopDebugCollector{}
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			HandshakeWait: 10 * time.Second,
			OnDebug:       dbg.Record,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer client.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		push, err := client.Connect(ctx)
		if err != nil {
			t.Fatalf("Connect (net30 + TLS 1.2) failed: %v", err)
		}

		if push.Topology != "net30" {
			t.Errorf("Topology = %q, want net30", push.Topology)
		}
		if !push.IPv4Prefix.IsValid() || push.IPv4Prefix.Bits() != 32 {
			t.Errorf("net30 IPv4Prefix = %v, want /32 host address", push.IPv4Prefix)
		}
		if !push.IPv4Peer.IsValid() {
			t.Errorf("net30 IPv4Peer = %v, want valid peer IP", push.IPv4Peer)
		}
		// Verify TLS 1.2 (0x0303) was actually negotiated.
		if !dbg.WaitForMessage("tls=0x0303", 2*time.Second) {
			t.Errorf("expected TLS 1.2 (0x0303) in debug output, got %v", dbg.Snapshot())
		}

		if err := client.SendKeepalive(); err != nil {
			t.Fatalf("SendKeepalive: %v", err)
		}
		if err := client.SendIPPacket(buildInteropIPv4UDPPacket(push.IPv4Prefix.Addr(), push.IPv4Peer)); err != nil {
			t.Fatalf("SendIPPacket: %v", err)
		}
		if !dbg.WaitForMessage("rx keepalive ping: key_id=0", 5*time.Second) {
			t.Errorf("did not receive/decrypt keepalive ping from server; debug=%v", dbg.Snapshot())
		}

		_ = client.Close()
		time.Sleep(200 * time.Millisecond)

		dbg.AssertNoDecryptErrors(t)
	})

	t.Run("Net30_ClassicKeyMethod2PRF", func(t *testing.T) {
		cfg := buildInteropClientConfig(t, pki, "udp4", "127.0.0.1", srv.port, []string{
			"cipher AES-256-GCM",
		}, true, nil)

		dbg := &interopDebugCollector{}
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			HandshakeWait: 10 * time.Second,
			OnDebug:       dbg.Record,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer client.Close()

		// Advertise IV_PROTO without IV_PROTO_TLS_KEY_EXPORT (bit 3) so real OpenVPN server
		// falls back to classic Key Method 2 RFC 2246 PRF key derivation.
		client.peerInfoFn = func(c *Config, ver string) string {
			return fmt.Sprintf("IV_VER=2.4.9\nIV_PLAT=linux\nIV_TCPNL=1\nIV_NCP=2\nIV_CIPHERS=%s\nIV_PROTO=%d\n",
				strings.Join(c.AllowedCiphers(), ":"), ivProtoDataV2|ivProtoRequestPush)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		push, err := client.Connect(ctx)
		if err != nil {
			t.Fatalf("Connect (net30 + classic PRF) failed: %v", err)
		}

		if push.Topology != "net30" {
			t.Errorf("Topology = %q, want net30", push.Topology)
		}
		if push.KeyDerivation != "" {
			t.Errorf("KeyDerivation = %q, want empty (classic Key Method 2 PRF)", push.KeyDerivation)
		}
		if push.Cipher != "AES-256-GCM" {
			t.Errorf("Cipher = %q, want AES-256-GCM", push.Cipher)
		}

		if err := client.SendKeepalive(); err != nil {
			t.Fatalf("SendKeepalive (classic PRF): %v", err)
		}
		if err := client.SendIPPacket(buildInteropIPv4UDPPacket(push.IPv4Prefix.Addr(), push.IPv4Peer)); err != nil {
			t.Fatalf("SendIPPacket (classic PRF): %v", err)
		}
		if !dbg.WaitForMessage("rx keepalive ping: key_id=0", 5*time.Second) {
			t.Errorf("did not receive/decrypt classic-PRF keepalive ping from real OpenVPN server; debug=%v", dbg.Snapshot())
		}

		_ = client.Close()
		time.Sleep(200 * time.Millisecond)

		dbg.AssertNoDecryptErrors(t)
	})

	assertNoServerCryptoErrors(t, srv)
}

// ============================================================================
// Scenario 6: Dual-Stack IPv6 over UDP6
// ============================================================================

func TestInterop_DualStack_IPv6_UDP6(t *testing.T) {
	// Skip gracefully if IPv6 loopback is unavailable in the test environment.
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	_ = pc.Close()

	pki := newInteropPKI(t, interopPKIOptions{})
	srv := startInteropServer(t, pki, interopServerOpts{
		Proto:    "udp6",
		BindAddr: "::1",
		ExtraLines: []string{
			"topology subnet",
			"server 10.84.0.0 255.255.255.0",
			"server-ipv6 fd00:db8:77::/64",
			"data-ciphers AES-256-GCM",
			`push "route-ipv6 fd00:db8:88::/48"`,
			`push "dhcp-option DNS6 fd00:db8:77::2"`,
			"ping 1",
			"ping-restart 20",
			`push "ping 1"`,
			`push "ping-restart 10"`,
		},
	})

	cfg := buildInteropClientConfig(t, pki, "udp6", "::1", srv.port, []string{
		"cipher AES-256-GCM",
	}, true, nil)

	dbg := &interopDebugCollector{}
	client, err := NewClient(ClientOptions{
		Config:        cfg,
		HandshakeWait: 10 * time.Second,
		OnDebug:       dbg.Record,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	push, err := client.Connect(ctx)
	if err != nil {
		t.Fatalf("IPv6 Connect failed: %v", err)
	}

	v6Net := netip.MustParsePrefix("fd00:db8:77::/64")
	if !push.IPv6Prefix.IsValid() || !v6Net.Contains(push.IPv6Prefix.Addr()) {
		t.Errorf("IPv6Prefix = %v, want address inside fd00:db8:77::/64", push.IPv6Prefix)
	}
	if !containsRouteV6(push.RoutesV6, "fd00:db8:88::/48") {
		t.Errorf("RoutesV6 = %+v, missing fd00:db8:88::/48", push.RoutesV6)
	}
	if !containsAddr(push.DNSServers, "fd00:db8:77::2") {
		t.Errorf("DNSServers = %+v, missing fd00:db8:77::2", push.DNSServers)
	}

	// Send keepalive, IPv4 packet, and IPv6 packet over UDP6 tunnel.
	if err := client.SendKeepalive(); err != nil {
		t.Fatalf("SendKeepalive: %v", err)
	}
	if err := client.SendIPPacket(buildInteropIPv4UDPPacket(push.IPv4Prefix.Addr(), netip.MustParseAddr("10.84.0.1"))); err != nil {
		t.Fatalf("SendIPPacket IPv4: %v", err)
	}
	if err := client.SendIPPacket(buildInteropIPv6UDPPacket(push.IPv6Prefix.Addr(), netip.MustParseAddr("fd00:db8:88::1"))); err != nil {
		t.Fatalf("SendIPPacket IPv6: %v", err)
	}
	if !dbg.WaitForMessage("rx keepalive ping: key_id=0", 5*time.Second) {
		t.Errorf("did not receive/decrypt IPv6 keepalive ping from server; debug=%v", dbg.Snapshot())
	}

	_ = client.Close()
	time.Sleep(200 * time.Millisecond)

	dbg.AssertNoDecryptErrors(t)
	assertNoServerCryptoErrors(t, srv)
}

type interopSpyTransport struct {
	PacketTransport
	txDataByKeyID      [8]atomic.Uint64
	rxDataByKeyID      [8]atomic.Uint64
	txSoftResetByKeyID [8]atomic.Uint64
	rxSoftResetByKeyID [8]atomic.Uint64

	traceMu sync.Mutex
	trace   []string
}

func (s *interopSpyTransport) addTrace(dir string, raw []byte) {
	op, kid, ok := PeekHeader(raw)
	if !ok || op == OpcodeDataV1 || op == OpcodeDataV2 {
		return
	}
	entry := fmt.Sprintf("%s %s op=%d kid=%d len=%d", time.Now().Format("15:04:05.000"), dir, op, kid, len(raw))
	if pkt, err := ParseControlPacket(raw); err == nil {
		entry = fmt.Sprintf("%s %s op=%d kid=%d msg=%d acks=%v plen=%d",
			time.Now().Format("15:04:05.000"), dir, op, kid, pkt.MessagePacketID, pkt.AckPacketIDs, len(pkt.Payload))
	}
	s.traceMu.Lock()
	s.trace = append(s.trace, entry)
	s.traceMu.Unlock()
}

func (s *interopSpyTransport) TraceSnapshot() string {
	s.traceMu.Lock()
	defer s.traceMu.Unlock()
	return strings.Join(s.trace, "\n")
}

func (s *interopSpyTransport) ReadPacket(buf []byte) (int, error) {
	n, err := s.PacketTransport.ReadPacket(buf)
	if err == nil && n > 0 {
		s.addTrace("RX", buf[:n])
		if op, kid, ok := PeekHeader(buf[:n]); ok {
			switch op {
			case OpcodeDataV1, OpcodeDataV2:
				s.rxDataByKeyID[kid&0x07].Add(1)
			case OpcodeControlSoftResetV1:
				s.rxSoftResetByKeyID[kid&0x07].Add(1)
			}
		}
	}
	return n, err
}

func (s *interopSpyTransport) WritePacket(pkt []byte) error {
	s.addTrace("TX", pkt)
	if op, kid, ok := PeekHeader(pkt); ok {
		switch op {
		case OpcodeDataV1, OpcodeDataV2:
			s.txDataByKeyID[kid&0x07].Add(1)
		case OpcodeControlSoftResetV1:
			s.txSoftResetByKeyID[kid&0x07].Add(1)
		}
	}
	return s.PacketTransport.WritePacket(pkt)
}

func (s *interopSpyTransport) waitRxDataKeyID(keyID uint8, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if s.rxDataByKeyID[keyID&0x07].Load() > 0 {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return s.rxDataByKeyID[keyID&0x07].Load() > 0
}

// ============================================================================
// Scenario 7: Live Key Renegotiation (P_CONTROL_SOFT_RESET_V1)
// ============================================================================

func TestInterop_LiveKeyRenegotiation_SoftReset(t *testing.T) {
	pki := newInteropPKI(t, interopPKIOptions{})

	t.Run("ClientInitiated_Renegotiate", func(t *testing.T) {
		t.Parallel()
		srv := startInteropServer(t, pki, interopServerOpts{
			Proto:    "udp4",
			BindAddr: "127.0.0.1",
			ExtraLines: []string{
				"topology subnet",
				"server 10.85.0.0 255.255.255.0",
				"data-ciphers AES-256-GCM",
				"hand-window 2",
				"ping 1",
				"ping-restart 20",
				`push "ping 1"`,
				`push "ping-restart 10"`,
			},
		})

		cfg := buildInteropClientConfig(t, pki, "udp4", "127.0.0.1", srv.port, []string{
			"cipher AES-256-GCM",
			"reneg-sec 0",
		}, true, nil)

		var spy *interopSpyTransport
		renegCh := make(chan uint8, 4)
		dbg := &interopDebugCollector{}
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			HandshakeWait: 10 * time.Second,
			Dialer: func(ctx context.Context, ep ResolvedEndpoint) (PacketTransport, error) {
				tr, err := DialEndpoint(ctx, ep)
				if err != nil {
					return nil, err
				}
				spy = &interopSpyTransport{PacketTransport: tr}
				return spy, nil
			},
			OnRenegotiate: func(keyID uint8) { renegCh <- keyID },
			OnDebug:       dbg.Record,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer client.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()

		push, err := client.Connect(ctx)
		if err != nil {
			t.Fatalf("Connect failed: %v", err)
		}
		if client.ActiveKeyID() != 0 {
			t.Fatalf("initial ActiveKeyID = %d, want 0", client.ActiveKeyID())
		}

		// Verify traffic on key_id 0 and wait past server hand-window (2s) so OpenVPN
		// permits a client-initiated soft-reset renegotiation.
		if err := client.SendKeepalive(); err != nil {
			t.Fatalf("SendKeepalive key 0: %v", err)
		}
		if !dbg.WaitForMessage("rx keepalive ping: key_id=0", 5*time.Second) {
			t.Errorf("missing key_id=0 keepalive ping; debug=%v", dbg.Snapshot())
		}
		time.Sleep(2500 * time.Millisecond)

		// Trigger live client-initiated soft-reset: key_id 0 -> 1.
		if err := client.Renegotiate(ctx); err != nil {
			t.Fatalf("Renegotiate (0 -> 1) failed: %v", err)
		}
		select {
		case kid := <-renegCh:
			if kid != 1 {
				t.Errorf("OnRenegotiate keyID = %d, want 1", kid)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("OnRenegotiate callback did not fire")
		}
		if client.ActiveKeyID() != 1 {
			t.Errorf("ActiveKeyID = %d, want 1", client.ActiveKeyID())
		}

		// Exercise encrypted data channel on key_id 1 so both client and server
		// exchange encrypted packets/pings under the rotated key.
		for i := 0; i < 3; i++ {
			if err := client.SendKeepalive(); err != nil {
				t.Fatalf("SendKeepalive key 1 #%d: %v", i, err)
			}
			if err := client.SendIPPacket(buildInteropIPv4UDPPacket(push.IPv4Prefix.Addr(), netip.MustParseAddr("10.85.0.1"))); err != nil {
				t.Fatalf("SendIPPacket key 1 #%d: %v", i, err)
			}
			time.Sleep(800 * time.Millisecond)
		}

		if spy.txSoftResetByKeyID[1].Load() == 0 || spy.rxSoftResetByKeyID[1].Load() == 0 {
			t.Errorf("expected bidirectional P_CONTROL_SOFT_RESET_V1 on key_id=1 (tx=%d rx=%d)",
				spy.txSoftResetByKeyID[1].Load(), spy.rxSoftResetByKeyID[1].Load())
		}
		if spy.txDataByKeyID[1].Load() == 0 {
			t.Errorf("expected tx data packets on key_id=1, got 0")
		}
		if !spy.waitRxDataKeyID(1, 3*time.Second) {
			t.Errorf("expected server to transmit encrypted data packets on key_id=1 (rx_k0=%d rx_k1=%d)",
				spy.rxDataByKeyID[0].Load(), spy.rxDataByKeyID[1].Load())
		}
		if cnt := strings.Count(srv.Logs(), "Control Channel: "); cnt < 2 {
			t.Errorf("expected OpenVPN server to complete >=2 TLS control-channel handshakes (initial + soft-reset), got %d", cnt)
		}

		select {
		case <-client.Done():
			t.Fatalf("client unexpectedly closed after key rotation: %v", client.Err())
		default:
		}

		_ = client.Close()
		time.Sleep(200 * time.Millisecond)

		dbg.AssertNoDecryptErrors(t)
		assertNoServerCryptoErrors(t, srv)
	})

	t.Run("ServerInitiated_RenegSec3", func(t *testing.T) {
		t.Parallel()
		srv := startInteropServer(t, pki, interopServerOpts{
			Proto:    "udp4",
			BindAddr: "127.0.0.1",
			ExtraLines: []string{
				"topology subnet",
				"server 10.86.0.0 255.255.255.0",
				"data-ciphers AES-256-GCM",
				"reneg-sec 3",
				"ping 1",
				"ping-restart 20",
				`push "ping 1"`,
				`push "ping-restart 10"`,
			},
		})

		cfg := buildInteropClientConfig(t, pki, "udp4", "127.0.0.1", srv.port, []string{
			"cipher AES-256-GCM",
			"reneg-sec 0", // Let real OpenVPN server initiate P_CONTROL_SOFT_RESET_V1 at 3s.
		}, true, nil)

		var spy *interopSpyTransport
		renegCh := make(chan uint8, 4)
		dbg := &interopDebugCollector{}
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			HandshakeWait: 10 * time.Second,
			Dialer: func(ctx context.Context, ep ResolvedEndpoint) (PacketTransport, error) {
				tr, err := DialEndpoint(ctx, ep)
				if err != nil {
					return nil, err
				}
				spy = &interopSpyTransport{PacketTransport: tr}
				return spy, nil
			},
			OnRenegotiate: func(keyID uint8) { renegCh <- keyID },
			OnDebug:       dbg.Record,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer client.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		push, err := client.Connect(ctx)
		if err != nil {
			t.Fatalf("Connect failed: %v", err)
		}

		// Wait for real OpenVPN server to trigger soft-reset at ~3s.
		select {
		case kid := <-renegCh:
			if kid != 1 {
				t.Errorf("server-initiated OnRenegotiate keyID = %d, want 1", kid)
			}
		case <-client.Done():
			t.Fatalf("client exited while awaiting server-initiated renegotiation: %v", client.Err())
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for server-initiated renegotiation (reneg-sec 3)")
		}

		if client.ActiveKeyID() != 1 {
			t.Errorf("ActiveKeyID = %d, want 1", client.ActiveKeyID())
		}

		// Send keepalives and IP packets on the server-rotated key_id 1.
		for i := 0; i < 2; i++ {
			if err := client.SendKeepalive(); err != nil {
				t.Fatalf("SendKeepalive after server reneg: %v", err)
			}
			if err := client.SendIPPacket(buildInteropIPv4UDPPacket(push.IPv4Prefix.Addr(), netip.MustParseAddr("10.86.0.1"))); err != nil {
				t.Fatalf("SendIPPacket after server reneg: %v", err)
			}
			time.Sleep(1 * time.Second)
		}

		if spy.txSoftResetByKeyID[1].Load() == 0 || spy.rxSoftResetByKeyID[1].Load() == 0 {
			t.Errorf("expected bidirectional P_CONTROL_SOFT_RESET_V1 on key_id=1 (tx=%d rx=%d)",
				spy.txSoftResetByKeyID[1].Load(), spy.rxSoftResetByKeyID[1].Load())
		}
		if spy.txDataByKeyID[1].Load() == 0 {
			t.Errorf("expected tx data packets on key_id=1, got 0")
		}
		if !spy.waitRxDataKeyID(1, 3*time.Second) {
			t.Errorf("expected server to transmit encrypted data packets on key_id=1 (rx_k0=%d rx_k1=%d)",
				spy.rxDataByKeyID[0].Load(), spy.rxDataByKeyID[1].Load())
		}
		if cnt := strings.Count(srv.Logs(), "Control Channel: "); cnt < 2 {
			t.Errorf("expected OpenVPN server to complete >=2 TLS control-channel handshakes (initial + soft-reset), got %d", cnt)
		}
		if !strings.Contains(srv.Logs(), "TLS: soft reset") {
			t.Errorf("expected OpenVPN server logs to contain 'TLS: soft reset'")
		}

		select {
		case <-client.Done():
			t.Fatalf("client unexpectedly closed after server-initiated renegotiation: %v", client.Err())
		default:
		}

		_ = client.Close()
		time.Sleep(200 * time.Millisecond)

		dbg.AssertNoDecryptErrors(t)
		assertNoServerCryptoErrors(t, srv)
	})

	t.Run("AuthGenToken_RenewalAcrossSoftResets", func(t *testing.T) {
		t.Parallel()
		verifyScript := filepath.Join(t.TempDir(), "verify-token-auth.sh")
		scriptBody := `#!/bin/sh
if [ "$username" = "bob" ] && [ "$password" = "initial-secret-pw" ]; then
  exit 0
fi
exit 1
`
		if err := os.WriteFile(verifyScript, []byte(scriptBody), 0o755); err != nil {
			t.Fatalf("write verify script: %v", err)
		}

		srv := startInteropServer(t, pki, interopServerOpts{
			Proto:    "udp4",
			BindAddr: "127.0.0.1",
			ExtraLines: []string{
				"topology subnet",
				"server 10.89.0.0 255.255.255.0",
				"data-ciphers AES-256-GCM",
				"script-security 3",
				fmt.Sprintf("auth-user-pass-verify %s via-env", verifyScript),
				"verify-client-cert none",
				"username-as-common-name",
				"hand-window 2",
				"auth-gen-token 300",
				// OpenVPN's resend_auth_token_renegotiation() intentionally omits
				// reschedule_multi_process(), so if soft-reset #1 lands near a wall-clock
				// second boundary and misses TLS_MULTI_HORIZON (2s), the renewed
				// PUSH_REPLY,auth-token waits up to TLS_MULTI_REFRESH (15s) to flush.
				// Use reneg-sec 17 (> 15s) so renewal always flushes before soft-reset #2,
				// while the initial token still expires at 2*reneg-sec (34s).
				"reneg-sec 17",
				"ping 1",
				"ping-restart 20",
				`push "ping 1"`,
				`push "ping-restart 10"`,
			},
		})

		cfg := buildInteropClientConfig(t, pki, "udp4", "127.0.0.1", srv.port, []string{
			"cipher AES-256-GCM",
			"auth-user-pass",
			"reneg-sec 0",
		}, false, nil)

		var spy *interopSpyTransport
		renegCh := make(chan uint8, 8)
		dbg := &interopDebugCollector{}
		t.Cleanup(func() {
			if t.Failed() {
				t.Logf("=== client debug ===\n%s", strings.Join(dbg.Snapshot(), "\n"))
				if spy != nil {
					t.Logf("=== control wire trace ===\n%s", spy.TraceSnapshot())
				}
			}
		})
		client, err := NewClient(ClientOptions{
			Config:        cfg,
			Credentials:   Credentials{Username: "bob", Password: "initial-secret-pw"},
			HandshakeWait: 10 * time.Second,
			Dialer: func(ctx context.Context, ep ResolvedEndpoint) (PacketTransport, error) {
				tr, err := DialEndpoint(ctx, ep)
				if err != nil {
					return nil, err
				}
				spy = &interopSpyTransport{PacketTransport: tr}
				return spy, nil
			},
			OnRenegotiate: func(keyID uint8) { renegCh <- keyID },
			OnDebug:       dbg.Record,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer client.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		push, err := client.Connect(ctx)
		if err != nil {
			t.Fatalf("Connect (auth-gen-token) failed: %v", err)
		}
		if push.AuthToken == "" {
			t.Fatalf("expected server to push non-empty auth-token")
		}
		initialToken := push.AuthToken

		// Wait for 2 consecutive server-initiated key rotations (key_id 0 -> 1 -> 2)
		// spanning ~34s (>= 2*reneg-sec token renewal window), proving our client ingests
		// renewed post-connect PUSH_REPLY auth-token messages across soft-reset cycles.
		for wantKID := uint8(1); wantKID <= 2; wantKID++ {
			select {
			case kid := <-renegCh:
				if kid != wantKID {
					t.Errorf("auth-token OnRenegotiate keyID = %d, want %d", kid, wantKID)
				}
			case <-client.Done():
				client.mu.Lock()
				tok := client.authToken
				client.mu.Unlock()
				t.Fatalf("client exited during auth-token renegotiation #%d: %v\nauthToken=%s\ndebug=%v\ncontrol_trace:\n%s",
					wantKID, client.Err(), tok, dbg.Snapshot(), spy.TraceSnapshot())
			case <-time.After(25 * time.Second):
				t.Fatalf("timed out waiting for auth-token server renegotiation #%d\ndebug=%v", wantKID, dbg.Snapshot())
			}
		}

		client.mu.Lock()
		currentToken := client.authToken
		client.mu.Unlock()
		if currentToken == initialToken {
			t.Errorf("expected auth-token to be renewed across renegotiations, still initial token")
		}

		if err := client.SendKeepalive(); err != nil {
			t.Fatalf("SendKeepalive after auth-token reneg: %v", err)
		}
		if err := client.SendIPPacket(buildInteropIPv4UDPPacket(push.IPv4Prefix.Addr(), netip.MustParseAddr("10.89.0.1"))); err != nil {
			t.Fatalf("SendIPPacket after auth-token reneg: %v", err)
		}
		if !spy.waitRxDataKeyID(2, 3*time.Second) {
			t.Errorf("expected encrypted rx packets on key_id=2 after auth-token renegs\ndebug=%v\ncontrol_trace:\n%s",
				dbg.Snapshot(), spy.TraceSnapshot())
		}

		_ = client.Close()
		time.Sleep(200 * time.Millisecond)

		dbg.AssertNoDecryptErrors(t)
		assertNoServerCryptoErrors(t, srv)
	})
}

// ============================================================================
// Scenario 8: Verify X.509 Name / EKU Negative Tests Against Real Server
// ============================================================================

func TestInterop_VerifyX509_NegativeAgainstRealServer(t *testing.T) {
	pki := newInteropPKI(t, interopPKIOptions{
		ServerSubject: pkix.Name{
			Country:      []string{"US"},
			Organization: []string{"Interop Test Org"},
			CommonName:   "real-server.corp.internal",
		},
	})
	srv := startInteropServer(t, pki, interopServerOpts{
		Proto:    "udp4",
		BindAddr: "127.0.0.1",
		ExtraLines: []string{
			"topology subnet",
			"server 10.87.0.0 255.255.255.0",
			"data-ciphers AES-256-GCM",
		},
	})

	cases := []struct {
		name      string
		directive string
	}{
		{
			name:      "MismatchedName",
			directive: "verify-x509-name wrong-server.corp.internal name",
		},
		{
			name:      "MismatchedNamePrefix",
			directive: "verify-x509-name other-prefix- name-prefix",
		},
		{
			name:      "MismatchedSubject",
			directive: `verify-x509-name "C=GB, O=Wrong Org, CN=real-server.corp.internal" subject`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := buildInteropClientConfig(t, pki, "udp4", "127.0.0.1", srv.port, []string{
				tc.directive,
			}, true, nil)

			client, err := NewClient(ClientOptions{
				Config:        cfg,
				HandshakeWait: 10 * time.Second,
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			defer client.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			_, err = client.Connect(ctx)
			if err == nil {
				t.Fatalf("Connect unexpectedly succeeded with %q", tc.directive)
			}
			if !strings.Contains(err.Error(), "verify-x509-name") {
				t.Errorf("Connect error = %v, expected verify-x509-name failure", err)
			}
		})
	}

	t.Run("MissingServerAuthEKU", func(t *testing.T) {
		badEKUPKI := newInteropPKI(t, interopPKIOptions{
			ServerSubject: pkix.Name{
				Country:      []string{"US"},
				Organization: []string{"Interop Test Org"},
				CommonName:   "client-eku-only.corp.internal",
			},
			ServerEKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		})
		badSrv := startInteropServer(t, badEKUPKI, interopServerOpts{
			Proto:    "udp4",
			BindAddr: "127.0.0.1",
			ExtraLines: []string{
				"topology subnet",
				"server 10.90.0.0 255.255.255.0",
				"data-ciphers AES-256-GCM",
			},
		})

		cfg := buildInteropClientConfig(t, badEKUPKI, "udp4", "127.0.0.1", badSrv.port, []string{
			"verify-x509-name client-eku-only.corp.internal name",
		}, true, nil)

		client, err := NewClient(ClientOptions{
			Config:        cfg,
			HandshakeWait: 10 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer client.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		_, err = client.Connect(ctx)
		if err == nil {
			t.Fatalf("Connect unexpectedly succeeded against server cert lacking ServerAuth EKU")
		}
		if !strings.Contains(err.Error(), "verify server certificate chain") && !strings.Contains(err.Error(), "incompatible key usage") {
			t.Errorf("Connect error = %v, expected EKU certificate verification failure", err)
		}
	})
}
