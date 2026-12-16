package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/camescasse/aws-vpn-cli/internal/ipc"
)

const testDummyCA = `-----BEGIN CERTIFICATE-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtestdummycertificate
-----END CERTIFICATE-----`

func writeTestProfile(t *testing.T, dir, name string, extraLines ...string) string {
	t.Helper()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, []byte(testDummyCA+"\n"), 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	lines := []string{
		"client",
		"dev tun",
		"proto udp",
		"remote cvpn-endpoint-1234.prod.clientvpn.us-east-1.amazonaws.com 443",
		"remote-random-hostname",
		"remote-cert-tls server",
		"verify-x509-name cvpn-endpoint-1234.prod.clientvpn.us-east-1.amazonaws.com name",
		"cipher AES-256-GCM",
		"ca ca.pem",
	}
	lines = append(lines, extraLines...)
	if len(extraLines) == 0 {
		lines = append(lines, "auth-federate")
	}
	profilePath := filepath.Join(dir, name)
	if err := os.WriteFile(profilePath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write profile %s: %v", profilePath, err)
	}
	return profilePath
}

func tempSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "avc-cli-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "d.sock")
}

// mockDaemonHandler implements ipc.Handler for CLI integration tests.
type mockDaemonHandler struct {
	mu           sync.Mutex
	status       ipc.Status
	seq          uint64
	subs         map[int]chan ipc.Status
	nextSubID    int
	connectFn    func(ctx context.Context, req ipc.ConnectRequest) (ipc.ConnectResponse, error)
	authFn       func(ctx context.Context, req ipc.AuthRequest) error
	disconnectFn func(ctx context.Context) (ipc.Status, error)

	lastConnectReq ipc.ConnectRequest
	authReqs       []ipc.AuthRequest
	disconnects    int
}

func newMockDaemonHandler(initial ipc.Status) *mockDaemonHandler {
	if initial.Seq == 0 {
		initial.Seq = 1
	}
	if initial.Timestamp.IsZero() {
		initial.Timestamp = time.Now().UTC()
	}
	if initial.State == "" {
		initial.State = ipc.StateDisconnected
	}
	return &mockDaemonHandler{
		status: initial,
		seq:    initial.Seq,
		subs:   make(map[int]chan ipc.Status),
	}
}

func (m *mockDaemonHandler) Health(_ context.Context) ipc.HealthResponse {
	return ipc.HealthResponse{Version: "test", PID: os.Getpid(), OS: "linux", Arch: "amd64"}
}

func (m *mockDaemonHandler) Status(_ context.Context) ipc.Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

func (m *mockDaemonHandler) Subscribe(_ context.Context, _ time.Duration) (<-chan ipc.Status, func()) {
	m.mu.Lock()
	defer m.mu.Unlock()

	id := m.nextSubID
	m.nextSubID++
	ch := make(chan ipc.Status, 64)
	ch <- m.status
	m.subs[id] = ch

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			delete(m.subs, id)
		})
	}
	return ch, unsub
}

func (m *mockDaemonHandler) Publish(st ipc.Status) ipc.Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.publishLocked(st)
}

func (m *mockDaemonHandler) publishLocked(st ipc.Status) ipc.Status {
	m.seq++
	st.Seq = m.seq
	if st.Timestamp.IsZero() {
		st.Timestamp = time.Now().UTC()
	}
	m.status = st
	for _, ch := range m.subs {
		select {
		case ch <- st:
		default:
		}
	}
	return st
}

func (m *mockDaemonHandler) Connect(ctx context.Context, _ ipc.PeerCred, req ipc.ConnectRequest) (ipc.ConnectResponse, error) {
	m.mu.Lock()
	m.lastConnectReq = req
	fn := m.connectFn
	m.mu.Unlock()

	if fn != nil {
		return fn(ctx, req)
	}
	st := m.Publish(ipc.Status{
		SessionID: "sess-default",
		State:     ipc.StateConnecting,
		Profile:   req.Profile,
	})
	return ipc.ConnectResponse{SessionID: "sess-default", Status: st}, nil
}

func (m *mockDaemonHandler) SubmitAuth(ctx context.Context, _ ipc.PeerCred, req ipc.AuthRequest) error {
	m.mu.Lock()
	m.authReqs = append(m.authReqs, req)
	fn := m.authFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return nil
}

func (m *mockDaemonHandler) Disconnect(ctx context.Context, _ ipc.PeerCred) (ipc.Status, error) {
	m.mu.Lock()
	m.disconnects++
	fn := m.disconnectFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return m.Publish(ipc.Status{State: ipc.StateDisconnected}), nil
}

func startMockIPCServer(t *testing.T, sockPath string, handler ipc.Handler) *ipc.Server {
	t.Helper()
	srv, err := ipc.NewServer(ipc.ServerOptions{
		SocketPath: sockPath,
		SocketMode: 0o600,
		Handler:    handler,
	})
	if err != nil {
		t.Fatalf("ipc.NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return srv
}

func TestResolveProfilePath(t *testing.T) {
	fakeHome := t.TempDir()
	origHome := userHomeDirFn
	userHomeDirFn = func() (string, error) { return fakeHome, nil }
	t.Cleanup(func() { userHomeDirFn = origHome })

	t.Run("short name resolves under ~/.vpn", func(t *testing.T) {
		name, abs, err := ResolveProfilePath("manta")
		if err != nil {
			t.Fatalf("ResolveProfilePath: %v", err)
		}
		if name != "manta" {
			t.Fatalf("profileName = %q, want %q", name, "manta")
		}
		want := filepath.Join(fakeHome, ".vpn", "manta.ovpn")
		if abs != want {
			t.Fatalf("absPath = %q, want %q", abs, want)
		}
	})

	t.Run("tilde path expands home", func(t *testing.T) {
		name, abs, err := ResolveProfilePath("~/configs/my-corp.ovpn")
		if err != nil {
			t.Fatalf("ResolveProfilePath: %v", err)
		}
		if name != "my-corp" {
			t.Fatalf("profileName = %q, want %q", name, "my-corp")
		}
		want := filepath.Join(fakeHome, "configs", "my-corp.ovpn")
		if abs != want {
			t.Fatalf("absPath = %q, want %q", abs, want)
		}
	})

	t.Run("relative path resolves cleanly", func(t *testing.T) {
		name, abs, err := ResolveProfilePath("./foo.ovpn")
		if err != nil {
			t.Fatalf("ResolveProfilePath: %v", err)
		}
		if name != "foo" {
			t.Fatalf("profileName = %q, want %q", name, "foo")
		}
		if !filepath.IsAbs(abs) || filepath.Base(abs) != "foo.ovpn" {
			t.Fatalf("unexpected absPath %q", abs)
		}
	})

	t.Run("absolute path preserves path and strips extension", func(t *testing.T) {
		name, abs, err := ResolveProfilePath("/etc/vpn/prod.OVPN")
		if err != nil {
			t.Fatalf("ResolveProfilePath: %v", err)
		}
		if name != "prod" {
			t.Fatalf("profileName = %q, want %q", name, "prod")
		}
		if abs != "/etc/vpn/prod.OVPN" {
			t.Fatalf("absPath = %q, want %q", abs, "/etc/vpn/prod.OVPN")
		}
	})

	t.Run("empty returns error", func(t *testing.T) {
		if _, _, err := ResolveProfilePath("   "); err == nil {
			t.Fatal("expected error for empty arg")
		}
	})
}

func TestLoadProfileConfigAndInlining(t *testing.T) {
	dir := t.TempDir()
	profilePath := writeTestProfile(t, dir, "manta.ovpn", "auth-federate")

	name, inlined, err := LoadProfileConfig(profilePath)
	if err != nil {
		t.Fatalf("LoadProfileConfig: %v", err)
	}
	if name != "manta" {
		t.Fatalf("name = %q, want manta", name)
	}
	if !strings.Contains(inlined, "<ca>") || !strings.Contains(inlined, testDummyCA) || !strings.Contains(inlined, "</ca>") {
		t.Fatalf("expected external CA to be inlined, got:\n%s", inlined)
	}
	if strings.Contains(inlined, "ca ca.pem") {
		t.Fatalf("expected external ca directive to be replaced, got:\n%s", inlined)
	}

	// Verify syntax/security validation fails fast client-side.
	badPath := filepath.Join(dir, "bad.ovpn")
	badRaw := "client\nremote example.com 443\nup /bin/sh\nauth-federate\n<ca>\n" + testDummyCA + "\n</ca>\n"
	if err := os.WriteFile(badPath, []byte(badRaw), 0o600); err != nil {
		t.Fatalf("write bad.ovpn: %v", err)
	}
	if _, _, err := LoadProfileConfig(badPath); err == nil {
		t.Fatal("expected forbidden script directive profile to fail validation")
	}
}

func TestProfilesCommand(t *testing.T) {
	dir := t.TempDir()
	writeTestProfile(t, dir, "alpha.ovpn", "auth-federate")
	writeTestProfile(t, dir, "beta.ovpn", "auth-user-pass")
	if err := os.WriteFile(filepath.Join(dir, "broken.ovpn"), []byte("client\n"), 0o600); err != nil {
		t.Fatalf("write broken.ovpn: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if err := RunWithContext(context.Background(), []string{"profiles", "--dir", dir}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("profiles command failed: %v (stderr=%s)", err, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"NAME", "alpha", "saml", "beta", "user-pass", "broken", "invalid"} {
		if !strings.Contains(out, want) {
			t.Errorf("profiles output missing %q:\n%s", want, out)
		}
	}

	stdout.Reset()
	if err := RunWithContext(context.Background(), []string{"profiles", "--dir", dir, "--json"}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("profiles --json failed: %v", err)
	}
	var list []ProfileSummary
	if err := json.Unmarshal(stdout.Bytes(), &list); err != nil {
		t.Fatalf("decode profiles json: %v\n%s", err, stdout.String())
	}
	if len(list) != 3 {
		t.Fatalf("got %d profiles, want 3", len(list))
	}
}

func TestFormatBytesAndDuration(t *testing.T) {
	byteCases := []struct {
		in   uint64
		want string
	}{
		{0, "0 B"},
		{512, "512 B"},
		{1024, "1.0 KiB"},
		{1536, "1.5 KiB"},
		{2 * 1024 * 1024, "2.0 MiB"},
		{5 * 1024 * 1024 * 1024 / 4, "1.25 GiB"},
		{1024 * 1024 * 1024 * 1024, "1.00 TiB"},
	}
	for _, tc := range byteCases {
		if got := FormatBytes(tc.in); got != tc.want {
			t.Errorf("FormatBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}

	durCases := []struct {
		in   time.Duration
		want string
	}{
		{-5 * time.Second, "0s"},
		{0, "0s"},
		{45 * time.Second, "45s"},
		{5*time.Minute + 3*time.Second, "5m03s"},
		{2*time.Hour + 4*time.Minute + 9*time.Second, "2h04m09s"},
		{27*time.Hour + 5*time.Minute, "1d03h05m"},
	}
	for _, tc := range durCases {
		if got := FormatDuration(tc.in); got != tc.want {
			t.Errorf("FormatDuration(%s) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFormatWaybarAllStates(t *testing.T) {
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	origNow := nowFn
	nowFn = func() time.Time { return fixedNow }
	t.Cleanup(func() { nowFn = origNow })

	since := fixedNow.Add(-(1*time.Hour + 2*time.Minute + 3*time.Second))

	t.Run("offline", func(t *testing.T) {
		got := FormatWaybar(ipc.Status{}, true)
		if got.Class != "offline" || got.Alt != "offline" || got.Percentage != 0 {
			t.Fatalf("unexpected offline output: %+v", got)
		}
		if !strings.Contains(got.Tooltip, "not running") {
			t.Errorf("unexpected offline tooltip: %q", got.Tooltip)
		}
	})

	t.Run("disconnected with error", func(t *testing.T) {
		got := FormatWaybar(ipc.Status{State: ipc.StateDisconnected, LastError: "SAML timed out"}, false)
		if got.Class != "disconnected" || got.Percentage != 0 {
			t.Fatalf("unexpected disconnected output: %+v", got)
		}
		if !strings.Contains(got.Tooltip, "SAML timed out") {
			t.Errorf("tooltip missing last error: %q", got.Tooltip)
		}
	})

	t.Run("connecting", func(t *testing.T) {
		got := FormatWaybar(ipc.Status{
			State:      ipc.StateConnecting,
			Profile:    "manta",
			ServerIP:   "54.1.2.3",
			ServerPort: 443,
			Proto:      "udp",
		}, false)
		if got.Class != "connecting" || got.Percentage != 50 {
			t.Fatalf("unexpected connecting output: %+v", got)
		}
		if !strings.Contains(got.Tooltip, "manta") || !strings.Contains(got.Tooltip, "54.1.2.3:443") {
			t.Errorf("tooltip missing details: %q", got.Tooltip)
		}
	})

	t.Run("awaiting_auth", func(t *testing.T) {
		got := FormatWaybar(ipc.Status{
			State:   ipc.StateAwaitingAuth,
			Profile: "manta",
			AuthURL: "https://idp.example.com/saml?req=1",
		}, false)
		if got.Class != "awaiting-auth" || got.Percentage != 50 {
			t.Fatalf("unexpected awaiting-auth output: %+v", got)
		}
		if !strings.Contains(got.Tooltip, "<b>manta</b>  sign-in required") || !strings.Contains(got.Tooltip, "idp.example.com") {
			t.Errorf("tooltip missing sign-in host: %q", got.Tooltip)
		}
		if strings.Contains(got.Tooltip, "req=1") {
			t.Errorf("tooltip must not contain the full auth URL: %q", got.Tooltip)
		}
	})

	t.Run("awaiting_credentials", func(t *testing.T) {
		got := FormatWaybar(ipc.Status{
			State:           ipc.StateAwaitingCredentials,
			Profile:         "corp",
			ChallengePrompt: "Enter MFA code",
		}, false)
		if got.Class != "awaiting-auth" || got.Alt != "awaiting-auth" {
			t.Fatalf("unexpected awaiting-credentials output: %+v", got)
		}
		if !strings.Contains(got.Tooltip, "credentials required") || !strings.Contains(got.Tooltip, "Enter MFA code") {
			t.Errorf("tooltip missing prompt: %q", got.Tooltip)
		}
	})

	t.Run("connected split", func(t *testing.T) {
		got := FormatWaybar(ipc.Status{
			State:          ipc.StateConnected,
			Profile:        "manta",
			TunnelIP:       "10.100.0.5",
			TunnelMode:     "split",
			ServerIP:       "54.1.2.3",
			ServerPort:     443,
			Proto:          "udp",
			TunIface:       "tun0",
			ConnectedSince: &since,
			RxBytes:        2048,
			TxBytes:        512,
			Routes:         []string{"10.0.0.0/8", "172.16.0.0/12"},
			DNSServers:     []string{"10.0.0.2"},
		}, false)
		if got.Class != "connected" || got.Alt != "connected" || got.Percentage != 100 {
			t.Fatalf("unexpected connected split output: %+v", got)
		}
		for _, want := range []string{"<b>manta</b>  connected · split tunnel", "10.100.0.5", "54.1.2.3:443 (udp)", "1h02m03s", "↓ 2.0 KiB  ↑ 512 B", `<span alpha="60%">Routes   </span>2`, "10.0.0.2"} {
			if !strings.Contains(got.Tooltip, want) {
				t.Errorf("tooltip missing %q:\n%s", want, got.Tooltip)
			}
		}
	})

	t.Run("connected full", func(t *testing.T) {
		got := FormatWaybar(ipc.Status{
			State:          ipc.StateConnected,
			Profile:        "corp",
			TunnelIP:       "10.200.0.2",
			TunnelIPv6:     "fd00::2",
			TunnelMode:     "full",
			ConnectedSince: &since,
			RxBytes:        3 * 1024 * 1024,
			TxBytes:        1024 * 1024,
		}, false)
		if got.Class != "connected-full" || got.Alt != "connected-full" || got.Percentage != 100 {
			t.Fatalf("unexpected connected full output: %+v", got)
		}
		if !strings.Contains(got.Text, "full") {
			t.Errorf("expected full indicator in text, got %q", got.Text)
		}
		if !strings.Contains(got.Tooltip, "full tunnel") || !strings.Contains(got.Tooltip, "fd00::2") {
			t.Errorf("tooltip missing full/ipv6 details:\n%s", got.Tooltip)
		}
	})

	t.Run("reconnecting", func(t *testing.T) {
		got := FormatWaybar(ipc.Status{
			State:     ipc.StateReconnecting,
			Profile:   "manta",
			LastError: "network changed",
		}, false)
		if got.Class != "reconnecting" || got.Percentage != 50 {
			t.Fatalf("unexpected reconnecting output: %+v", got)
		}
		if !strings.Contains(got.Tooltip, "network changed") {
			t.Errorf("tooltip missing error: %q", got.Tooltip)
		}
	})
}

// TestFormatWaybarTooltipIsValidMarkup makes sure that dynamic text cannot
// break the Pango markup that Waybar parses.
func TestFormatWaybarTooltipIsValidMarkup(t *testing.T) {
	since := time.Date(2026, 6, 1, 11, 0, 0, 0, time.UTC)
	hostile := `a<b>&"'c`
	cases := map[string]ipc.Status{
		"connected": {
			State: ipc.StateConnected, Profile: hostile, TunnelIP: "10.0.0.1", TunIface: hostile,
			ServerIP: "54.1.2.3", ServerPort: 443, Proto: "udp", ConnectedSince: &since,
			Routes: []string{"10.0.0.0/8"}, DNSServers: []string{"10.0.0.2"},
		},
		"awaiting_auth": {
			State: ipc.StateAwaitingAuth, Profile: hostile,
			AuthURL: "https://idp.example.com/saml?SAMLRequest=abc&RelayState=<x>",
		},
		"awaiting_auth_bad_url": {State: ipc.StateAwaitingAuth, Profile: hostile, AuthURL: "::<not a url>&"},
		"awaiting_credentials":  {State: ipc.StateAwaitingCredentials, Profile: hostile, ChallengePrompt: hostile},
		"reconnecting":          {State: ipc.StateReconnecting, Profile: hostile, LastError: hostile},
		"connecting":            {State: ipc.StateConnecting, Profile: hostile, LastError: hostile},
		"disconnected":          {State: ipc.StateDisconnected, LastError: hostile},
	}
	for name, st := range cases {
		t.Run(name, func(t *testing.T) {
			tooltip := FormatWaybar(st, false).Tooltip
			if err := xml.Unmarshal([]byte("<markup>"+tooltip+"</markup>"), new(struct{})); err != nil {
				t.Fatalf("tooltip is not well-formed markup: %v\n%s", err, tooltip)
			}
			if strings.Contains(tooltip, hostile) {
				t.Errorf("tooltip contains unescaped text:\n%s", tooltip)
			}
			if strings.Contains(tooltip, "SAMLRequest") {
				t.Errorf("tooltip contains the auth URL query:\n%s", tooltip)
			}
		})
	}

	offline := FormatWaybar(ipc.Status{}, true).Tooltip
	if err := xml.Unmarshal([]byte("<markup>"+offline+"</markup>"), new(struct{})); err != nil {
		t.Fatalf("offline tooltip is not well-formed markup: %v", err)
	}
}

func TestRenderServiceTemplates(t *testing.T) {
	unitNoGroup := RenderSystemdUnit("/usr/bin/aws-vpn-cli", "")
	if !strings.Contains(unitNoGroup, "ExecStart=/usr/bin/aws-vpn-cli daemon\n") {
		t.Fatalf("unexpected systemd ExecStart without group:\n%s", unitNoGroup)
	}
	if !strings.Contains(unitNoGroup, "CapabilityBoundingSet=CAP_NET_ADMIN") || !strings.Contains(unitNoGroup, "WantedBy=multi-user.target") {
		t.Fatalf("systemd unit missing expected sections:\n%s", unitNoGroup)
	}

	unitWithGroup := RenderSystemdUnit("/opt/my bin/aws-vpn-cli", "wheel")
	if !strings.Contains(unitWithGroup, `ExecStart="/opt/my bin/aws-vpn-cli" daemon --group wheel`) {
		t.Fatalf("unexpected systemd ExecStart with group/spaces:\n%s", unitWithGroup)
	}

	plistNoGroup := RenderLaunchdPlist("/opt/homebrew/bin/aws-vpn-cli", "")
	if !strings.Contains(plistNoGroup, "<string>/opt/homebrew/bin/aws-vpn-cli</string>") ||
		!strings.Contains(plistNoGroup, "<string>daemon</string>") ||
		strings.Contains(plistNoGroup, "--group") {
		t.Fatalf("unexpected launchd plist without group:\n%s", plistNoGroup)
	}
	if err := xml.Unmarshal([]byte(plistNoGroup), new(any)); err != nil {
		t.Fatalf("launchd plist is invalid XML: %v", err)
	}

	plistWithGroup := RenderLaunchdPlist("/usr/local/bin/aws-vpn-cli", "staff&ops")
	if !strings.Contains(plistWithGroup, "<string>--group</string>") ||
		!strings.Contains(plistWithGroup, "<string>staff&amp;ops</string>") {
		t.Fatalf("unexpected launchd plist with group:\n%s", plistWithGroup)
	}
	if err := xml.Unmarshal([]byte(plistWithGroup), new(any)); err != nil {
		t.Fatalf("launchd plist with special chars is invalid XML: %v", err)
	}
}

func TestStatusAndDownCommands(t *testing.T) {
	fixedNow := time.Date(2026, 6, 1, 15, 30, 0, 0, time.UTC)
	origNow := nowFn
	nowFn = func() time.Time { return fixedNow }
	t.Cleanup(func() { nowFn = origNow })

	since := fixedNow.Add(-(12*time.Minute + 5*time.Second))
	sock := tempSocketPath(t)
	handler := newMockDaemonHandler(ipc.Status{
		SessionID:      "sess-1",
		State:          ipc.StateConnected,
		Profile:        "manta",
		AuthMode:       "saml",
		ServerIP:       "52.10.20.30",
		ServerPort:     443,
		Proto:          "udp",
		TunIface:       "tun0",
		TunnelIP:       "10.50.0.10",
		TunnelIPv6:     "fd00:50::10",
		TunnelMode:     "split",
		Routes:         []string{"10.0.0.0/8", "172.16.0.0/12"},
		DNSServers:     []string{"10.0.0.2"},
		DNSDomains:     []string{"corp.internal"},
		ConnectedSince: &since,
		RxBytes:        1048576,
		TxBytes:        4096,
	})
	startMockIPCServer(t, sock, handler)

	// 1. Human status
	var stdout, stderr bytes.Buffer
	if err := RunWithContext(context.Background(), []string{"status", "--socket", sock}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("status failed: %v", err)
	}
	out := stdout.String()
	for _, want := range []string{
		"State:      connected",
		"Profile:    manta",
		"Auth Mode:  saml",
		"52.10.20.30:443 (udp)",
		"10.50.0.10",
		"fd00:50::10",
		"Mode:       split",
		"Interface:  tun0",
		"10.0.0.0/8, 172.16.0.0/12",
		"10.0.0.2 (domains: corp.internal)",
		"Uptime:     12m05s",
		"1.0 MiB rx / 4.0 KiB tx",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("status output missing %q:\n%s", want, out)
		}
	}

	// 2. JSON status
	stdout.Reset()
	if err := RunWithContext(context.Background(), []string{"status", "--json", "--socket", sock}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("status --json failed: %v", err)
	}
	var parsed ipc.Status
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal status --json: %v\n%s", err, stdout.String())
	}
	if parsed.State != ipc.StateConnected || parsed.Profile != "manta" || parsed.TunnelIP != "10.50.0.10" {
		t.Fatalf("unexpected json status: %+v", parsed)
	}

	// 3. Down command
	stdout.Reset()
	if err := RunWithContext(context.Background(), []string{"down", "--socket", sock}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("down failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "Disconnected.") {
		t.Fatalf("unexpected down output: %q", stdout.String())
	}
	if got := handler.Status(context.Background()).State; got != ipc.StateDisconnected {
		t.Fatalf("daemon state after down = %q, want disconnected", got)
	}
}

func TestUpCommandSAMLBrowserFlow(t *testing.T) {
	dir := t.TempDir()
	profilePath := writeTestProfile(t, dir, "manta.ovpn", "auth-federate")
	sock := tempSocketPath(t)

	var browserMu sync.Mutex
	var openedURLs []string
	origBrowser := openBrowserFn
	openBrowserFn = func(u string) error {
		browserMu.Lock()
		openedURLs = append(openedURLs, u)
		browserMu.Unlock()
		return nil
	}
	t.Cleanup(func() { openBrowserFn = origBrowser })

	handler := newMockDaemonHandler(ipc.Status{State: ipc.StateDisconnected})
	handler.connectFn = func(_ context.Context, req ipc.ConnectRequest) (ipc.ConnectResponse, error) {
		st := handler.Publish(ipc.Status{
			SessionID: "sess-saml",
			State:     ipc.StateConnecting,
			Profile:   req.Profile,
		})
		go func() {
			time.Sleep(25 * time.Millisecond)
			handler.Publish(ipc.Status{
				SessionID: "sess-saml",
				State:     ipc.StateAwaitingAuth,
				Profile:   req.Profile,
				AuthURL:   "https://sso.example.com/aws-vpn?state=abc",
				Banners:   []string{"Welcome to Example Corp VPN"},
			})
			// Publish duplicate awaiting_auth event to verify browser only opens once.
			time.Sleep(15 * time.Millisecond)
			handler.Publish(ipc.Status{
				SessionID: "sess-saml",
				State:     ipc.StateAwaitingAuth,
				Profile:   req.Profile,
				AuthURL:   "https://sso.example.com/aws-vpn?state=abc",
				Banners:   []string{"Welcome to Example Corp VPN"},
			})
			time.Sleep(25 * time.Millisecond)
			handler.Publish(ipc.Status{
				SessionID:  "sess-saml",
				State:      ipc.StateConnected,
				Profile:    req.Profile,
				TunnelIP:   "10.99.0.4",
				TunnelMode: "split",
				TunIface:   "tun0",
				Routes:     []string{"10.0.0.0/8"},
				DNSServers: []string{"10.0.0.2"},
				Banners:    []string{"Welcome to Example Corp VPN"},
			})
		}()
		return ipc.ConnectResponse{SessionID: "sess-saml", Status: st}, nil
	}
	startMockIPCServer(t, sock, handler)

	var stdout, stderr bytes.Buffer
	args := []string{"up", profilePath, "--replace", "--dns-domain", "internal.example", "--socket", sock, "--timeout", "10s"}
	if err := RunWithContext(context.Background(), args, nil, &stdout, &stderr); err != nil {
		t.Fatalf("up failed: %v (stderr=%s)", err, stderr.String())
	}

	browserMu.Lock()
	gotURLs := append([]string(nil), openedURLs...)
	browserMu.Unlock()
	if len(gotURLs) != 1 || gotURLs[0] != "https://sso.example.com/aws-vpn?state=abc" {
		t.Fatalf("openedURLs = %v, want single SAML URL", gotURLs)
	}

	out := stdout.String()
	if strings.Count(out, "Welcome to Example Corp VPN") != 1 {
		t.Errorf("expected banner printed exactly once, got:\n%s", out)
	}
	for _, want := range []string{"Connected to manta.", "10.99.0.4", "Mode:       split", "10.0.0.0/8", "10.0.0.2"} {
		if !strings.Contains(out, want) {
			t.Errorf("up output missing %q:\n%s", want, out)
		}
	}

	handler.mu.Lock()
	req := handler.lastConnectReq
	handler.mu.Unlock()
	if !req.Options.Replace || len(req.Options.DNSDomains) != 1 || req.Options.DNSDomains[0] != "internal.example" {
		t.Fatalf("unexpected ConnectRequest options: %+v", req.Options)
	}
	if !strings.Contains(req.Config, "<ca>") {
		t.Fatalf("expected inlined config sent to daemon")
	}

	// Verify --detach warns for SAML and returns immediately without browser.
	stdout.Reset()
	stderr.Reset()
	if err := RunWithContext(context.Background(), []string{"up", profilePath, "--detach", "--socket", sock}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("up --detach failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "sess-saml") || !strings.Contains(stderr.String(), "SAML") {
		t.Fatalf("unexpected detach output stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestUpCommandInteractiveCredentialsAndMFA(t *testing.T) {
	dir := t.TempDir()
	profilePath := writeTestProfile(t, dir, "corp-ad.ovpn", "auth-user-pass")
	sock := tempSocketPath(t)

	handler := newMockDaemonHandler(ipc.Status{State: ipc.StateDisconnected})
	handler.connectFn = func(_ context.Context, req ipc.ConnectRequest) (ipc.ConnectResponse, error) {
		st := handler.Publish(ipc.Status{
			SessionID: "sess-ad",
			State:     ipc.StateAwaitingCredentials,
			Profile:   req.Profile,
		})
		return ipc.ConnectResponse{SessionID: "sess-ad", Status: st}, nil
	}
	step := 0
	handler.authFn = func(_ context.Context, req ipc.AuthRequest) error {
		step++
		switch step {
		case 1:
			// Trigger an interactive RADIUS MFA challenge after initial user/pass.
			go func() {
				handler.Publish(ipc.Status{
					SessionID:       "sess-ad",
					State:           ipc.StateAwaitingCredentials,
					Profile:         "corp-ad",
					ChallengePrompt: "Enter MFA OTP code",
					ChallengeEcho:   false,
				})
			}()
		case 2:
			go func() {
				handler.Publish(ipc.Status{
					SessionID:  "sess-ad",
					State:      ipc.StateConnected,
					Profile:    "corp-ad",
					TunnelIP:   "10.77.0.8",
					TunnelMode: "full",
				})
			}()
		}
		return nil
	}
	startMockIPCServer(t, sock, handler)

	stdin := strings.NewReader("alice\nsupersecret\n654321\n")
	var stdout, stderr bytes.Buffer
	if err := RunWithContext(context.Background(), []string{"up", profilePath, "--socket", sock, "--timeout", "10s"}, stdin, &stdout, &stderr); err != nil {
		t.Fatalf("up interactive creds failed: %v (stderr=%s)", err, stderr.String())
	}

	handler.mu.Lock()
	reqs := append([]ipc.AuthRequest(nil), handler.authReqs...)
	handler.mu.Unlock()
	if len(reqs) != 2 {
		t.Fatalf("got %d SubmitAuth requests, want 2: %+v", len(reqs), reqs)
	}
	if reqs[0].SessionID != "sess-ad" || reqs[0].Username != "alice" || reqs[0].Password != "supersecret" {
		t.Fatalf("unexpected initial auth request: %+v", reqs[0])
	}
	if reqs[1].SessionID != "sess-ad" || reqs[1].Password != "654321" {
		t.Fatalf("unexpected MFA auth request: %+v", reqs[1])
	}
	if !strings.Contains(stdout.String(), "Connected to corp-ad.") {
		t.Fatalf("unexpected stdout:\n%s", stdout.String())
	}
}

func TestUpCommandFailureReturnsLastError(t *testing.T) {
	dir := t.TempDir()
	profilePath := writeTestProfile(t, dir, "fail.ovpn", "auth-federate")
	sock := tempSocketPath(t)

	handler := newMockDaemonHandler(ipc.Status{State: ipc.StateDisconnected})
	handler.connectFn = func(_ context.Context, req ipc.ConnectRequest) (ipc.ConnectResponse, error) {
		st := handler.Publish(ipc.Status{
			SessionID: "sess-fail",
			State:     ipc.StateConnecting,
			Profile:   req.Profile,
		})
		go func() {
			time.Sleep(20 * time.Millisecond)
			// Simulate daemon clearing SessionID when transitioning to disconnected on error.
			handler.Publish(ipc.Status{
				State:     ipc.StateDisconnected,
				LastError: "authentication rejected by AWS endpoint",
			})
		}()
		return ipc.ConnectResponse{SessionID: "sess-fail", Status: st}, nil
	}
	startMockIPCServer(t, sock, handler)

	var stdout, stderr bytes.Buffer
	err := RunWithContext(context.Background(), []string{"up", profilePath, "--no-browser", "--socket", sock, "--timeout", "5s"}, nil, &stdout, &stderr)
	if err == nil {
		t.Fatal("expected error when session transitions to disconnected with LastError")
	}
	if !strings.Contains(err.Error(), "authentication rejected by AWS endpoint") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestWatchWaybarStreamingAndOfflineReconnect(t *testing.T) {
	origInit := watchBackoffInitial
	origMax := watchBackoffMax
	watchBackoffInitial = 15 * time.Millisecond
	watchBackoffMax = 40 * time.Millisecond
	t.Cleanup(func() {
		watchBackoffInitial = origInit
		watchBackoffMax = origMax
	})

	sock := tempSocketPath(t)
	handler1 := newMockDaemonHandler(ipc.Status{State: ipc.StateDisconnected})
	srv1, err := ipc.NewServer(ipc.ServerOptions{
		SocketPath: sock,
		SocketMode: 0o600,
		Handler:    handler1,
	})
	if err != nil {
		t.Fatalf("NewServer #1: %v", err)
	}
	if err := srv1.Start(); err != nil {
		t.Fatalf("Start #1: %v", err)
	}

	pr, pw := io.Pipe()
	watchCtx, watchCancel := context.WithCancel(context.Background())
	defer watchCancel()

	doneCh := make(chan error, 1)
	go func() {
		var stderr bytes.Buffer
		doneCh <- RunWithContext(watchCtx, []string{"watch", "--waybar", "--stats-interval", "0", "--socket", sock}, nil, pw, &stderr)
		_ = pw.Close()
	}()

	linesCh := make(chan WaybarOutput, 16)
	go func() {
		scanner := bufio.NewScanner(pr)
		for scanner.Scan() {
			var out WaybarOutput
			if err := json.Unmarshal(scanner.Bytes(), &out); err == nil {
				linesCh <- out
			}
		}
		close(linesCh)
	}()

	nextLine := func(t *testing.T) WaybarOutput {
		t.Helper()
		select {
		case out, ok := <-linesCh:
			if !ok {
				t.Fatal("watch stdout closed unexpectedly")
			}
			return out
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for Waybar JSON line")
			return WaybarOutput{}
		}
	}

	// 1. Initial disconnected snapshot.
	ev1 := nextLine(t)
	if ev1.Class != "disconnected" {
		t.Fatalf("first event class = %q, want disconnected", ev1.Class)
	}

	// 2. Live state transition to connected (split).
	handler1.Publish(ipc.Status{
		State:      ipc.StateConnected,
		Profile:    "manta",
		TunnelIP:   "10.1.2.3",
		TunnelMode: "split",
	})
	ev2 := nextLine(t)
	if ev2.Class != "connected" || !strings.Contains(ev2.Tooltip, "10.1.2.3") {
		t.Fatalf("second event = %+v, want connected split", ev2)
	}

	// 3. Simulate daemon shutdown/restart -> immediate offline emission.
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = srv1.Shutdown(shutCtx)
	shutCancel()

	ev3 := nextLine(t)
	if ev3.Class != "offline" {
		t.Fatalf("third event class = %q, want offline", ev3.Class)
	}

	// 4. Bring a new daemon up on the same socket -> watch reconnects automatically!
	handler2 := newMockDaemonHandler(ipc.Status{
		State:      ipc.StateConnected,
		Profile:    "corp-full",
		TunnelIP:   "10.2.3.4",
		TunnelMode: "full",
	})
	startMockIPCServer(t, sock, handler2)

	ev4 := nextLine(t)
	if ev4.Class != "connected-full" || !strings.Contains(ev4.Tooltip, "corp-full") {
		t.Fatalf("fourth event after reconnect = %+v, want connected-full", ev4)
	}

	watchCancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("watch returned error on cancel: %v", err)
	}
}

func TestFormatErrorAndExitCode(t *testing.T) {
	if got := ExitCode(nil); got != 0 {
		t.Fatalf("ExitCode(nil) = %d, want 0", got)
	}
	if got := ExitCode(usageErrorf("bad flag")); got != 2 {
		t.Fatalf("ExitCode(UsageError) = %d, want 2", got)
	}
	if got := ExitCode(errors.New("boom")); got != 1 {
		t.Fatalf("ExitCode(runtime err) = %d, want 1", got)
	}

	offlineMsg := FormatError(ipc.ErrDaemonNotRunning)
	if !strings.Contains(offlineMsg, "service install") {
		t.Errorf("FormatError(ErrDaemonNotRunning) missing install hint:\n%s", offlineMsg)
	}

	conflictMsg := FormatError(ipc.ErrAlreadyConnected(""))
	if !strings.Contains(conflictMsg, "--replace") {
		t.Errorf("FormatError(ErrAlreadyConnected) missing --replace hint:\n%s", conflictMsg)
	}
}

func TestOpenBrowserValidationAndNoBrowserFlag(t *testing.T) {
	called := 0
	orig := openBrowserFn
	openBrowserFn = func(u string) error {
		called++
		return nil
	}
	t.Cleanup(func() { openBrowserFn = orig })

	for _, bad := range []string{"", "   ", "javascript:alert(1)", "file:///etc/passwd", "not-a-url"} {
		if err := OpenBrowser(bad); err == nil {
			t.Errorf("OpenBrowser(%q) succeeded, want error", bad)
		}
	}
	if called != 0 {
		t.Fatalf("openBrowserFn called %d times on invalid URLs", called)
	}

	if err := OpenBrowser("https://sso.example.com/login"); err != nil {
		t.Fatalf("OpenBrowser valid https failed: %v", err)
	}
	if called != 1 {
		t.Fatalf("openBrowserFn called %d times, want 1", called)
	}

	// Verify --no-browser suppresses browser launch during `up`.
	dir := t.TempDir()
	profilePath := writeTestProfile(t, dir, "nobrowser.ovpn", "auth-federate")
	sock := tempSocketPath(t)
	handler := newMockDaemonHandler(ipc.Status{State: ipc.StateDisconnected})
	handler.connectFn = func(_ context.Context, req ipc.ConnectRequest) (ipc.ConnectResponse, error) {
		st := handler.Publish(ipc.Status{
			SessionID: "sess-nb",
			State:     ipc.StateAwaitingAuth,
			Profile:   req.Profile,
			AuthURL:   "https://sso.example.com/no-browser",
		})
		go func() {
			time.Sleep(15 * time.Millisecond)
			handler.Publish(ipc.Status{
				SessionID:  "sess-nb",
				State:      ipc.StateConnected,
				Profile:    req.Profile,
				TunnelIP:   "10.1.1.1",
				TunnelMode: "split",
			})
		}()
		return ipc.ConnectResponse{SessionID: "sess-nb", Status: st}, nil
	}
	startMockIPCServer(t, sock, handler)

	called = 0
	var stdout, stderr bytes.Buffer
	if err := RunWithContext(context.Background(), []string{"up", profilePath, "--no-browser", "--socket", sock, "--timeout", "5s"}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("up --no-browser failed: %v", err)
	}
	if called != 0 {
		t.Fatalf("expected --no-browser to not invoke openBrowserFn, got %d calls", called)
	}
	if !strings.Contains(stdout.String(), "https://sso.example.com/no-browser") {
		t.Errorf("expected AuthURL printed when --no-browser is set:\n%s", stdout.String())
	}
}

func TestDispatchHelpVersionAndOfflineDaemon(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := RunWithContext(context.Background(), []string{"version"}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "aws-vpn-cli ") {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if err := RunWithContext(context.Background(), []string{"help"}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("help failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "Commands:") {
		t.Fatalf("unexpected help output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if err := RunWithContext(context.Background(), []string{"up", "--help"}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("up --help should return nil, got: %v", err)
	}

	err := RunWithContext(context.Background(), []string{"does-not-exist"}, nil, &stdout, &stderr)
	if ExitCode(err) != 2 {
		t.Fatalf("unknown command exit code = %d, want 2 (err=%v)", ExitCode(err), err)
	}

	missingSock := tempSocketPath(t)
	err = RunWithContext(context.Background(), []string{"status", "--socket", missingSock}, nil, &stdout, &stderr)
	if !errors.Is(err, ipc.ErrDaemonNotRunning) {
		t.Fatalf("status against missing socket = %v, want ErrDaemonNotRunning", err)
	}
}

func TestPerProfileConfigAndUpDefaults(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("AWS_VPN_CLI_CONFIG", cfgPath)

	var stdout, stderr bytes.Buffer
	// Set per-profile split-DNS domains and custom SAML port.
	if err := RunWithContext(context.Background(), []string{
		"config", "set", "manta",
		"--dns-domain", "manta.health,internal.",
		"--dns-domain", "~corp.local",
		"--saml-port", "35002",
	}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("config set failed: %v (stderr=%s)", err, stderr.String())
	}

	// Verify config show --json reflects normalized values.
	stdout.Reset()
	if err := RunWithContext(context.Background(), []string{"config", "show", "manta", "--json"}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("config show failed: %v", err)
	}
	var gotCfg ProfileConfig
	if err := json.Unmarshal(stdout.Bytes(), &gotCfg); err != nil {
		t.Fatalf("decode config show json: %v", err)
	}
	wantDomains := []string{"manta.health", "internal", "corp.local"}
	if strings.Join(gotCfg.DNSDomains, ",") != strings.Join(wantDomains, ",") {
		t.Fatalf("DNSDomains = %v, want %v", gotCfg.DNSDomains, wantDomains)
	}
	if gotCfg.SAMLPort != 35002 {
		t.Fatalf("SAMLPort = %d, want 35002", gotCfg.SAMLPort)
	}

	// Verify `up --detach` automatically applies saved per-profile options.
	home := t.TempDir()
	t.Setenv("HOME", home)
	vpnDir := filepath.Join(home, ".vpn")
	if err := os.MkdirAll(vpnDir, 0o700); err != nil {
		t.Fatalf("mkdir .vpn: %v", err)
	}
	writeTestProfile(t, vpnDir, "manta.ovpn", "auth-federate", "auth-user-pass")

	var captured ipc.ConnectRequest
	h := newMockDaemonHandler(ipc.Status{State: ipc.StateDisconnected})
	h.connectFn = func(_ context.Context, req ipc.ConnectRequest) (ipc.ConnectResponse, error) {
		captured = req
		return ipc.ConnectResponse{
			SessionID: "sess-cfg-1",
			Status:    ipc.Status{SessionID: "sess-cfg-1", State: ipc.StateConnecting, Profile: req.Profile},
		}, nil
	}
	sock := tempSocketPath(t)
	startMockIPCServer(t, sock, h)

	stdout.Reset()
	stderr.Reset()
	if err := RunWithContext(context.Background(), []string{"up", "manta", "--detach", "--socket", sock}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("up --detach failed: %v (stderr=%s)", err, stderr.String())
	}
	if strings.Join(captured.Options.DNSDomains, ",") != strings.Join(wantDomains, ",") {
		t.Fatalf("up inherited DNSDomains = %v, want %v", captured.Options.DNSDomains, wantDomains)
	}
	if captured.Options.SAMLPort != 35002 {
		t.Fatalf("up inherited SAMLPort = %d, want 35002", captured.Options.SAMLPort)
	}

	// Explicit CLI flags override saved per-profile values.
	stdout.Reset()
	if err := RunWithContext(context.Background(), []string{
		"up", "manta", "--detach", "--socket", sock,
		"--dns-domain", "override.example",
		"--no-dns",
		"--saml-port", "35001",
	}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("up override failed: %v", err)
	}
	if strings.Join(captured.Options.DNSDomains, ",") != "override.example" || !captured.Options.NoDNS || captured.Options.SAMLPort != 35001 {
		t.Fatalf("explicit flags did not override saved config: %+v", captured.Options)
	}

	// Unset removes the saved profile config cleanly.
	stdout.Reset()
	if err := RunWithContext(context.Background(), []string{"config", "unset", "manta"}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("config unset failed: %v", err)
	}
	reloaded, err := LoadUserConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadUserConfig after unset: %v", err)
	}
	if _, exists := reloaded.Profiles["manta"]; exists {
		t.Fatalf("expected profile manta removed after unset")
	}
}
