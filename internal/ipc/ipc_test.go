package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockHandler is a thread-safe in-memory daemon Handler used for IPC tests.
type mockHandler struct {
	mu                 sync.Mutex
	health             HealthResponse
	status             Status
	seq                uint64
	subs               map[int]chan Status
	nextSubID          int
	lastStatsIntervals []time.Duration
	lastConnectCred    PeerCred
	lastConnectReq     ConnectRequest
	lastAuthCred       PeerCred
	lastAuthReq        AuthRequest
	lastDisconnectCred PeerCred
	unsubCount         int
}

func newMockHandler() *mockHandler {
	now := time.Now().UTC().Truncate(time.Millisecond)
	return &mockHandler{
		health: HealthResponse{
			Version: "0.1.0-test",
			PID:     os.Getpid(),
			OS:      runtime.GOOS,
			Arch:    runtime.GOARCH,
		},
		status: Status{
			Seq:       1,
			Timestamp: now,
			State:     StateDisconnected,
		},
		seq:  1,
		subs: make(map[int]chan Status),
	}
}

func (m *mockHandler) Health(_ context.Context) HealthResponse {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health
}

func (m *mockHandler) Status(_ context.Context) Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

func (m *mockHandler) Subscribe(_ context.Context, statsInterval time.Duration) (<-chan Status, func()) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.lastStatsIntervals = append(m.lastStatsIntervals, statsInterval)
	id := m.nextSubID
	m.nextSubID++

	ch := make(chan Status, 32)
	// Immediate current snapshot.
	ch <- m.status
	m.subs[id] = ch

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			delete(m.subs, id)
			m.unsubCount++
		})
	}
	return ch, unsub
}

func (m *mockHandler) publishLocked(st Status) {
	m.seq++
	st.Seq = m.seq
	if st.Timestamp.IsZero() {
		st.Timestamp = time.Now().UTC().Truncate(time.Millisecond)
	}
	m.status = st
	for _, ch := range m.subs {
		select {
		case ch <- st:
		default:
		}
	}
}

func (m *mockHandler) Publish(st Status) Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.publishLocked(st)
	return m.status
}

func (m *mockHandler) Connect(_ context.Context, cred PeerCred, req ConnectRequest) (ConnectResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.lastConnectCred = cred
	m.lastConnectReq = req

	if req.Profile == "" && req.Config == "" {
		return ConnectResponse{}, ErrBadRequest(ErrCodeBadRequest, "profile or config is required")
	}
	if m.status.State != StateDisconnected && !req.Options.Replace {
		return ConnectResponse{}, ErrAlreadyConnected("session already active")
	}

	sessionID := fmt.Sprintf("sess-%d", m.seq+1)
	m.publishLocked(Status{
		SessionID: sessionID,
		State:     StateConnecting,
		Profile:   req.Profile,
		AuthMode:  "saml",
	})
	return ConnectResponse{
		SessionID: sessionID,
		Status:    m.status,
	}, nil
}

func (m *mockHandler) SubmitAuth(_ context.Context, cred PeerCred, req AuthRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.lastAuthCred = cred
	m.lastAuthReq = req

	if req.SessionID != "" && req.SessionID != m.status.SessionID {
		return ErrNotFound("session_not_found", "unknown session id")
	}
	if m.status.State != StateAwaitingAuth && m.status.State != StateAwaitingCredentials && m.status.State != StateConnecting {
		return ErrConflict("not_awaiting_auth", "daemon is not awaiting authentication")
	}

	next := m.status
	next.State = StateAuthenticating
	next.AuthURL = ""
	next.ChallengePrompt = ""
	m.publishLocked(next)
	return nil
}

func (m *mockHandler) Disconnect(_ context.Context, cred PeerCred) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.lastDisconnectCred = cred
	m.publishLocked(Status{
		State: StateDisconnected,
	})
	return m.status, nil
}

func (m *mockHandler) subStats() (active int, unsubs int, intervals []time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]time.Duration, len(m.lastStatsIntervals))
	copy(cp, m.lastStatsIntervals)
	return len(m.subs), m.unsubCount, cp
}

func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "avc-ipc-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func startTestServer(t *testing.T, opts ServerOptions) (*Server, *Client, *mockHandler) {
	t.Helper()

	var h *mockHandler
	if opts.Handler == nil {
		h = newMockHandler()
		opts.Handler = h
	} else if mh, ok := opts.Handler.(*mockHandler); ok {
		h = mh
	}

	if opts.SocketPath == "" {
		opts.SocketPath = filepath.Join(shortSocketDir(t), "d.sock")
	}

	srv, err := NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Server.Start: %v", err)
	}

	client := NewClient(opts.SocketPath)
	t.Cleanup(func() {
		client.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("Server.Shutdown: %v", err)
		}
	})

	return srv, client, h
}

func TestDefaultSocketPath(t *testing.T) {
	t.Setenv(EnvSocketPath, "")
	got := DefaultSocketPath()
	want := DefaultLinuxSocketPath
	if runtime.GOOS == "darwin" {
		want = DefaultDarwinSocketPath
	}
	if got != want {
		t.Fatalf("DefaultSocketPath() = %q, want %q", got, want)
	}

	custom := "/tmp/custom-vpn.sock"
	t.Setenv(EnvSocketPath, custom)
	if got := DefaultSocketPath(); got != custom {
		t.Fatalf("DefaultSocketPath() with env = %q, want %q", got, custom)
	}
}

func TestStatusJSONRequiredFieldsAlwaysPresent(t *testing.T) {
	st := Status{
		Seq:       0,
		Timestamp: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC),
		State:     StateDisconnected,
		RxBytes:   0,
		TxBytes:   0,
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}

	required := []string{"seq", "timestamp", "state", "rx_bytes", "tx_bytes"}
	for _, k := range required {
		if _, ok := m[k]; !ok {
			t.Errorf("required key %q missing from JSON: %s", k, raw)
		}
	}

	optional := []string{
		"session_id", "profile", "auth_mode", "server_ip", "server_port",
		"proto", "tun_iface", "tunnel_ip", "tunnel_ipv6", "tunnel_mode",
		"routes", "dns_servers", "dns_domains", "banners", "connected_since",
		"auth_url", "challenge_prompt", "challenge_echo", "last_error",
	}
	for _, k := range optional {
		if _, ok := m[k]; ok {
			t.Errorf("zero-valued optional key %q should be omitted from JSON: %s", k, raw)
		}
	}
}

func TestHealthStatusConnectAuthDisconnectAndPeerCred(t *testing.T) {
	_, client, h := startTestServer(t, ServerOptions{})
	ctx := context.Background()

	// GET /v1/health
	health, err := client.Health(ctx)
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if health.Version != "0.1.0-test" || health.PID != os.Getpid() || health.OS != runtime.GOOS || health.Arch != runtime.GOARCH {
		t.Fatalf("unexpected HealthResponse: %+v", health)
	}

	// GET /v1/status
	st, err := client.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.State != StateDisconnected || st.Seq != 1 {
		t.Fatalf("unexpected initial Status: %+v", st)
	}

	// POST /v1/connect -> 202 Accepted
	connResp, err := client.Connect(ctx, ConnectRequest{
		Profile: "prod-eu",
		Config:  "client\ndev tun\n",
		Auth: &ConnectAuth{
			Username: "alice",
			Password: "secret",
		},
		Options: ConnectOptions{
			SAMLPort:   35001,
			TimeoutSec: 30,
			DNSDomains: []string{"corp.internal"},
		},
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if connResp.SessionID == "" || connResp.Status.State != StateConnecting || connResp.Status.Profile != "prod-eu" {
		t.Fatalf("unexpected ConnectResponse: %+v", connResp)
	}

	// Verify PeerCred captured via SO_PEERCRED / LOCAL_PEERCRED.
	h.mu.Lock()
	connectCred := h.lastConnectCred
	connectReq := h.lastConnectReq
	h.mu.Unlock()

	if !connectCred.Known {
		t.Fatalf("expected PeerCred.Known == true")
	}
	if connectCred.UID != os.Geteuid() {
		t.Errorf("PeerCred.UID = %d, want %d", connectCred.UID, os.Geteuid())
	}
	if connectCred.GID != os.Getegid() {
		t.Errorf("PeerCred.GID = %d, want %d", connectCred.GID, os.Getegid())
	}
	if connectCred.PID != os.Getpid() {
		t.Errorf("PeerCred.PID = %d, want %d", connectCred.PID, os.Getpid())
	}
	if connectReq.Auth == nil || connectReq.Auth.Username != "alice" || connectReq.Options.SAMLPort != 35001 {
		t.Errorf("ConnectRequest mismatch: %+v", connectReq)
	}

	// Second Connect without replace -> 409 Conflict (already_connected).
	_, err = client.Connect(ctx, ConnectRequest{Profile: "staging"})
	if err == nil {
		t.Fatalf("expected 409 Conflict on duplicate Connect")
	}
	var httpErr *HTTPStatusError
	if !errors.As(err, &httpErr) {
		t.Fatalf("expected *HTTPStatusError, got %T: %v", err, err)
	}
	if httpErr.StatusCode != http.StatusConflict || httpErr.Code != ErrCodeAlreadyConnected {
		t.Fatalf("got HTTP %d (%s), want 409 (%s)", httpErr.StatusCode, httpErr.Code, ErrCodeAlreadyConnected)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != ErrCodeAlreadyConnected {
		t.Fatalf("errors.As(*APIError) failed: err=%v, apiErr=%+v", err, apiErr)
	}

	// Connect with replace: true -> succeeds with new session.
	replaced, err := client.Connect(ctx, ConnectRequest{
		Profile: "staging",
		Options: ConnectOptions{Replace: true},
	})
	if err != nil {
		t.Fatalf("Connect(replace=true): %v", err)
	}
	if replaced.SessionID == connResp.SessionID || replaced.Status.Profile != "staging" {
		t.Fatalf("unexpected replaced ConnectResponse: %+v", replaced)
	}

	// Transition to awaiting_auth and SubmitAuth.
	h.Publish(Status{
		SessionID: replaced.SessionID,
		State:     StateAwaitingAuth,
		Profile:   "staging",
		AuthURL:   "https://sso.example.com/saml",
	})

	// Wrong session ID -> 404 Not Found.
	err = client.SubmitAuth(ctx, AuthRequest{
		SessionID:    "nonexistent",
		SAMLResponse: "base64data",
	})
	var notFoundErr *HTTPStatusError
	if !errors.As(err, &notFoundErr) || notFoundErr.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 Not Found, got %v", err)
	}

	// Valid SubmitAuth -> 200 OK.
	if err := client.SubmitAuth(ctx, AuthRequest{
		SessionID:    replaced.SessionID,
		SAMLResponse: "base64-saml-assertion",
	}); err != nil {
		t.Fatalf("SubmitAuth: %v", err)
	}

	h.mu.Lock()
	authReq := h.lastAuthReq
	authCred := h.lastAuthCred
	h.mu.Unlock()
	if authReq.SAMLResponse != "base64-saml-assertion" || !authCred.Known || authCred.PID != os.Getpid() {
		t.Fatalf("unexpected SubmitAuth capture: req=%+v cred=%+v", authReq, authCred)
	}

	// Verify status transitioned to authenticating.
	st, err = client.Status(ctx)
	if err != nil {
		t.Fatalf("Status after auth: %v", err)
	}
	if st.State != StateAuthenticating {
		t.Fatalf("state = %q, want %q", st.State, StateAuthenticating)
	}

	// POST /v1/disconnect -> 200 OK.
	discStatus, err := client.Disconnect(ctx)
	if err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if discStatus.State != StateDisconnected {
		t.Fatalf("Disconnect state = %q, want %q", discStatus.State, StateDisconnected)
	}
}

func TestBodySizeLimits(t *testing.T) {
	_, client, _ := startTestServer(t, ServerOptions{})
	ctx := context.Background()

	// >512 KiB on /v1/connect must be rejected with 413 Request Entity Too Large.
	bigConfig := strings.Repeat("A", (512<<10)+1024)
	_, err := client.Connect(ctx, ConnectRequest{
		Profile: "huge",
		Config:  bigConfig,
	})
	var httpErr *HTTPStatusError
	if !errors.As(err, &httpErr) {
		t.Fatalf("expected HTTPStatusError for oversized Connect, got %T: %v", err, err)
	}
	if httpErr.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("Connect >512 KiB status = %d, want %d", httpErr.StatusCode, http.StatusRequestEntityTooLarge)
	}

	// >64 KiB on /v1/auth must be rejected with 413 Request Entity Too Large.
	bigSAML := strings.Repeat("B", (64<<10)+1024)
	err = client.SubmitAuth(ctx, AuthRequest{
		SAMLResponse: bigSAML,
	})
	httpErr = nil
	if !errors.As(err, &httpErr) {
		t.Fatalf("expected HTTPStatusError for oversized SubmitAuth, got %T: %v", err, err)
	}
	if httpErr.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("SubmitAuth >64 KiB status = %d, want %d", httpErr.StatusCode, http.StatusRequestEntityTooLarge)
	}
}

func TestAllowedUIDEnforcement(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root (UID 0 is always allowed)")
	}

	// Configure AllowedUIDs excluding the current process's UID.
	disallowedUID := os.Geteuid() + 10000
	_, client, _ := startTestServer(t, ServerOptions{
		AllowedUIDs: []int{disallowedUID},
	})
	ctx := context.Background()

	// Read-only endpoints still succeed.
	if _, err := client.Health(ctx); err != nil {
		t.Fatalf("Health should succeed: %v", err)
	}
	if _, err := client.Status(ctx); err != nil {
		t.Fatalf("Status should succeed: %v", err)
	}

	// Mutating endpoints must all return 403 Forbidden.
	checkForbidden := func(name string, err error) {
		t.Helper()
		var httpErr *HTTPStatusError
		if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusForbidden {
			t.Errorf("%s: expected 403 Forbidden, got %v", name, err)
		}
	}

	_, err := client.Connect(ctx, ConnectRequest{Profile: "prod"})
	checkForbidden("Connect", err)
	checkForbidden("SubmitAuth", client.SubmitAuth(ctx, AuthRequest{Username: "u"}))
	_, err = client.Disconnect(ctx)
	checkForbidden("Disconnect", err)

	// Server allowing our current UID permits mutations.
	_, allowedClient, _ := startTestServer(t, ServerOptions{
		AllowedUIDs: []int{os.Geteuid()},
	})
	if _, err := allowedClient.Connect(ctx, ConnectRequest{Profile: "prod"}); err != nil {
		t.Fatalf("Connect with allowed UID failed: %v", err)
	}
}

func TestWatchEventsNDJSONAndSSE(t *testing.T) {
	for _, tc := range []struct {
		name   string
		format EventFormat
	}{
		{name: "ndjson", format: FormatNDJSON},
		{name: "sse", format: FormatSSE},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, client, h := startTestServer(t, ServerOptions{})

			watchCtx, cancel := context.WithCancel(context.Background())
			defer cancel()

			eventsCh := make(chan Status, 16)
			errCh := make(chan error, 1)

			go func() {
				errCh <- client.WatchEvents(watchCtx, WatchOptions{
					Format:        tc.format,
					StatsInterval: 500 * time.Millisecond,
				}, func(st Status) error {
					eventsCh <- st
					return nil
				})
			}()

			// 1. Immediate initial snapshot.
			first := recvStatus(t, eventsCh)
			if first.State != StateDisconnected || first.Seq != 1 {
				t.Fatalf("first event = %+v, want disconnected seq=1", first)
			}

			// 2. Live state transitions.
			now := time.Now().UTC().Truncate(time.Millisecond)
			transitions := []Status{
				{SessionID: "s1", State: StateConnecting, Profile: "prod"},
				{SessionID: "s1", State: StateAwaitingAuth, Profile: "prod", AuthURL: "https://idp.example/login"},
				{SessionID: "s1", State: StateConfiguring, Profile: "prod"},
				{
					SessionID:      "s1",
					State:          StateConnected,
					Profile:        "prod",
					TunIface:       "tun0",
					TunnelIP:       "10.0.0.2/24",
					ConnectedSince: &now,
					RxBytes:        1024,
					TxBytes:        2048,
				},
			}
			for _, want := range transitions {
				h.Publish(want)
				got := recvStatus(t, eventsCh)
				if got.State != want.State || got.Profile != want.Profile || got.AuthURL != want.AuthURL || got.RxBytes != want.RxBytes || got.TxBytes != want.TxBytes {
					t.Fatalf("transition mismatch: got %+v, want state=%s", got, want.State)
				}
			}

			// 3. Clean context cancellation.
			cancel()
			select {
			case err := <-errCh:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("WatchEvents returned %v, want context.Canceled", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for WatchEvents to exit after cancel")
			}

			// 4. Verify server cleaned up subscription and parsed stats_interval.
			waitFor(t, 2*time.Second, func() bool {
				active, unsubs, intervals := h.subStats()
				return active == 0 && unsubs == 1 && len(intervals) == 1 && intervals[0] == 500*time.Millisecond
			}, "subscription cleanup and stats_interval=500ms")
		})
	}
}

func TestWatchEventsMultiSubscriberFanout(t *testing.T) {
	_, client, h := startTestServer(t, ServerOptions{})

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	ctx3, cancel3 := context.WithCancel(context.Background())
	defer cancel3()

	ch1 := make(chan Status, 16)
	ch2 := make(chan Status, 16)
	ch3 := make(chan Status, 16)
	errCh := make(chan error, 3)

	go func() {
		errCh <- client.WatchEvents(ctx1, WatchOptions{Format: FormatNDJSON}, func(st Status) error {
			ch1 <- st
			return nil
		})
	}()
	go func() {
		errCh <- client.WatchEvents(ctx2, WatchOptions{Format: FormatSSE, DisableStats: true}, func(st Status) error {
			ch2 <- st
			return nil
		})
	}()
	go func() {
		errCh <- client.WatchEvents(ctx3, WatchOptions{Format: FormatSSE}, func(st Status) error {
			ch3 <- st
			return nil
		})
	}()

	// Wait for all 3 subscribers to receive the initial snapshot.
	_ = recvStatus(t, ch1)
	_ = recvStatus(t, ch2)
	_ = recvStatus(t, ch3)

	// Broadcast two live transitions; every subscriber must receive both in order.
	h.Publish(Status{SessionID: "fan", State: StateConnecting, Profile: "corp"})
	h.Publish(Status{SessionID: "fan", State: StateConnected, Profile: "corp", RxBytes: 42, TxBytes: 99})

	for idx, ch := range []chan Status{ch1, ch2, ch3} {
		s1 := recvStatus(t, ch)
		s2 := recvStatus(t, ch)
		if s1.State != StateConnecting || s2.State != StateConnected || s2.RxBytes != 42 || s2.TxBytes != 99 {
			t.Fatalf("subscriber %d got unexpected sequence: %+v, %+v", idx+1, s1, s2)
		}
	}

	// Verify stats_interval=0 was recorded for the DisableStats subscriber.
	_, _, intervals := h.subStats()
	foundZero := false
	foundDefault := false
	for _, iv := range intervals {
		if iv == 0 {
			foundZero = true
		}
		if iv == DefaultStatsInterval {
			foundDefault = true
		}
	}
	if !foundZero || !foundDefault {
		t.Fatalf("expected both 0 and default (%v) in stats_intervals, got %v", DefaultStatsInterval, intervals)
	}

	cancel1()
	cancel2()
	cancel3()
	for i := 0; i < 3; i++ {
		select {
		case err := <-errCh:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("subscriber %d exited with %v, want context.Canceled", i+1, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for subscriber %d to exit", i+1)
		}
	}

	waitFor(t, 2*time.Second, func() bool {
		active, unsubs, _ := h.subStats()
		return active == 0 && unsubs == 3
	}, "all 3 subscriptions cleaned up")
}

func TestSSEAcceptHeaderAndExactWireFormat(t *testing.T) {
	srv, _, _ := startTestServer(t, ServerOptions{})

	// Raw HTTP request with Accept: text/event-stream and NO ?format=sse param.
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", srv.SocketPath())
			},
		},
	}
	defer httpClient.CloseIdleConnections()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/events?stats_interval=0", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/event-stream")

	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/events: %v", err)
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}

	reader := bufio.NewReader(resp.Body)
	line1, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	line2, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	line3, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	line4, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}

	if line1 != "id: 1\n" {
		t.Errorf("SSE line 1 = %q, want %q", line1, "id: 1\n")
	}
	if line2 != "event: status\n" {
		t.Errorf("SSE line 2 = %q, want %q", line2, "event: status\n")
	}
	if !strings.HasPrefix(line3, "data: ") || !strings.HasSuffix(line3, "\n") {
		t.Errorf("SSE line 3 = %q, want 'data: <json>\\n'", line3)
	}
	var st Status
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line3, "data: ")), &st); err != nil {
		t.Fatalf("unmarshal SSE data JSON: %v", err)
	}
	if st.Seq != 1 || st.State != StateDisconnected {
		t.Errorf("unexpected SSE Status: %+v", st)
	}
	if line4 != "\n" {
		t.Errorf("SSE terminating line = %q, want blank newline", line4)
	}
}

func TestStaleSocketCleanupAndRegularFileProtection(t *testing.T) {
	t.Run("stale_socket_cleaned_up", func(t *testing.T) {
		sockPath := filepath.Join(shortSocketDir(t), "d.sock")

		// Create a real Unix socket and close it without unlinking to simulate a crashed daemon.
		rawLn, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		rawLn.(*net.UnixListener).SetUnlinkOnClose(false)
		if err := rawLn.Close(); err != nil {
			t.Fatalf("rawLn.Close: %v", err)
		}

		// Client against stale socket should see ErrDaemonNotRunning (ECONNREFUSED).
		client := NewClient(sockPath)
		defer client.CloseIdleConnections()
		if _, err := client.Health(context.Background()); !errors.Is(err, ErrDaemonNotRunning) {
			t.Fatalf("Health on stale socket: got %v, want ErrDaemonNotRunning", err)
		}

		// Server.Start() must detect ECONNREFUSED on ModeSocket, remove the stale socket, and start.
		srv, err := NewServer(ServerOptions{
			SocketPath: sockPath,
			Handler:    newMockHandler(),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Server.Start over stale socket failed: %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		}()

		if _, err := client.Health(context.Background()); err != nil {
			t.Fatalf("Health after stale socket recovery: %v", err)
		}
	})

	t.Run("refuses_to_remove_regular_file", func(t *testing.T) {
		filePath := filepath.Join(t.TempDir(), "not-a-socket")
		const sentinel = "do not delete me\n"
		if err := os.WriteFile(filePath, []byte(sentinel), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		srv, err := NewServer(ServerOptions{
			SocketPath: filePath,
			Handler:    newMockHandler(),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		if err := srv.Start(); err == nil {
			_ = srv.Shutdown(context.Background())
			t.Fatal("expected Server.Start to fail when target path is a regular file")
		}

		data, err := os.ReadFile(filePath)
		if err != nil {
			t.Fatalf("regular file was removed or unreadable: %v", err)
		}
		if string(data) != sentinel {
			t.Fatalf("regular file contents modified: got %q, want %q", string(data), sentinel)
		}
	})

	t.Run("refuses_when_active_daemon_running", func(t *testing.T) {
		srv1, client, _ := startTestServer(t, ServerOptions{})

		srv2, err := NewServer(ServerOptions{
			SocketPath: srv1.SocketPath(),
			Handler:    newMockHandler(),
		})
		if err != nil {
			t.Fatalf("NewServer 2: %v", err)
		}
		if err := srv2.Start(); err == nil {
			_ = srv2.Shutdown(context.Background())
			t.Fatal("expected second Server.Start to fail when active daemon is running")
		}

		// First server must remain healthy and unaffected.
		if _, err := client.Health(context.Background()); err != nil {
			t.Fatalf("original server unhealthy after duplicate Start attempt: %v", err)
		}
	})
}

func TestErrDaemonNotRunningWhenSocketAbsent(t *testing.T) {
	missingSock := filepath.Join(shortSocketDir(t), "missing", "d.sock")
	client := NewClient(missingSock)
	defer client.CloseIdleConnections()

	ctx := context.Background()

	if _, err := client.Health(ctx); !errors.Is(err, ErrDaemonNotRunning) {
		t.Errorf("Health: got %v, want ErrDaemonNotRunning", err)
	}
	if _, err := client.Status(ctx); !errors.Is(err, ErrDaemonNotRunning) {
		t.Errorf("Status: got %v, want ErrDaemonNotRunning", err)
	}
	if _, err := client.Connect(ctx, ConnectRequest{Profile: "p"}); !errors.Is(err, ErrDaemonNotRunning) {
		t.Errorf("Connect: got %v, want ErrDaemonNotRunning", err)
	}
	if err := client.SubmitAuth(ctx, AuthRequest{}); !errors.Is(err, ErrDaemonNotRunning) {
		t.Errorf("SubmitAuth: got %v, want ErrDaemonNotRunning", err)
	}
	if _, err := client.Disconnect(ctx); !errors.Is(err, ErrDaemonNotRunning) {
		t.Errorf("Disconnect: got %v, want ErrDaemonNotRunning", err)
	}
	if err := client.WatchEvents(ctx, WatchOptions{}, func(Status) error { return nil }); !errors.Is(err, ErrDaemonNotRunning) {
		t.Errorf("WatchEvents: got %v, want ErrDaemonNotRunning", err)
	}
}

func TestShutdownRemovesSocketAndClosesWatchers(t *testing.T) {
	sockPath := filepath.Join(shortSocketDir(t), "sub", "d.sock")
	h := newMockHandler()
	srv, err := NewServer(ServerOptions{
		SocketPath: sockPath,
		SocketMode: 0o600,
		Handler:    h,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("Lstat socket: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("socket mode = %#o, want 0600", fi.Mode().Perm())
	}

	client := NewClient(sockPath)
	defer client.CloseIdleConnections()

	gotFirst := make(chan struct{}, 1)
	watchDone := make(chan error, 1)
	go func() {
		watchDone <- client.WatchEvents(context.Background(), WatchOptions{Format: FormatNDJSON}, func(Status) error {
			select {
			case gotFirst <- struct{}{}:
			default:
			}
			return nil
		})
	}()

	select {
	case <-gotFirst:
	case <-time.After(3 * time.Second):
		t.Fatal("watcher did not receive initial snapshot")
	}

	// Shutdown must return promptly even with an active event stream.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	// Watcher must exit cleanly (nil EOF) once server closes the stream.
	select {
	case err := <-watchDone:
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("WatchEvents after Shutdown: got %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watcher did not exit after server Shutdown")
	}

	// Socket file must be removed.
	if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected socket %s to be removed after Shutdown, Lstat err = %v", sockPath, err)
	}
}

func TestInvalidRequestsAndErrorMapping(t *testing.T) {
	srv, _, _ := startTestServer(t, ServerOptions{})

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", srv.SocketPath())
			},
		},
	}
	defer httpClient.CloseIdleConnections()

	checkResp := func(method, path, body string, wantStatus int, wantCode string) {
		t.Helper()
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, "http://unix"+path, r)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != wantStatus {
			t.Errorf("%s %s: status = %d, want %d", method, path, resp.StatusCode, wantStatus)
		}
		var apiErr APIError
		if err := json.NewDecoder(resp.Body).Decode(&apiErr); err != nil {
			t.Errorf("%s %s: decode APIError: %v", method, path, err)
			return
		}
		if apiErr.Code != wantCode {
			t.Errorf("%s %s: code = %q, want %q", method, path, apiErr.Code, wantCode)
		}
	}

	checkResp(http.MethodGet, "/v1/does-not-exist", "", http.StatusNotFound, ErrCodeNotFound)
	checkResp(http.MethodPost, "/v1/health", "", http.StatusMethodNotAllowed, ErrCodeMethodNotAllowed)
	checkResp(http.MethodGet, "/v1/connect", "", http.StatusMethodNotAllowed, ErrCodeMethodNotAllowed)
	checkResp(http.MethodPost, "/v1/connect", "", http.StatusBadRequest, ErrCodeBadRequest)
	checkResp(http.MethodPost, "/v1/connect", "{invalid-json", http.StatusBadRequest, ErrCodeBadRequest)
	checkResp(http.MethodGet, "/v1/events?format=xml", "", http.StatusBadRequest, ErrCodeBadRequest)
	checkResp(http.MethodGet, "/v1/events?stats_interval=-5s", "", http.StatusBadRequest, ErrCodeBadRequest)
	checkResp(http.MethodGet, "/v1/events?stats_interval=nope", "", http.StatusBadRequest, ErrCodeBadRequest)
}

func TestExactHTTPStatusCodesAndSocketPermissions(t *testing.T) {
	// Default SocketMode is 0660, and SocketGroup with current primary group succeeds.
	var groupName string
	if grp, err := user.LookupGroupId(strconv.Itoa(os.Getegid())); err == nil {
		groupName = grp.Name
	}

	srv, _, _ := startTestServer(t, ServerOptions{
		SocketGroup: groupName,
	})
	fi, err := os.Lstat(srv.SocketPath())
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	if fi.Mode().Perm() != DefaultSocketMode {
		t.Errorf("default socket mode = %#o, want %#o", fi.Mode().Perm(), DefaultSocketMode)
	}

	// Verify ReadOnlyOpen defaults SocketMode to 0666.
	roSrv, _, _ := startTestServer(t, ServerOptions{
		ReadOnlyOpen: true,
	})
	roFi, err := os.Lstat(roSrv.SocketPath())
	if err != nil {
		t.Fatalf("Lstat ReadOnlyOpen socket: %v", err)
	}
	if roFi.Mode().Perm() != ReadOnlyOpenSocketMode {
		t.Errorf("ReadOnlyOpen socket mode = %#o, want %#o", roFi.Mode().Perm(), ReadOnlyOpenSocketMode)
	}

	// Verify exact HTTP status codes: 202 for /v1/connect, 200 for /v1/auth and /v1/disconnect.
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", srv.SocketPath())
			},
		},
	}
	defer httpClient.CloseIdleConnections()

	resp, err := httpClient.Post("http://unix/v1/connect", "application/json", strings.NewReader(`{"profile":"prod"}`))
	if err != nil {
		t.Fatalf("POST /v1/connect: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /v1/connect status = %d, want %d", resp.StatusCode, http.StatusAccepted)
	}

	resp, err = httpClient.Post("http://unix/v1/auth", "application/json", strings.NewReader(`{"saml_response":"abc"}`))
	if err != nil {
		t.Fatalf("POST /v1/auth: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/auth status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	resp, err = httpClient.Post("http://unix/v1/disconnect", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /v1/disconnect: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/disconnect status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
}

func recvStatus(t *testing.T, ch <-chan Status) Status {
	t.Helper()
	select {
	case st := <-ch:
		return st
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for status event")
		return Status{}
	}
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}
