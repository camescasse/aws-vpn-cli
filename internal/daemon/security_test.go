package daemon

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/camescasse/aws-vpn-cli/internal/ipc"
	"github.com/camescasse/aws-vpn-cli/internal/netcfg"
	"github.com/camescasse/aws-vpn-cli/internal/ovpn"
)

type fakeGuard struct {
	mu       sync.Mutex
	engaged  bool
	engages  int
	releases int
	lastSpec netcfg.GuardSpec
}

func (g *fakeGuard) Engage(spec netcfg.GuardSpec) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.engaged = true
	g.engages++
	g.lastSpec = spec
	return nil
}

func (g *fakeGuard) Release() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.engaged = false
	g.releases++
	return nil
}

func (g *fakeGuard) snapshot() (engaged bool, engages int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.engaged, g.engages
}

func connectMTLS(t *testing.T, env *testEnv, pki *testPKI, events <-chan ipc.Status, profile, ip string, opts ipc.ConnectOptions) {
	t.Helper()
	if _, err := env.client.Connect(context.Background(), ipc.ConnectRequest{
		Profile: profile,
		Config:  pki.mtlsConfig(ip),
		Options: opts,
	}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateConnected })
}

func TestDaemonKillSwitch(t *testing.T) {
	t.Run("a server halt keeps the VPN routes blocked until the user disconnects", func(t *testing.T) {
		pki := newTestPKI(t)
		srv := newMockOVPNServer(pki, modeMTLS)
		env := startTestDaemon(t, srv, nil)
		guard := &fakeGuard{}
		env.daemon.netCfg.SetGuard(guard)

		events, cancel := startEventStream(t, env.client, ipc.WatchOptions{DisableStats: true})
		defer cancel()
		waitForStatus(t, events, 2*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateDisconnected })

		connectMTLS(t, env, pki, events, "ks-halt", "52.10.30.1", ipc.ConnectOptions{})
		if engaged, _ := guard.snapshot(); !engaged {
			t.Fatal("kill switch must be active while connected")
		}
		if got := guard.lastSpec.ServerIP.String(); got != "52.10.30.1" {
			t.Fatalf("guard server exemption = %s, want 52.10.30.1", got)
		}

		// HALT is fatal: the session ends and does not reconnect.
		if err := srv.SendControlMessage("HALT"); err != nil {
			t.Fatalf("SendControlMessage: %v", err)
		}
		st := waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
			return st.State == ipc.StateDisconnected
		})
		if !st.KillSwitchActive {
			t.Fatalf("status must report the active kill switch, got %+v", st)
		}
		if !strings.Contains(st.LastError, "kill switch active") {
			t.Fatalf("LastError = %q, want a kill switch hint", st.LastError)
		}
		if engaged, _ := guard.snapshot(); !engaged {
			t.Fatal("kill switch must stay active after an unexpected stop")
		}

		// `down` without an active session releases the kill switch.
		final, err := env.client.Disconnect(context.Background())
		if err != nil {
			t.Fatalf("Disconnect: %v", err)
		}
		if final.KillSwitchActive {
			t.Fatalf("status after Disconnect still reports the kill switch: %+v", final)
		}
		if engaged, _ := guard.snapshot(); engaged {
			t.Fatal("Disconnect must release the kill switch")
		}
	})

	t.Run("an explicit disconnect releases the kill switch", func(t *testing.T) {
		pki := newTestPKI(t)
		srv := newMockOVPNServer(pki, modeMTLS)
		env := startTestDaemon(t, srv, nil)
		guard := &fakeGuard{}
		env.daemon.netCfg.SetGuard(guard)

		events, cancel := startEventStream(t, env.client, ipc.WatchOptions{DisableStats: true})
		defer cancel()
		waitForStatus(t, events, 2*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateDisconnected })

		connectMTLS(t, env, pki, events, "ks-down", "52.10.30.2", ipc.ConnectOptions{})
		st, err := env.client.Disconnect(context.Background())
		if err != nil {
			t.Fatalf("Disconnect: %v", err)
		}
		if st.KillSwitchActive || st.LastError != "" {
			t.Fatalf("unexpected status after Disconnect: %+v", st)
		}
		if engaged, _ := guard.snapshot(); engaged {
			t.Fatal("Disconnect must release the kill switch")
		}
	})

	t.Run("the kill switch stays active through an automatic reconnect", func(t *testing.T) {
		pki := newTestPKI(t)
		srv := newMockOVPNServer(pki, modeMTLS)
		env := startTestDaemon(t, srv, nil)
		guard := &fakeGuard{}
		env.daemon.netCfg.SetGuard(guard)

		events, cancel := startEventStream(t, env.client, ipc.WatchOptions{DisableStats: true})
		defer cancel()
		waitForStatus(t, events, 2*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateDisconnected })

		connectMTLS(t, env, pki, events, "ks-reconnect", "52.10.30.3", ipc.ConnectOptions{})
		// Each explicit Connect releases an old kill switch one time.
		guard.mu.Lock()
		releasesBefore := guard.releases
		guard.mu.Unlock()
		if err := srv.SendControlMessage("RESTART"); err != nil {
			t.Fatalf("SendControlMessage: %v", err)
		}

		sawBlocked := false
		waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
			if st.State == ipc.StateReconnecting && st.KillSwitchActive {
				sawBlocked = true
			}
			return sawBlocked && st.State == ipc.StateConnected
		})
		engaged, engages := guard.snapshot()
		if !engaged || engages < 2 {
			t.Fatalf("kill switch must stay active and engage again, engaged=%v engages=%d", engaged, engages)
		}
		guard.mu.Lock()
		releases := guard.releases
		guard.mu.Unlock()
		if releases != releasesBefore {
			t.Fatalf("the reconnect must not release the kill switch, releases=%d (before: %d)", releases, releasesBefore)
		}
	})

	t.Run("no_kill_switch releases the routes after an unexpected stop", func(t *testing.T) {
		pki := newTestPKI(t)
		srv := newMockOVPNServer(pki, modeMTLS)
		env := startTestDaemon(t, srv, nil)
		guard := &fakeGuard{}
		env.daemon.netCfg.SetGuard(guard)

		events, cancel := startEventStream(t, env.client, ipc.WatchOptions{DisableStats: true})
		defer cancel()
		waitForStatus(t, events, 2*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateDisconnected })

		connectMTLS(t, env, pki, events, "ks-off", "52.10.30.4", ipc.ConnectOptions{NoKillSwitch: true})
		if err := srv.SendControlMessage("HALT"); err != nil {
			t.Fatalf("SendControlMessage: %v", err)
		}
		st := waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool {
			return st.State == ipc.StateDisconnected
		})
		if st.KillSwitchActive {
			t.Fatalf("status must not report a kill switch: %+v", st)
		}
		if engaged, _ := guard.snapshot(); engaged {
			t.Fatal("kill switch must be released when the profile turns it off")
		}
	})
}

func TestDaemonRejectsProfileWithoutServerName(t *testing.T) {
	pki := newTestPKI(t)
	env := startTestDaemon(t, nil, nil)

	raw := strings.Replace(pki.mtlsConfig("52.10.31.1"),
		"verify-x509-name cvpn-endpoint-test.prod.clientvpn.us-east-1.amazonaws.com name\n", "", 1)
	_, err := env.client.Connect(context.Background(), ipc.ConnectRequest{Profile: "no-name", Config: raw})
	var httpErr *ipc.HTTPStatusError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("Connect error = %v, want 400", err)
	}
	if !strings.Contains(httpErr.Message, "verify-x509-name") {
		t.Fatalf("message = %q, want a verify-x509-name hint", httpErr.Message)
	}
}

func TestDaemonApprovedProfiles(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root is always permitted; the test needs a user that is not root")
	}
	pki := newTestPKI(t)
	srv := newMockOVPNServer(pki, modeMTLS)

	var mu sync.Mutex
	approved := map[string]bool{}
	env := startTestDaemon(t, srv, nil, func(o *Options) {
		o.AllowUntrustedProfiles = false
		o.TrustCheck = func(fingerprint string) (bool, error) {
			mu.Lock()
			defer mu.Unlock()
			return approved[fingerprint], nil
		}
	})

	events, cancel := startEventStream(t, env.client, ipc.WatchOptions{DisableStats: true})
	defer cancel()
	waitForStatus(t, events, 2*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateDisconnected })

	raw := pki.mtlsConfig("52.10.32.1")
	_, err := env.client.Connect(context.Background(), ipc.ConnectRequest{Profile: "corp", Config: raw})
	var httpErr *ipc.HTTPStatusError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusForbidden || httpErr.Code != ipc.ErrCodeUntrustedProfile {
		t.Fatalf("Connect error = %v, want 403 %s", err, ipc.ErrCodeUntrustedProfile)
	}
	if srv.DialCount() != 0 {
		t.Fatal("the daemon must not contact the server of a profile that is not approved")
	}

	cfg, err := ovpn.ParseConfig(raw)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	mu.Lock()
	approved[cfg.TrustFingerprint()] = true
	mu.Unlock()

	// The approval covers this server only. Another remote stays rejected.
	_, err = env.client.Connect(context.Background(), ipc.ConnectRequest{Profile: "corp", Config: pki.mtlsConfig("203.0.113.66")})
	if !errors.As(err, &httpErr) || httpErr.Code != ipc.ErrCodeUntrustedProfile {
		t.Fatalf("Connect with a changed remote = %v, want %s", err, ipc.ErrCodeUntrustedProfile)
	}
	// A local DNS option also changes the fingerprint.
	_, err = env.client.Connect(context.Background(), ipc.ConnectRequest{Profile: "corp", Config: "dhcp-option DNS 203.0.113.53\n" + raw})
	if !errors.As(err, &httpErr) || httpErr.Code != ipc.ErrCodeUntrustedProfile {
		t.Fatalf("Connect with an added DNS option = %v, want %s", err, ipc.ErrCodeUntrustedProfile)
	}

	if _, err := env.client.Connect(context.Background(), ipc.ConnectRequest{Profile: "corp", Config: raw}); err != nil {
		t.Fatalf("Connect with the approved profile: %v", err)
	}
	waitForStatus(t, events, 5*time.Second, func(st ipc.Status) bool { return st.State == ipc.StateConnected })
}
