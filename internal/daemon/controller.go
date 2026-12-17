package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/camescasse/aws-vpn-cli/internal/ipc"
	"github.com/camescasse/aws-vpn-cli/internal/netcfg"
	"github.com/camescasse/aws-vpn-cli/internal/netmon"
	"github.com/camescasse/aws-vpn-cli/internal/ovpn"
	"github.com/camescasse/aws-vpn-cli/internal/tun"
	"github.com/camescasse/aws-vpn-cli/internal/version"
)

const (
	defaultSAMLAuthTimeout    = 5 * time.Minute
	defaultReconnectBaseDelay = 1 * time.Second
	defaultReconnectMaxDelay  = 30 * time.Second
	defaultNetCfgTimeout      = 15 * time.Second
	sleepSAMLLastError        = "disconnected on system sleep; reconnect to re-authenticate"
	sleepNonSAMLLastError     = "disconnected on system sleep; will reconnect on wake"
)

type stopReason int

const (
	stopReasonNone stopReason = iota
	stopReasonUserDisconnect
	stopReasonReplace
	stopReasonSleep
	stopReasonDaemonShutdown
)

type reconnectSpec struct {
	profile   string
	rawConfig string
	cfg       *ovpn.Config
	authMode  string
	creds     ovpn.Credentials
	options   ipc.ConnectOptions
	endpoint  *ovpn.ResolvedEndpoint
}

type tunnelAttempt struct {
	client     *ovpn.Client
	tunDev     tun.Device
	pumpCancel context.CancelFunc
	pumpWG     sync.WaitGroup
}

type vpnSession struct {
	id               string
	profile          string
	rawConfig        string
	cfg              *ovpn.Config
	authMode         string
	options          ipc.ConnectOptions
	startAsReconnect bool

	ctx       context.Context
	cancel    context.CancelFunc
	doneCh    chan struct{}
	netDropCh chan error

	mu            sync.Mutex
	creds         ovpn.Credentials
	stopReason    stopReason
	connected     bool
	ovpnClient    *ovpn.Client
	tunDev        tun.Device
	awaitingSAML  bool
	samlCh        chan string
	awaitingCreds bool
	credsCh       chan ovpn.Credentials
	banners       []string
	status        ipc.Status
	// lastEndpoint is the server address of the last successful handshake. A
	// reconnect uses it when the kill switch blocks DNS.
	lastEndpoint *ovpn.ResolvedEndpoint
}

func (s *vpnSession) getLastEndpoint() *ovpn.ResolvedEndpoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastEndpoint == nil {
		return nil
	}
	ep := *s.lastEndpoint
	return &ep
}

func (s *vpnSession) setAwaitingSAML(ch chan string) {
	s.mu.Lock()
	s.awaitingSAML = true
	s.samlCh = ch
	s.awaitingCreds = false
	s.credsCh = nil
	s.mu.Unlock()
}

func (s *vpnSession) clearAwaitingSAML() {
	s.mu.Lock()
	s.awaitingSAML = false
	s.samlCh = nil
	s.mu.Unlock()
}

func (s *vpnSession) setAwaitingCreds(ch chan ovpn.Credentials) {
	s.mu.Lock()
	s.awaitingCreds = true
	s.credsCh = ch
	s.awaitingSAML = false
	s.samlCh = nil
	s.mu.Unlock()
}

func (s *vpnSession) clearAwaitingCreds() {
	s.mu.Lock()
	s.awaitingCreds = false
	s.credsCh = nil
	s.mu.Unlock()
}

func (s *vpnSession) setStopReason(reason stopReason) {
	s.mu.Lock()
	if s.stopReason == stopReasonNone {
		s.stopReason = reason
	}
	s.mu.Unlock()
}

func (s *vpnSession) getStopReason() stopReason {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopReason
}

func (s *vpnSession) addBanner(msg string) bool {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.banners {
		if existing == msg {
			return false
		}
	}
	s.banners = append(s.banners, msg)
	return true
}

func (s *vpnSession) snapshotBanners() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.banners) == 0 {
		return nil
	}
	return append([]string(nil), s.banners...)
}

type controllerConfig struct {
	openTUN    func(name string, mtu int) (tun.Device, error)
	netCfg     *netcfg.Manager
	netMon     netmon.Monitor
	dialer     func(ctx context.Context, ep ovpn.ResolvedEndpoint) (ovpn.PacketTransport, error)
	resolver   ovpn.Resolver
	samlBindIP string
	logger     *slog.Logger
	// trusted reports whether a profile fingerprint is approved. Nil turns the
	// check off.
	trusted func(fingerprint string) (bool, error)
}

// Controller implements ipc.Handler and orchestrates the full VPN session
// lifecycle across ovpn, tun, netcfg, netmon, and the event hub.
type Controller struct {
	hub        *Hub
	openTUN    func(name string, mtu int) (tun.Device, error)
	netCfg     *netcfg.Manager
	netMon     netmon.Monitor
	dialer     func(ctx context.Context, ep ovpn.ResolvedEndpoint) (ovpn.PacketTransport, error)
	resolver   ovpn.Resolver
	samlBindIP string
	logger     *slog.Logger
	trusted    func(fingerprint string) (bool, error)

	reconnectBaseDelay time.Duration
	reconnectMaxDelay  time.Duration

	daemonCtx    context.Context
	daemonCancel context.CancelFunc
	stopCh       chan struct{}
	netMonWG     sync.WaitGroup
	startOnce    sync.Once

	// Lock ordering hierarchy (always acquire in ascending order):
	//   1. opMu   (serializes Connect, Disconnect, Close, and sleep/wake actions)
	//   2. mu     (short controller state & active session pointer)
	//   3. sess.mu (short per-session state)
	//   4. hub.mu (strict leaf lock inside Hub)
	opMu     sync.Mutex
	mu       sync.Mutex
	closed   bool
	active   *vpnSession
	wakeSpec *reconnectSpec
}

var _ ipc.Handler = (*Controller)(nil)

func newController(cfg controllerConfig) *Controller {
	if cfg.openTUN == nil {
		cfg.openTUN = tun.Open
	}
	if cfg.logger == nil {
		cfg.logger = slog.Default()
	}
	if strings.TrimSpace(cfg.samlBindIP) == "" {
		cfg.samlBindIP = DefaultSAMLBindIP
	}
	dCtx, dCancel := context.WithCancel(context.Background())
	return &Controller{
		hub:                NewHub(),
		openTUN:            cfg.openTUN,
		netCfg:             cfg.netCfg,
		netMon:             cfg.netMon,
		dialer:             cfg.dialer,
		resolver:           cfg.resolver,
		samlBindIP:         cfg.samlBindIP,
		logger:             cfg.logger,
		trusted:            cfg.trusted,
		reconnectBaseDelay: defaultReconnectBaseDelay,
		reconnectMaxDelay:  defaultReconnectMaxDelay,
		daemonCtx:          dCtx,
		daemonCancel:       dCancel,
		stopCh:             make(chan struct{}),
	}
}

// Start launches the background netmon watcher loop (if a monitor is configured).
// Safe to call multiple times.
func (c *Controller) Start() {
	c.startOnce.Do(func() {
		if c.netMon == nil {
			return
		}
		c.netMonWG.Add(1)
		go c.watchNetMon()
	})
}

// Health implements ipc.Handler.
func (c *Controller) Health(_ context.Context) ipc.HealthResponse {
	return ipc.HealthResponse{
		Version: version.Version,
		PID:     os.Getpid(),
		OS:      runtime.GOOS,
		Arch:    runtime.GOARCH,
	}
}

// Status implements ipc.Handler, populating live RxBytes/TxBytes when connected.
func (c *Controller) Status(_ context.Context) ipc.Status {
	c.mu.Lock()
	defer c.mu.Unlock()

	st := c.hub.Latest()
	if st.State == ipc.StateConnected && c.active != nil {
		c.active.mu.Lock()
		if c.active.connected && c.active.ovpnClient != nil {
			stats := c.active.ovpnClient.Stats()
			st.RxBytes = stats.RxBytes
			st.TxBytes = stats.TxBytes
		}
		c.active.mu.Unlock()
	}
	return st
}

// Subscribe implements ipc.Handler.
func (c *Controller) Subscribe(ctx context.Context, statsInterval time.Duration) (<-chan ipc.Status, func()) {
	return c.hub.Subscribe(ctx, statsInterval, c.liveStats)
}

func (c *Controller) liveStats() (rx, tx uint64, connected bool) {
	c.mu.Lock()
	sess := c.active
	if sess == nil {
		c.mu.Unlock()
		return 0, 0, false
	}
	sess.mu.Lock()
	ok := sess.connected && sess.ovpnClient != nil
	var stats ovpn.Stats
	if ok {
		stats = sess.ovpnClient.Stats()
	}
	sess.mu.Unlock()
	c.mu.Unlock()

	if !ok {
		return 0, 0, false
	}
	return stats.RxBytes, stats.TxBytes, true
}

// Connect implements ipc.Handler.
func (c *Controller) Connect(_ context.Context, cred ipc.PeerCred, req ipc.ConnectRequest) (ipc.ConnectResponse, error) {
	if strings.TrimSpace(req.Config) == "" {
		return ipc.ConnectResponse{}, ipc.ErrBadRequest(ipc.ErrCodeBadRequest, "config is required")
	}

	parsedCfg, err := ovpn.ParseConfig(req.Config)
	if err != nil {
		return ipc.ConnectResponse{}, ipc.ErrBadRequest(ipc.ErrCodeBadRequest, fmt.Sprintf("invalid ovpn config: %v", err))
	}
	if err := parsedCfg.CheckServerIdentity(); err != nil {
		return ipc.ConnectResponse{}, ipc.ErrBadRequest(ipc.ErrCodeBadRequest, fmt.Sprintf("invalid ovpn config: %v", err))
	}
	if err := c.authorizeProfile(cred, parsedCfg); err != nil {
		return ipc.ConnectResponse{}, err
	}

	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ipc.ConnectResponse{}, ipc.NewHTTPStatusError(http.StatusServiceUnavailable, "shutting_down", "daemon is shutting down")
	}
	existing := c.active
	c.mu.Unlock()

	if existing != nil {
		if !req.Options.Replace {
			return ipc.ConnectResponse{}, ipc.ErrAlreadyConnected("")
		}
		c.stopAndWait(existing, stopReasonReplace)
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ipc.ConnectResponse{}, ipc.NewHTTPStatusError(http.StatusServiceUnavailable, "shutting_down", "daemon is shutting down")
	}
	// Explicit Connect cancels any pending reconnect-on-wake intent.
	c.wakeSpec = nil
	c.mu.Unlock()

	// A new sign-in needs DNS and, for SAML, the browser. Release a kill
	// switch that an earlier session left active.
	c.releaseGuard()

	var initialCreds ovpn.Credentials
	if req.Auth != nil {
		initialCreds = ovpn.Credentials{
			Username:      req.Auth.Username,
			Password:      req.Auth.Password,
			KeyPassphrase: req.Auth.KeyPassphrase,
		}
	}

	sess, st, err := c.startSessionLocked(req.Profile, req.Config, parsedCfg, initialCreds, req.Options, false, nil)
	if err != nil {
		return ipc.ConnectResponse{}, err
	}

	return ipc.ConnectResponse{
		SessionID: sess.id,
		Status:    st,
	}, nil
}

// SubmitAuth implements ipc.Handler.
func (c *Controller) SubmitAuth(_ context.Context, _ ipc.PeerCred, req ipc.AuthRequest) error {
	if strings.TrimSpace(req.SessionID) == "" {
		return ipc.ErrBadRequest(ipc.ErrCodeBadRequest, "session_id is required")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return ipc.NewHTTPStatusError(http.StatusServiceUnavailable, "shutting_down", "daemon is shutting down")
	}
	if c.active == nil {
		return ipc.ErrNotFound(ipc.ErrCodeNotFound, "no active VPN session")
	}
	if req.SessionID != c.active.id {
		return ipc.ErrNotFound(ipc.ErrCodeNotFound, fmt.Sprintf("session %q not found", req.SessionID))
	}

	sess := c.active
	sess.mu.Lock()
	defer sess.mu.Unlock()

	if sess.awaitingSAML && sess.samlCh != nil {
		if strings.TrimSpace(req.SAMLResponse) == "" {
			return ipc.ErrBadRequest(ipc.ErrCodeBadRequest, "saml_response is required while awaiting SAML authentication")
		}
		select {
		case sess.samlCh <- req.SAMLResponse:
			return nil
		default:
			return ipc.ErrConflict(ipc.ErrCodeConflict, "SAML response has already been submitted")
		}
	}

	if sess.awaitingCreds && sess.credsCh != nil {
		if req.Username == "" && req.Password == "" && req.KeyPassphrase == "" {
			return ipc.ErrBadRequest(ipc.ErrCodeBadRequest, "username, password, or key_passphrase is required")
		}
		creds := ovpn.Credentials{
			Username:      req.Username,
			Password:      req.Password,
			KeyPassphrase: req.KeyPassphrase,
		}
		select {
		case sess.credsCh <- creds:
			return nil
		default:
			return ipc.ErrConflict(ipc.ErrCodeConflict, "credentials have already been submitted")
		}
	}

	return ipc.ErrConflict("not_awaiting_auth", "session is not currently awaiting authentication")
}

// Disconnect implements ipc.Handler.
func (c *Controller) Disconnect(ctx context.Context, _ ipc.PeerCred) (ipc.Status, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.Lock()
	// Explicit user disconnect clears any armed reconnect-on-wake intent.
	c.wakeSpec = nil
	existing := c.active
	c.mu.Unlock()

	if existing != nil {
		c.stopAndWait(existing, stopReasonUserDisconnect)
	}

	// An explicit disconnect always opens the network again, also when the
	// session ended earlier and only the kill switch remains.
	c.releaseGuard()
	c.mu.Lock()
	if c.active == nil && c.hub.Latest().KillSwitchActive {
		c.hub.Publish(ipc.Status{State: ipc.StateDisconnected})
	}
	c.mu.Unlock()

	return c.Status(ctx), nil
}

// authorizeProfile rejects a profile that no administrator approved. Root can
// always connect: root can also change the approved list.
func (c *Controller) authorizeProfile(cred ipc.PeerCred, cfg *ovpn.Config) error {
	if c.trusted == nil || (cred.Known && cred.UID == 0) {
		return nil
	}
	fingerprint := cfg.TrustFingerprint()
	ok, err := c.trusted(fingerprint)
	if err != nil {
		return ipc.NewHTTPStatusError(http.StatusInternalServerError, ipc.ErrCodeInternal,
			fmt.Sprintf("cannot read the trusted profile list: %v", err))
	}
	if !ok {
		return ipc.ErrForbidden(ipc.ErrCodeUntrustedProfile,
			"this profile is not approved; an administrator must run: sudo aws-vpn-cli trust add <profile>")
	}
	return nil
}

func (c *Controller) releaseGuard() {
	if c.netCfg == nil {
		return
	}
	if err := c.netCfg.ReleaseGuard(); err != nil {
		c.logger.Warn("release kill switch failed", "err", err)
	}
}

func (c *Controller) guardEngaged() bool {
	return c.netCfg != nil && c.netCfg.GuardEngaged()
}

// keepGuard reports whether the kill switch must stay active when the tunnel
// of sess stops. Only an explicit request from the user or a daemon stop
// opens the network.
func (c *Controller) keepGuard(sess *vpnSession) bool {
	if sess.options.NoKillSwitch {
		return false
	}
	switch sess.getStopReason() {
	case stopReasonUserDisconnect, stopReasonReplace, stopReasonDaemonShutdown:
		return false
	default:
		return true
	}
}

// Close shuts down the netmon watcher and cleanly tears down any active session.
func (c *Controller) Close(_ context.Context) error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.stopCh)
	}
	c.wakeSpec = nil
	c.mu.Unlock()

	// Cancel daemonCtx first so any in-progress session or netmon handler unblocks promptly.
	c.daemonCancel()

	// Wait for background netmon watcher to exit before acquiring opMu so there
	// is no lock inversion with handleSleep/handleWake.
	c.netMonWG.Wait()

	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.Lock()
	existing := c.active
	c.mu.Unlock()

	if existing != nil {
		c.stopAndWait(existing, stopReasonDaemonShutdown)
	}
	// Without the daemon, nobody can release the kill switch.
	c.releaseGuard()
	return nil
}

// startSessionLocked creates, activates, publishes, and launches a vpnSession.
// Caller must hold c.opMu.
func (c *Controller) startSessionLocked(
	profile string,
	rawConfig string,
	parsedCfg *ovpn.Config,
	creds ovpn.Credentials,
	options ipc.ConnectOptions,
	asReconnect bool,
	lastEndpoint *ovpn.ResolvedEndpoint,
) (*vpnSession, ipc.Status, error) {
	sessionID, err := newSessionID()
	if err != nil {
		return nil, ipc.Status{}, fmt.Errorf("generate session id: %w", err)
	}

	authMode := string(parsedCfg.EffectiveAuthMode())
	sessCtx, sessCancel := context.WithCancel(c.daemonCtx)

	initialState := ipc.StateConnecting
	if asReconnect {
		initialState = ipc.StateReconnecting
	}
	initialStatus := ipc.Status{
		SessionID: sessionID,
		State:     initialState,
		Profile:   profile,
		AuthMode:  authMode,
	}

	sess := &vpnSession{
		id:               sessionID,
		profile:          profile,
		rawConfig:        rawConfig,
		cfg:              parsedCfg,
		authMode:         authMode,
		options:          cloneConnectOptions(options),
		startAsReconnect: asReconnect,
		ctx:              sessCtx,
		cancel:           sessCancel,
		doneCh:           make(chan struct{}),
		netDropCh:        make(chan error, 1),
		creds:            creds,
		status:           cloneStatus(initialStatus),
		lastEndpoint:     lastEndpoint,
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		sessCancel()
		return nil, ipc.Status{}, ipc.NewHTTPStatusError(http.StatusServiceUnavailable, "shutting_down", "daemon is shutting down")
	}
	c.active = sess
	published := c.hub.Publish(initialStatus)
	c.mu.Unlock()

	go c.runSession(sess)
	return sess, published, nil
}

// stopAndWait requests teardown of sess with reason and waits until runSession finishes.
func (c *Controller) stopAndWait(sess *vpnSession, reason stopReason) {
	if sess == nil {
		return
	}
	sess.setStopReason(reason)
	c.publishSessionStatus(sess, func(st *ipc.Status) {
		if st.State != ipc.StateDisconnecting && st.State != ipc.StateDisconnected {
			st.State = ipc.StateDisconnecting
			st.AuthURL = ""
			st.ChallengePrompt = ""
			st.ChallengeEcho = false
		}
	})
	sess.cancel()
	<-sess.doneCh
}

func (c *Controller) publishSessionStatus(sess *vpnSession, mutate func(*ipc.Status)) (ipc.Status, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.active != sess {
		return ipc.Status{}, false
	}

	sess.mu.Lock()
	prevState := sess.status.State
	next := cloneStatus(sess.status)
	mutate(&next)
	next.KillSwitchActive = c.guardEngaged() &&
		next.State != ipc.StateConnected && next.State != ipc.StateConfiguring
	sess.status = cloneStatus(next)
	sess.mu.Unlock()

	published := c.hub.Publish(next)
	if next.State != prevState {
		if next.LastError != "" {
			c.logger.Warn("vpn session state changed",
				"session_id", sess.id,
				"profile", next.Profile,
				"state", next.State,
				"server_ip", next.ServerIP,
				"error", next.LastError,
			)
		} else {
			c.logger.Info("vpn session state changed",
				"session_id", sess.id,
				"profile", next.Profile,
				"state", next.State,
				"server_ip", next.ServerIP,
				"tunnel_ip", next.TunnelIP,
				"tunnel_mode", next.TunnelMode,
			)
		}
	}
	return published, true
}

func (c *Controller) watchNetMon() {
	defer c.netMonWG.Done()

	events := c.netMon.Events()
	for {
		select {
		case <-c.stopCh:
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			switch ev.Kind {
			case netmon.EventSleep:
				c.handleSleep(ev)
			case netmon.EventWake:
				c.handleWake(ev)
			case netmon.EventNetworkChange:
				c.handleNetworkChange(ev)
			}
		}
	}
}

func (c *Controller) handleSleep(ev netmon.Event) {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.Lock()
	sess := c.active
	if sess == nil {
		c.mu.Unlock()
		return
	}
	if !sess.cfg.AuthFederate && !c.closed {
		sess.mu.Lock()
		savedCreds := sess.creds
		var savedEndpoint *ovpn.ResolvedEndpoint
		if sess.lastEndpoint != nil {
			ep := *sess.lastEndpoint
			savedEndpoint = &ep
		}
		sess.mu.Unlock()
		c.wakeSpec = &reconnectSpec{
			endpoint:  savedEndpoint,
			profile:   sess.profile,
			rawConfig: sess.rawConfig,
			cfg:       sess.cfg,
			authMode:  sess.authMode,
			creds:     savedCreds,
			options:   cloneConnectOptions(sess.options),
		}
	} else {
		c.wakeSpec = nil
	}
	c.mu.Unlock()

	c.logger.Info("system sleep detected; tearing down active VPN tunnel",
		"session_id", sess.id,
		"saml", sess.cfg.AuthFederate,
		"reason", ev.Reason,
	)
	c.stopAndWait(sess, stopReasonSleep)
}

func (c *Controller) handleWake(ev netmon.Event) {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.Lock()
	if c.closed || c.active != nil || c.wakeSpec == nil {
		c.mu.Unlock()
		return
	}
	spec := c.wakeSpec
	c.wakeSpec = nil
	c.mu.Unlock()

	c.logger.Info("system wake detected; reconnecting non-SAML VPN profile",
		"profile", spec.profile,
		"auth_mode", spec.authMode,
		"reason", ev.Reason,
	)

	if _, _, err := c.startSessionLocked(spec.profile, spec.rawConfig, spec.cfg, spec.creds, spec.options, true, spec.endpoint); err != nil {
		c.logger.Warn("failed to restart VPN session on system wake", "profile", spec.profile, "err", err)
	}
}

func (c *Controller) handleNetworkChange(ev netmon.Event) {
	c.mu.Lock()
	sess := c.active
	c.mu.Unlock()
	if sess == nil {
		return
	}

	sess.mu.Lock()
	connected := sess.connected
	client := sess.ovpnClient
	sess.mu.Unlock()

	if !connected || client == nil {
		return
	}

	// Probe tunnel transport health with an encrypted keepalive ping.
	// If the underlying interface/route change broke the socket, immediately
	// signal a tunnel drop so non-SAML profiles tear down stale routes and
	// reconnect cleanly (re-pinning the host route on the new gateway), while
	// SAML profiles disconnect cleanly without stale routes/DNS.
	if err := client.SendKeepalive(); err != nil {
		if client.Endpoint().Proto.IsUDP() && errors.Is(err, syscall.EMSGSIZE) {
			// The receive timer still detects a dead tunnel.
			return
		}
		c.logger.Warn("network change disrupted active tunnel; triggering recovery",
			"session_id", sess.id,
			"reason", ev.Reason,
			"err", err,
		)
		dropErr := fmt.Errorf("network change disrupted tunnel: %w", err)
		select {
		case sess.netDropCh <- dropErr:
		default:
		}
		_ = client.Close()
		return
	}

	c.logger.Debug("network change observed; tunnel keepalive probe succeeded",
		"session_id", sess.id,
		"reason", ev.Reason,
	)
}

// Use fixed reasons because the server can include authentication data in errors.
func sessionEndReason(stop stopReason, cause error) string {
	switch stop {
	case stopReasonUserDisconnect:
		return "user_disconnect"
	case stopReasonReplace:
		return "replaced"
	case stopReasonSleep:
		return "sleep"
	case stopReasonDaemonShutdown:
		return "shutdown"
	}
	switch {
	case errors.Is(cause, ovpn.ErrAuthFailed):
		return "authentication_failed"
	case errors.Is(cause, ovpn.ErrServerRestart):
		return "server_restart"
	case errors.Is(cause, ovpn.ErrServerHalt):
		return "server_halt"
	case errors.Is(cause, ovpn.ErrPingTimeout):
		return "keepalive_timeout"
	case errors.Is(cause, syscall.EMSGSIZE):
		return "message_too_long"
	case errors.Is(cause, context.DeadlineExceeded):
		return "timeout"
	default:
		return "unexpected_end"
	}
}

func (c *Controller) runSession(sess *vpnSession) {
	var finalErr string
	var cause error
	defer func() {
		sess.cancel()
		c.mu.Lock()
		if c.active == sess {
			c.active = nil
			blocked := c.guardEngaged()
			if blocked {
				const hint = "kill switch active: VPN routes stay blocked until you reconnect or disconnect"
				if finalErr == "" {
					finalErr = hint
				} else {
					finalErr += " (" + hint + ")"
				}
			}
			stop := sess.getStopReason()
			level := slog.LevelInfo
			if stop == stopReasonNone {
				level = slog.LevelWarn
			}
			c.logger.Log(context.Background(), level, "vpn session state changed",
				"session_id", sess.id, "profile", sess.profile, "state", ipc.StateDisconnected,
				"reason", sessionEndReason(stop, cause), "kill_switch_active", blocked)
			c.hub.Publish(ipc.Status{
				State:            ipc.StateDisconnected,
				LastError:        finalErr,
				KillSwitchActive: blocked,
			})
		}
		c.mu.Unlock()
		close(sess.doneCh)
	}()

	reconnecting := sess.startAsReconnect
	baseDelay := c.reconnectBaseDelay
	if baseDelay <= 0 {
		baseDelay = defaultReconnectBaseDelay
	}
	maxDelay := c.reconnectMaxDelay
	if maxDelay <= 0 {
		maxDelay = defaultReconnectMaxDelay
	}
	backoff := baseDelay

	for {
		if sess.ctx.Err() != nil {
			finalErr = c.stopErrorMessage(sess)
			return
		}

		attempt, err := c.establishTunnel(sess)
		if err != nil {
			if sess.ctx.Err() != nil {
				finalErr = c.stopErrorMessage(sess)
				return
			}

			if reconnecting && !sess.cfg.AuthFederate && !isFatalConnectError(err) {
				c.logger.Warn("VPN reconnect attempt failed; retrying with backoff",
					"session_id", sess.id,
					"backoff", backoff,
					"err", err,
				)
				c.publishSessionStatus(sess, func(st *ipc.Status) {
					resetTunnelFields(st)
					st.State = ipc.StateReconnecting
					st.LastError = err.Error()
				})
				if !sleepContext(sess.ctx, backoff) {
					finalErr = c.stopErrorMessage(sess)
					return
				}
				backoff = min(backoff*2, maxDelay)
				continue
			}

			cause = err
			finalErr = err.Error()
			return
		}

		// Connected successfully; reset reconnect backoff.
		reconnecting = false
		backoff = baseDelay

		var (
			dropErr         error
			sessionCanceled bool
		)
		select {
		case <-sess.ctx.Done():
			sessionCanceled = true
		case netErr := <-sess.netDropCh:
			dropErr = netErr
		case <-attempt.client.Done():
			select {
			case netErr := <-sess.netDropCh:
				dropErr = netErr
			default:
				dropErr = attempt.client.Err()
			}
			if sess.ctx.Err() != nil {
				sessionCanceled = true
			}
		}

		if sessionCanceled || sess.cfg.AuthFederate || isFatalDropError(dropErr) {
			c.publishSessionStatus(sess, func(st *ipc.Status) {
				if st.State != ipc.StateDisconnecting && st.State != ipc.StateDisconnected {
					st.State = ipc.StateDisconnecting
					st.AuthURL = ""
					st.ChallengePrompt = ""
					st.ChallengeEcho = false
				}
			})
		}

		c.teardownAttempt(sess, attempt, c.keepGuard(sess))

		if sessionCanceled || sess.ctx.Err() != nil {
			finalErr = c.stopErrorMessage(sess)
			return
		}

		cause = dropErr
		if sess.cfg.AuthFederate {
			if dropErr != nil {
				finalErr = fmt.Sprintf("VPN session ended (%v); reconnect to re-authenticate", dropErr)
			} else {
				finalErr = "VPN session ended; reconnect to re-authenticate"
			}
			return
		}

		if isFatalDropError(dropErr) {
			if dropErr != nil {
				finalErr = dropErr.Error()
			} else {
				finalErr = "VPN session terminated by server"
			}
			return
		}

		// Non-SAML unexpected drop: cleanly transition to StateReconnecting and retry.
		reconnecting = true
		dropMsg := "VPN tunnel disconnected unexpectedly"
		if dropErr != nil {
			dropMsg = dropErr.Error()
		}
		c.logger.Warn("VPN tunnel dropped unexpectedly; reconnecting",
			"session_id", sess.id,
			"backoff", backoff,
			"err", dropErr,
		)
		c.publishSessionStatus(sess, func(st *ipc.Status) {
			resetTunnelFields(st)
			st.State = ipc.StateReconnecting
			st.LastError = dropMsg
		})

		if !sleepContext(sess.ctx, backoff) {
			finalErr = c.stopErrorMessage(sess)
			return
		}
		backoff = min(backoff*2, maxDelay)
	}
}

func (c *Controller) establishTunnel(sess *vpnSession) (*tunnelAttempt, error) {
	connectCtx := sess.ctx
	var connectCancel context.CancelFunc
	if sess.options.TimeoutSec > 0 {
		connectCtx, connectCancel = context.WithTimeout(sess.ctx, time.Duration(sess.options.TimeoutSec)*time.Second)
	} else {
		connectCtx, connectCancel = context.WithCancel(sess.ctx)
	}
	defer connectCancel()

	samlPort := sess.options.SAMLPort
	if samlPort == 0 {
		samlPort = DefaultSAMLPort
	}

	authHandler := &sessionAuthHandler{
		ctrl:     c,
		sess:     sess,
		samlPort: samlPort,
	}

	sess.mu.Lock()
	creds := sess.creds
	sess.mu.Unlock()

	// If an encrypted mutual-TLS private key lacks a passphrase, request it
	// interactively via StateAwaitingCredentials before starting the handshake.
	if len(sess.cfg.KeyPEM) > 0 && creds.KeyPassphrase == "" {
		if _, err := ovpn.BuildTLSConfig(sess.cfg, ""); errors.Is(err, ovpn.ErrKeyPassphraseRequired) {
			prompted, err := authHandler.HandleCredentials(connectCtx, &ovpn.Challenge{
				Text: "Private key passphrase",
				Echo: false,
			})
			if err != nil {
				return nil, err
			}
			pass := prompted.KeyPassphrase
			if pass == "" {
				pass = prompted.Password
			}
			creds.KeyPassphrase = pass
			sess.mu.Lock()
			sess.creds.KeyPassphrase = pass
			sess.mu.Unlock()
		}
	}

	var pinned *ovpn.ResolvedEndpoint
	if c.guardEngaged() {
		pinned = sess.getLastEndpoint()
	}

	client, err := ovpn.NewClient(ovpn.ClientOptions{
		Config:      sess.cfg,
		Credentials: creds,
		AuthHandler: authHandler,
		SAMLPort:    samlPort,
		Version:     version.Version,
		Resolver:    c.resolver,
		Dialer:      c.dialer,
		// The kill switch can block DNS. The last server address then still
		// permits a reconnect.
		PinnedEndpoint: pinned,
		OnBanner: func(msg string) {
			if sess.addBanner(msg) {
				banners := sess.snapshotBanners()
				c.publishSessionStatus(sess, func(st *ipc.Status) {
					st.Banners = banners
				})
			}
		},
		OnMTUError: func() {
			c.logger.Warn("UDP datagram exceeds path MTU", "session_id", sess.id, "error", "EMSGSIZE")
		},
		OnDebug: func(msg string) {
			c.logger.Debug("ovpn wire", "session_id", sess.id, "detail", msg)
		},
	})
	if err != nil {
		return nil, err
	}

	pushCfg, err := client.Connect(connectCtx)
	if err != nil {
		_ = client.Close()
		return nil, err
	}

	if sess.ctx.Err() != nil {
		_ = client.Close()
		return nil, sess.ctx.Err()
	}

	ep := client.Endpoint()
	sess.mu.Lock()
	epCopy := ep
	sess.lastEndpoint = &epCopy
	sess.mu.Unlock()
	serverIP := ep.AddrPort.Addr().Unmap()
	serverPort := ep.AddrPort.Port()
	protoStr := string(ep.Proto)

	c.publishSessionStatus(sess, func(st *ipc.Status) {
		st.State = ipc.StateConfiguring
		st.ServerIP = serverIP.String()
		st.ServerPort = serverPort
		st.Proto = protoStr
		st.AuthURL = ""
		st.ChallengePrompt = ""
		st.ChallengeEcho = false
		st.LastError = ""
	})

	tunMTU := pushCfg.TunMTU
	if tunMTU <= 0 {
		tunMTU = sess.cfg.TunMTU
	}
	if tunMTU <= 0 {
		tunMTU = tun.DefaultMTU
	}

	tunDev, err := c.openTUN("", tunMTU)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("open TUN device: %w", err)
	}

	addrCfg := tun.AddrConfig{
		IPv4:     pushCfg.IPv4Prefix,
		IPv4Peer: pushCfg.IPv4Peer,
		IPv6:     pushCfg.IPv6Prefix,
		IPv6Peer: pushCfg.IPv6Peer,
		MTU:      tunMTU,
	}
	if err := tunDev.Configure(addrCfg); err != nil {
		_ = tunDev.Close()
		_ = client.Close()
		return nil, fmt.Errorf("configure TUN device %s: %w", tunDev.Name(), err)
	}

	// Ignore our own TUN interface in netmon BEFORE installing routes so
	// self-inflicted netlink/SCDynamicStore updates never trigger recovery loops.
	if c.netMon != nil {
		c.netMon.SetIgnoredInterface(tunDev.Name())
	}

	if c.netCfg != nil {
		applyCtx, applyCancel := context.WithTimeout(context.Background(), defaultNetCfgTimeout)
		applyErr := c.netCfg.Apply(applyCtx, netcfg.ApplySpec{
			TunIface:           tunDev.Name(),
			ServerIP:           serverIP,
			Push:               pushCfg,
			DNSOverrideDomains: append([]string(nil), sess.options.DNSDomains...),
			SkipDNS:            sess.options.NoDNS,
		})
		applyCancel()
		if applyErr != nil {
			_ = tunDev.Close()
			if c.netMon != nil {
				c.netMon.SetIgnoredInterface("")
			}
			_ = client.Close()
			return nil, fmt.Errorf("apply network config: %w", applyErr)
		}
	}

	pumpCtx, pumpCancel := context.WithCancel(sess.ctx)
	attempt := &tunnelAttempt{
		client:     client,
		tunDev:     tunDev,
		pumpCancel: pumpCancel,
	}

	// If session was canceled while applying network configuration, revert cleanly right away.
	if sess.ctx.Err() != nil {
		c.teardownAttempt(sess, attempt, c.keepGuard(sess))
		return nil, sess.ctx.Err()
	}

	// Start bidirectional TUN <-> OpenVPN packet pump goroutines.
	attempt.pumpWG.Add(2)
	go func() {
		defer attempt.pumpWG.Done()
		buf := make([]byte, 65535)
		for {
			n, err := tunDev.ReadPacket(buf)
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			if err := client.SendIPPacket(buf[:n]); err != nil {
				if pumpCtx.Err() != nil {
					return
				}
				select {
				case <-client.Done():
					return
				default:
				}
			}
		}
	}()

	go func() {
		defer attempt.pumpWG.Done()
		for {
			pkt, err := client.ReadIPPacket(pumpCtx)
			if err != nil {
				return
			}
			if len(pkt) == 0 {
				continue
			}
			if err := tunDev.WritePacket(pkt); err != nil {
				return
			}
		}
	}()

	// Merge pushed banners into session banners (deduplicated).
	for _, b := range pushCfg.Banners {
		sess.addBanner(b)
	}
	banners := sess.snapshotBanners()

	// Build status metadata.
	plan := netcfg.BuildRoutePlan(serverIP, pushCfg)
	routes := make([]string, 0, len(plan.IfaceRoutesV4)+len(plan.IfaceRoutesV6))
	for _, pfx := range plan.IfaceRoutesV4 {
		routes = append(routes, pfx.String())
	}
	for _, pfx := range plan.IfaceRoutesV6 {
		routes = append(routes, pfx.String())
	}

	var (
		dnsServers []string
		dnsDomains []string
	)
	if !sess.options.NoDNS {
		dnsServers = make([]string, 0, len(pushCfg.DNSServers))
		for _, addr := range pushCfg.DNSServers {
			if addr.IsValid() {
				dnsServers = append(dnsServers, addr.Unmap().String())
			}
		}
		dnsDomains = mergeDomains(sess.options.DNSDomains, pushCfg.DNSDomains)
	}

	var tunnelIPv4, tunnelIPv6 string
	if pushCfg.IPv4Prefix.IsValid() {
		tunnelIPv4 = pushCfg.IPv4Prefix.Addr().Unmap().String()
	}
	if pushCfg.IPv6Prefix.IsValid() {
		tunnelIPv6 = pushCfg.IPv6Prefix.Addr().Unmap().String()
	}

	connectedAt := time.Now().UTC()
	stats := client.Stats()

	sess.mu.Lock()
	sess.ovpnClient = client
	sess.tunDev = tunDev
	sess.connected = true
	sess.mu.Unlock()

	c.publishSessionStatus(sess, func(st *ipc.Status) {
		st.State = ipc.StateConnected
		st.ServerIP = serverIP.String()
		st.ServerPort = serverPort
		st.Proto = protoStr
		st.TunIface = tunDev.Name()
		st.TunnelIP = tunnelIPv4
		st.TunnelIPv6 = tunnelIPv6
		st.TunnelMode = pushCfg.TunnelMode()
		st.Routes = routes
		st.DNSServers = dnsServers
		st.DNSDomains = dnsDomains
		st.Banners = banners
		t := connectedAt
		st.ConnectedSince = &t
		st.RxBytes = stats.RxBytes
		st.TxBytes = stats.TxBytes
		st.AuthURL = ""
		st.ChallengePrompt = ""
		st.ChallengeEcho = false
		st.LastError = ""
	})

	return attempt, nil
}

func (c *Controller) teardownAttempt(sess *vpnSession, attempt *tunnelAttempt, keepGuard bool) {
	if attempt == nil {
		return
	}

	sess.mu.Lock()
	sess.connected = false
	sess.ovpnClient = nil
	sess.tunDev = nil
	sess.mu.Unlock()

	// 1. Cancel packet pump context so OVPN->TUN reader exits immediately.
	if attempt.pumpCancel != nil {
		attempt.pumpCancel()
	}

	// 2. Close OpenVPN client (sends EXIT, closes transport & Done()).
	if attempt.client != nil {
		_ = attempt.client.Close()
	}

	// 3. Revert routes, pinned host route, DNS, and crash state while TUN still
	//    exists and remains ignored by netmon.
	if c.netCfg != nil {
		revertCtx, cancel := context.WithTimeout(context.Background(), defaultNetCfgTimeout)
		var err error
		if keepGuard {
			err = c.netCfg.RevertKeepGuard(revertCtx)
		} else {
			err = c.netCfg.Revert(revertCtx)
		}
		if err != nil {
			c.logger.Warn("netcfg revert encountered errors", "session_id", sess.id, "err", err)
		}
		cancel()
	}

	// 4. Close TUN device, which unblocks the TUN->OVPN ReadPacket goroutine.
	if attempt.tunDev != nil {
		if err := attempt.tunDev.Close(); err != nil {
			c.logger.Warn("close TUN device failed", "session_id", sess.id, "iface", attempt.tunDev.Name(), "err", err)
		}
	}

	// 5. Wait for both TUN <-> OpenVPN pump goroutines to exit.
	attempt.pumpWG.Wait()

	// 6. Clear netmon ignored interface only after TUN and routes are gone.
	if c.netMon != nil {
		c.netMon.SetIgnoredInterface("")
	}
}

func (c *Controller) stopErrorMessage(sess *vpnSession) string {
	switch sess.getStopReason() {
	case stopReasonSleep:
		if sess.cfg.AuthFederate {
			return sleepSAMLLastError
		}
		return sleepNonSAMLLastError
	default:
		return ""
	}
}

type sessionAuthHandler struct {
	ctrl     *Controller
	sess     *vpnSession
	samlPort uint16
}

func (h *sessionAuthHandler) HandleSAML(ctx context.Context, ch *ovpn.Challenge) (string, error) {
	cbSrv, err := startSAMLCallbackServer(h.ctrl.samlBindIP, h.samlPort)
	if err != nil {
		return "", fmt.Errorf("start SAML callback server on %s:%d: %w", h.ctrl.samlBindIP, h.samlPort, err)
	}
	defer func() {
		_ = cbSrv.Close()
	}()

	manualCh := make(chan string, 1)
	h.sess.setAwaitingSAML(manualCh)
	defer h.sess.clearAwaitingSAML()

	authURL := ""
	if ch != nil {
		authURL = ch.Text
	}
	h.ctrl.publishSessionStatus(h.sess, func(st *ipc.Status) {
		st.State = ipc.StateAwaitingAuth
		st.AuthURL = authURL
		st.ChallengePrompt = ""
		st.ChallengeEcho = false
		st.LastError = ""
	})

	waitCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		waitCtx, cancel = context.WithTimeout(ctx, defaultSAMLAuthTimeout)
		defer cancel()
	}

	var samlResp string
	select {
	case samlResp = <-cbSrv.Response():
	case samlResp = <-manualCh:
	case <-waitCtx.Done():
		return "", waitCtx.Err()
	}

	// Immediately close the ephemeral callback server and clear AuthURL.
	_ = cbSrv.Close()
	h.sess.clearAwaitingSAML()

	h.ctrl.publishSessionStatus(h.sess, func(st *ipc.Status) {
		st.State = ipc.StateAuthenticating
		st.AuthURL = ""
		st.ChallengePrompt = ""
		st.ChallengeEcho = false
	})

	return samlResp, nil
}

func (h *sessionAuthHandler) HandleCredentials(ctx context.Context, ch *ovpn.Challenge) (ovpn.Credentials, error) {
	credsCh := make(chan ovpn.Credentials, 1)
	h.sess.setAwaitingCreds(credsCh)
	defer h.sess.clearAwaitingCreds()

	var (
		prompt string
		echo   bool
	)
	if ch != nil {
		prompt = ch.Text
		echo = ch.Echo
	}

	h.ctrl.publishSessionStatus(h.sess, func(st *ipc.Status) {
		st.State = ipc.StateAwaitingCredentials
		st.AuthURL = ""
		st.ChallengePrompt = prompt
		st.ChallengeEcho = echo
		st.LastError = ""
	})

	select {
	case creds := <-credsCh:
		h.sess.clearAwaitingCreds()
		if ch == nil {
			// Remember base username/password for non-SAML reconnects.
			h.sess.mu.Lock()
			if creds.Username != "" {
				h.sess.creds.Username = creds.Username
			}
			if creds.Password != "" {
				h.sess.creds.Password = creds.Password
			}
			if creds.KeyPassphrase != "" {
				h.sess.creds.KeyPassphrase = creds.KeyPassphrase
			}
			h.sess.mu.Unlock()
		}
		h.ctrl.publishSessionStatus(h.sess, func(st *ipc.Status) {
			st.State = ipc.StateAuthenticating
			st.ChallengePrompt = ""
			st.ChallengeEcho = false
		})
		return creds, nil
	case <-ctx.Done():
		return ovpn.Credentials{}, ctx.Err()
	}
}

func resetTunnelFields(st *ipc.Status) {
	st.ServerIP = ""
	st.ServerPort = 0
	st.Proto = ""
	st.TunIface = ""
	st.TunnelIP = ""
	st.TunnelIPv6 = ""
	st.TunnelMode = ""
	st.Routes = nil
	st.DNSServers = nil
	st.DNSDomains = nil
	st.ConnectedSince = nil
	st.RxBytes = 0
	st.TxBytes = 0
	st.AuthURL = ""
	st.ChallengePrompt = ""
	st.ChallengeEcho = false
}

func isFatalConnectError(err error) bool {
	return errors.Is(err, ovpn.ErrAuthFailed) ||
		errors.Is(err, ovpn.ErrServerHalt) ||
		errors.Is(err, ovpn.ErrKeyPassphraseRequired)
}

func isFatalDropError(err error) bool {
	return errors.Is(err, ovpn.ErrAuthFailed) || errors.Is(err, ovpn.ErrServerHalt)
}

func newSessionID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func cloneConnectOptions(opts ipc.ConnectOptions) ipc.ConnectOptions {
	cp := opts
	if len(opts.DNSDomains) > 0 {
		cp.DNSDomains = append([]string(nil), opts.DNSDomains...)
	}
	return cp
}

func mergeDomains(overrideDomains, pushedDomains []string) []string {
	seen := make(map[string]struct{}, len(overrideDomains)+len(pushedDomains))
	out := make([]string, 0, len(overrideDomains)+len(pushedDomains))
	add := func(raw string) {
		d := strings.TrimSpace(raw)
		if d == "" {
			return
		}
		key := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(d, "~"), "."))
		if key == "" {
			return
		}
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, d)
	}
	for _, d := range overrideDomains {
		add(d)
	}
	for _, d := range pushedDomains {
		add(d)
	}
	return out
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
