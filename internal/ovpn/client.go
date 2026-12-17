package ovpn

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	// ErrAuthFailed indicates the server rejected client authentication.
	ErrAuthFailed = errors.New("authentication failed")
	// ErrServerRestart indicates the server requested a client restart/reconnection.
	ErrServerRestart = errors.New("server requested restart")
	// ErrServerHalt indicates the server terminated the session.
	ErrServerHalt = errors.New("server halted session")
	// ErrPingTimeout indicates the server became unresponsive past ping-restart.
	ErrPingTimeout = errors.New("keepalive ping-restart timeout")
)

// Credentials holds authentication material for Active Directory / MFA / encrypted mTLS keys.
type Credentials struct {
	Username      string
	Password      string
	KeyPassphrase string
}

// AuthHandler provides interactive authentication callbacks for SAML 2.0 and AD/MFA flows.
type AuthHandler interface {
	// HandleSAML is invoked when AWS Client VPN returns a CRV1 SAML redirect URL.
	// It must return the raw SAMLResponse value (not URL-escaped).
	HandleSAML(ctx context.Context, ch *Challenge) (samlResponse string, err error)

	// HandleCredentials is invoked when username/password (ch == nil) or an interactive
	// MFA challenge (ch != nil) is needed.
	HandleCredentials(ctx context.Context, ch *Challenge) (Credentials, error)
}

// ClientOptions configures a Client instance.
type ClientOptions struct {
	Config      *Config
	Credentials Credentials
	AuthHandler AuthHandler
	SAMLPort    uint16
	Version     string
	Resolver    Resolver
	Dialer      func(ctx context.Context, ep ResolvedEndpoint) (PacketTransport, error)
	// PinnedEndpoint, when set, is used if DNS resolution of the profile
	// remotes fails. The daemon uses it to reconnect while the kill switch
	// blocks DNS.
	PinnedEndpoint *ResolvedEndpoint
	HandshakeWait  time.Duration
	OnStateChange  func(stage string)
	OnBanner       func(msg string)
	OnRenegotiate  func(keyID uint8)
	OnDebug        func(msg string)
	// OnMTUError reports the first UDP size error for this client.
	OnMTUError func()
}

// Stats holds live tunnel byte and packet counters.
type Stats struct {
	RxBytes   uint64
	TxBytes   uint64
	RxPackets uint64
	TxPackets uint64
}

// Client implements a full pure-Go OpenVPN client tailored for AWS Client VPN.
type Client struct {
	cfg             *Config
	creds           Credentials
	authHandler     AuthHandler
	samlPort        uint16
	version         string
	resolver        Resolver
	dialer          func(ctx context.Context, ep ResolvedEndpoint) (PacketTransport, error)
	pinnedEndpoint  *ResolvedEndpoint
	handshakeWait   time.Duration
	onStateChange   func(stage string)
	onBanner        func(msg string)
	onRenegotiate   func(keyID uint8)
	onDebug         func(msg string)
	onMTUError      func()
	mtuWarning      sync.Once
	peerInfoFn      func(cfg *Config, version string) string // Optional internal override for tests.
	debugRxCount    atomic.Uint32
	debugRxErrCount atomic.Uint32
	debugTxCount    atomic.Uint32

	mu              sync.Mutex
	endpoint        ResolvedEndpoint
	push            *PushConfig
	transport       PacketTransport
	localSID        SessionID
	remoteSID       SessionID
	tlsConfig       *tls.Config
	controlChannels [8]*ReliableChannel
	dataKeys        [8]*DataChannelKey
	activeKeyID     uint8
	activeTLSConn   *tls.Conn
	activeCipher    string
	usePeerID       bool
	peerID          uint32
	keyDerivation   string
	authToken       string
	authTokenUser   string
	renegInProgress bool
	lastRenegAt     time.Time
	established     bool
	sessionCtx      context.Context
	sessionCancel   context.CancelFunc
	closed          bool
	closeErr        error
	doneCh          chan struct{}

	// Data-plane channels & counters
	inboundPkts chan []byte
	lastRecvNs  atomic.Int64
	lastSendNs  atomic.Int64
	rxBytes     atomic.Uint64
	txBytes     atomic.Uint64
	rxPackets   atomic.Uint64
	txPackets   atomic.Uint64
}

// NewClient constructs a Client from options.
func NewClient(opts ClientOptions) (*Client, error) {
	if opts.Config == nil {
		return nil, errors.New("ovpn: Config is required")
	}
	samlPort := opts.SAMLPort
	if samlPort == 0 {
		samlPort = 35001
	}
	dialer := opts.Dialer
	if dialer == nil {
		dialer = DialEndpoint
	}
	hsWait := opts.HandshakeWait
	if hsWait <= 0 {
		hsWait = 30 * time.Second
	}

	return &Client{
		cfg:            opts.Config,
		creds:          opts.Credentials,
		authHandler:    opts.AuthHandler,
		samlPort:       samlPort,
		version:        opts.Version,
		resolver:       opts.Resolver,
		dialer:         dialer,
		handshakeWait:  hsWait,
		pinnedEndpoint: opts.PinnedEndpoint,
		onStateChange:  opts.OnStateChange,
		onBanner:       opts.OnBanner,
		onRenegotiate:  opts.OnRenegotiate,
		onDebug:        opts.OnDebug,
		onMTUError:     opts.OnMTUError,
		doneCh:         make(chan struct{}),
		inboundPkts:    make(chan []byte, 256),
	}, nil
}

// Connect resolves the endpoint, executes the 1-step or 2-step (SAML/MFA) OpenVPN
// handshake, derives AEAD data-channel keys, and starts the background data/control loops.
func (c *Client) Connect(ctx context.Context) (*PushConfig, error) {
	c.emitState("connecting")

	tlsCfg, err := BuildTLSConfig(c.cfg, c.creds.KeyPassphrase)
	if err != nil {
		return nil, err
	}
	c.tlsConfig = tlsCfg

	// Resolve first reachable remote and pin its IP across potential 2-step SAML/MFA auth.
	remotes := SelectRemotes(c.cfg)
	var ep ResolvedEndpoint
	var resolveErr error
	for _, r := range remotes {
		ep, resolveErr = ResolveRemote(ctx, r, c.cfg.RemoteRandomHostname, c.resolver)
		if resolveErr == nil {
			break
		}
	}
	if resolveErr != nil {
		if c.pinnedEndpoint == nil || !c.pinnedEndpoint.AddrPort.IsValid() || ctx.Err() != nil {
			return nil, resolveErr
		}
		ep = *c.pinnedEndpoint
	}
	c.mu.Lock()
	c.endpoint = ep
	c.mu.Unlock()

	// Prepare initial handshake credentials.
	user, pass, err := c.initialCredentials(ctx)
	if err != nil {
		return nil, err
	}

	// Up to 2 auth attempts: initial attempt, plus challenge-response attempt (SAML or RADIUS MFA).
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			c.emitState("authenticating")
		}

		res, err := c.runHandshakeAttempt(ctx, ep, user, pass)
		if err == nil {
			return res, nil
		}

		var chErr *challengeError
		if !errors.As(err, &chErr) || attempt == 1 {
			return nil, err
		}

		// Handle SAML redirect or RADIUS MFA challenge while keeping `ep` IP-pinned.
		if chErr.challenge.IsSAML() {
			if c.authHandler == nil {
				return nil, fmt.Errorf("SAML authentication required (%s) but no AuthHandler provided", chErr.challenge.Text)
			}
			c.emitState("awaiting_auth")
			samlResp, err := c.authHandler.HandleSAML(ctx, chErr.challenge)
			if err != nil {
				return nil, fmt.Errorf("SAML authentication failed: %w", err)
			}
			if strings.TrimSpace(samlResp) == "" {
				return nil, errors.New("empty SAMLResponse received")
			}
			user = "N/A"
			pass = fmt.Sprintf("CRV1::%s::%s", chErr.challenge.StateID, url.QueryEscape(samlResp))
		} else {
			if c.authHandler == nil {
				return nil, fmt.Errorf("MFA challenge required (%s) but no AuthHandler provided", chErr.challenge.Text)
			}
			c.emitState("awaiting_credentials")
			mfaCreds, err := c.authHandler.HandleCredentials(ctx, chErr.challenge)
			if err != nil {
				return nil, fmt.Errorf("MFA challenge failed: %w", err)
			}
			if mfaCreds.Username != "" {
				user = mfaCreds.Username
			} else if chErr.challenge.Username != "" {
				user = chErr.challenge.Username
			}
			pass = fmt.Sprintf("CRV1::%s::%s", chErr.challenge.StateID, mfaCreds.Password)
		}
	}

	return nil, errors.New("handshake failed")
}

// Endpoint returns the resolved, IP-pinned server endpoint.
func (c *Client) Endpoint() ResolvedEndpoint {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.endpoint
}

// PushConfig returns the server's pushed network configuration once connected.
func (c *Client) PushConfig() *PushConfig {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.push
}

// ActiveKeyID returns the currently active data-channel key_id (0..7).
func (c *Client) ActiveKeyID() uint8 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.activeKeyID
}

// Stats returns live rx/tx byte and packet counters.
func (c *Client) Stats() Stats {
	return Stats{
		RxBytes:   c.rxBytes.Load(),
		TxBytes:   c.txBytes.Load(),
		RxPackets: c.rxPackets.Load(),
		TxPackets: c.txPackets.Load(),
	}
}

// Done returns a channel that is closed when the tunnel session ends.
func (c *Client) Done() <-chan struct{} {
	return c.doneCh
}

// Err returns the error that caused the session to end, if any.
func (c *Client) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closeErr
}

// ReadIPPacket returns the next decrypted IP packet from the VPN tunnel.
func (c *Client) ReadIPPacket(ctx context.Context) ([]byte, error) {
	select {
	case pkt := <-c.inboundPkts:
		return pkt, nil
	case <-c.doneCh:
		if err := c.Err(); err != nil {
			return nil, err
		}
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SendIPPacket encrypts and transmits an IP packet into the VPN tunnel,
// applying TCP MSS clamping when mssfix is enabled.
func (c *Client) SendIPPacket(pkt []byte) error {
	if len(pkt) == 0 {
		return nil
	}

	c.mu.Lock()
	if c.closed {
		err := c.closeErr
		c.mu.Unlock()
		if err != nil {
			return err
		}
		return io.EOF
	}
	key := c.dataKeys[c.activeKeyID]
	tr := c.transport
	c.mu.Unlock()

	if key == nil || tr == nil {
		return errors.New("data channel not initialized")
	}

	payload := pkt
	if c.cfg.MSSFix > 0 {
		maxMSS := effectiveTCPMSS(c.cfg.MSSFix, pkt)
		if maxMSS > 0 {
			// Copy before clamping so we never mutate caller's buffer unexpectedly.
			cloned := make([]byte, len(pkt))
			copy(cloned, pkt)
			ClampTCPMSS(cloned, maxMSS)
			payload = cloned
		}
	}

	sealed, err := key.Encrypt(nil, payload)
	if err != nil {
		return err
	}
	if c.onDebug != nil && c.debugTxCount.Add(1) <= 3 {
		op, kid, _ := PeekHeader(sealed)
		c.onDebug(fmt.Sprintf("tx data packet: opcode=%d key_id=%d plain_len=%d wire_len=%d ip_ver=%d", op, kid, len(payload), len(sealed), payload[0]>>4))
	}
	if err := tr.WritePacket(sealed); err != nil {
		c.reportMTUError(tr, err)
		return err
	}

	c.lastSendNs.Store(time.Now().UnixNano())
	c.txBytes.Add(uint64(len(payload)))
	c.txPackets.Add(1)
	return nil
}

// SendKeepalive transmits an encrypted OpenVPN keepalive ping on the data channel.
func (c *Client) SendKeepalive() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return io.EOF
	}
	key := c.dataKeys[c.activeKeyID]
	tr := c.transport
	c.mu.Unlock()

	if key == nil || tr == nil {
		return errors.New("data channel not initialized")
	}
	sealed, err := key.Encrypt(nil, KeepalivePingPayload[:])
	if err != nil {
		return err
	}
	if err := tr.WritePacket(sealed); err != nil {
		c.reportMTUError(tr, err)
		return err
	}
	c.lastSendNs.Store(time.Now().UnixNano())
	return nil
}

// Renegotiate initiates a client-triggered P_CONTROL_SOFT_RESET_V1 key rotation.
func (c *Client) Renegotiate(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("client closed")
	}
	if c.renegInProgress {
		c.mu.Unlock()
		return nil
	}
	nextID := nextKeyID(c.activeKeyID)
	c.renegInProgress = true
	c.mu.Unlock()

	return c.performSoftReset(ctx, nextID, false)
}

// Close gracefully terminates the VPN session, sending a best-effort control-channel EXIT.
func (c *Client) Close() error {
	c.mu.Lock()
	tlsConn := c.activeTLSConn
	rc := c.controlChannels[c.activeKeyID]
	alreadyClosed := c.closed
	c.mu.Unlock()

	if !alreadyClosed && tlsConn != nil {
		_ = tlsConn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
		_, _ = tlsConn.Write([]byte("EXIT\x00"))
		if rc != nil {
			_ = rc.FlushAcks()
		}
	}

	c.shutdown(nil)
	return nil
}

func (c *Client) shutdown(err error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.closeErr = err
	cancel := c.sessionCancel
	tr := c.transport
	channels := c.controlChannels
	close(c.doneCh)
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for _, rc := range channels {
		if rc != nil {
			rc.CloseWithError(err)
		}
	}
	if tr != nil {
		_ = tr.Close()
	}
}

func (c *Client) initialCredentials(ctx context.Context) (string, string, error) {
	if c.cfg.AuthFederate {
		return "N/A", fmt.Sprintf("ACS::%d", c.samlPort), nil
	}
	if c.cfg.AuthUserPass {
		if c.creds.Username != "" || c.creds.Password != "" {
			return c.creds.Username, c.creds.Password, nil
		}
		if c.authHandler == nil {
			return "", "", errors.New("profile requires auth-user-pass credentials")
		}
		c.emitState("awaiting_credentials")
		creds, err := c.authHandler.HandleCredentials(ctx, nil)
		if err != nil {
			return "", "", err
		}
		c.creds = creds
		return creds.Username, creds.Password, nil
	}
	return "", "", nil
}

type challengeError struct {
	challenge *Challenge
}

func (e *challengeError) Error() string {
	return fmt.Sprintf("authentication challenge required (%s)", e.challenge.Raw)
}

func (c *Client) runHandshakeAttempt(ctx context.Context, ep ResolvedEndpoint, username, password string) (*PushConfig, error) {
	tr, err := c.dialer(ctx, ep)
	if err != nil {
		return nil, err
	}

	localSID, err := NewSessionID()
	if err != nil {
		_ = tr.Close()
		return nil, err
	}

	rc := NewReliableChannel(ReliableOptions{
		KeyID:       0,
		LocalSID:    localSID,
		IsTCP:       ep.Proto.IsTCP(),
		WritePacket: tr.WritePacket,
	})

	sessionCtx, sessionCancel := context.WithCancel(context.Background())

	c.mu.Lock()
	c.transport = tr
	c.localSID = localSID
	c.remoteSID = SessionID{}
	c.controlChannels = [8]*ReliableChannel{0: rc}
	c.dataKeys = [8]*DataChannelKey{}
	c.activeKeyID = 0
	c.activeTLSConn = nil
	c.established = false
	c.sessionCtx = sessionCtx
	c.sessionCancel = sessionCancel
	c.mu.Unlock()

	transportLoopDone := make(chan struct{})
	hsTickStop := make(chan struct{})
	hsTickDone := make(chan struct{})

	// Start transport packet reader loop scoped to sessionCtx (stays alive after handshake succeeds).
	go func() {
		defer close(transportLoopDone)
		c.readTransportLoop(sessionCtx, tr)
	}()

	// Handshake retransmit ticker (stopped once handshake finishes or fails).
	go func() {
		defer close(hsTickDone)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-hsTickStop:
				return
			case <-sessionCtx.Done():
				return
			case now := <-ticker.C:
				c.tickControlChannels(now)
			}
		}
	}()

	abortAttempt := func() {
		close(hsTickStop)
		<-hsTickDone
		sessionCancel()
		rc.CloseWithError(errors.New("handshake aborted"))
		_ = tr.Close()
		<-transportLoopDone
	}

	// Cancel handshake immediately if caller's connect ctx is cancelled.
	watchStop := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			rc.CloseWithError(ctx.Err())
			_ = tr.Close()
		case <-watchStop:
		}
	}()
	stopWatch := func() {
		close(watchStop)
		<-watchDone
	}

	// Step 1: HARD_RESET_CLIENT_V2 → HARD_RESET_SERVER_V2.
	if err := rc.SendReset(OpcodeControlHardResetClientV2); err != nil {
		stopWatch()
		abortAttempt()
		return nil, fmt.Errorf("send hard reset: %w", err)
	}

	remoteSID, err := c.waitResetWithContext(ctx, rc, c.handshakeWait)
	if err != nil {
		stopWatch()
		abortAttempt()
		return nil, err
	}
	c.mu.Lock()
	c.remoteSID = remoteSID
	c.mu.Unlock()

	// Step 2: TLS 1.2/1.3 handshake over ReliableChannel.
	tlsConn := tls.Client(rc, c.tlsConfig)
	hsCtx, hsCancel := context.WithTimeout(ctx, c.handshakeWait)
	err = tlsConn.HandshakeContext(hsCtx)
	hsCancel()
	if err != nil {
		stopWatch()
		abortAttempt()
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}

	// Step 3: Key Method 2 exchange.
	clientKS, err := NewKeySourceClient()
	if err != nil {
		stopWatch()
		abortAttempt()
		return nil, err
	}
	localOpts := BuildLocalOptions(c.cfg, ep)
	peerInfo := c.buildPeerInfo()

	var km2Payload []byte
	if c.cfg.AuthFederate {
		km2Payload, err = MarshalKeyMethod2ClientAWS(clientKS, localOpts, username, password, peerInfo)
	} else {
		km2Payload, err = MarshalKeyMethod2Client(clientKS, localOpts, username, password, peerInfo)
	}
	if err != nil {
		stopWatch()
		abortAttempt()
		return nil, err
	}
	if _, err := tlsConn.Write(km2Payload); err != nil {
		stopWatch()
		abortAttempt()
		return nil, fmt.Errorf("write key_method_2: %w", err)
	}

	_ = rc.SetReadDeadline(time.Now().Add(c.handshakeWait))
	tlsReader := bufio.NewReaderSize(tlsConn, 16*1024)
	serverKS, err := ReadKeyMethod2Server(tlsReader)
	if err != nil {
		stopWatch()
		abortAttempt()
		return nil, fmt.Errorf("read server key_method_2: %w", err)
	}

	// Step 4: PUSH_REQUEST → PUSH_REPLY or AUTH_FAILED/CRV1.
	if _, err := tlsConn.Write([]byte("PUSH_REQUEST\x00")); err != nil {
		stopWatch()
		abortAttempt()
		return nil, fmt.Errorf("write PUSH_REQUEST: %w", err)
	}

	pushRetryStop := make(chan struct{})
	pushRetryDone := make(chan struct{})
	go func() {
		defer close(pushRetryDone)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-pushRetryStop:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = tlsConn.Write([]byte("PUSH_REQUEST\x00"))
			}
		}
	}()

	pushCfg, err := c.readPushOrAuth(ctx, tlsReader)
	close(pushRetryStop)
	<-pushRetryDone
	if err != nil {
		stopWatch()
		abortAttempt()
		return nil, err
	}

	// Handshake succeeded; stop connect-ctx watcher and handshake ticker.
	stopWatch()
	close(hsTickStop)
	<-hsTickDone
	_ = rc.SetReadDeadline(time.Time{})

	// Step 5: Derive AEAD data-channel keys.
	cipherName := pushCfg.Cipher
	if cipherName == "" {
		cipherName = c.cfg.AllowedCiphers()[0]
	}
	if !cipherAllowed(c.cfg, cipherName) {
		sessionCancel()
		rc.CloseWithError(errors.New("unsupported cipher"))
		_ = tr.Close()
		<-transportLoopDone
		return nil, fmt.Errorf("server pushed cipher %q that the profile does not permit", cipherName)
	}

	var km KeyMaterial
	if pushCfg.KeyDerivation == "tls-ekm" {
		km, err = DeriveKeysEKM(tlsConn.ConnectionState())
		if err != nil {
			sessionCancel()
			rc.CloseWithError(err)
			_ = tr.Close()
			<-transportLoopDone
			return nil, err
		}
	} else {
		km = DeriveKeysPRF(clientKS, *serverKS, localSID, remoteSID)
	}

	dcKey, err := NewDataChannelKey(0, cipherName, km, pushCfg.HasPeerID, pushCfg.PeerID)
	if err != nil {
		sessionCancel()
		rc.CloseWithError(err)
		_ = tr.Close()
		<-transportLoopDone
		return nil, err
	}

	if c.onDebug != nil {
		var nonRouteOpts []string
		for _, o := range pushCfg.RawOptions {
			if strings.HasPrefix(o, "route ") || strings.HasPrefix(o, "route-ipv6 ") {
				continue
			}
			nonRouteOpts = append(nonRouteOpts, redactPushOption(o))
		}
		c.onDebug(fmt.Sprintf("tunnel established: tls=0x%04x cipher=%s key_derivation=%q use_peer_id=%v peer_id=%d server_opts=%q push_non_routes=%v",
			tlsConn.ConnectionState().Version, cipherName, pushCfg.KeyDerivation, pushCfg.HasPeerID, pushCfg.PeerID, serverKS.Options, nonRouteOpts))
	}

	now := time.Now()
	c.lastRecvNs.Store(now.UnixNano())
	c.lastSendNs.Store(now.UnixNano())

	c.mu.Lock()
	c.push = pushCfg
	c.dataKeys[0] = dcKey
	c.activeKeyID = 0
	c.activeTLSConn = tlsConn
	c.activeCipher = cipherName
	c.usePeerID = pushCfg.HasPeerID
	c.peerID = pushCfg.PeerID
	c.keyDerivation = pushCfg.KeyDerivation
	c.lastRenegAt = now
	c.established = true
	if pushCfg.AuthToken != "" {
		c.authToken = pushCfg.AuthToken
	}
	if pushCfg.AuthTokenUser != "" {
		c.authTokenUser = pushCfg.AuthTokenUser
	}
	c.mu.Unlock()

	for _, banner := range pushCfg.Banners {
		if c.onBanner != nil {
			c.onBanner(banner)
		}
	}

	// Launch long-lived post-connect control message reader & maintenance loop.
	go c.controlMessageLoop(sessionCtx, 0, tlsReader)
	go c.maintenanceLoop(sessionCtx)

	return pushCfg, nil
}

func (c *Client) waitResetWithContext(ctx context.Context, rc *ReliableChannel, timeout time.Duration) (SessionID, error) {
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < timeout {
			timeout = rem
		}
	}
	if timeout <= 0 {
		return SessionID{}, context.DeadlineExceeded
	}
	return rc.WaitReset(timeout)
}

func (c *Client) readPushOrAuth(ctx context.Context, r *bufio.Reader) (*PushConfig, error) {
	var acc PushAccumulator
	for {
		msg, err := readControlMessage(r)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("read control message: %w", err)
		}
		if msg == "" {
			continue
		}

		switch {
		case strings.HasPrefix(msg, "AUTH_FAILED"):
			if ch, ok := ParseChallenge(msg); ok {
				return nil, &challengeError{challenge: ch}
			}
			reason := strings.TrimPrefix(msg, "AUTH_FAILED")
			reason = strings.TrimPrefix(reason, ",")
			if reason != "" {
				return nil, fmt.Errorf("%w: %s", ErrAuthFailed, reason)
			}
			return nil, ErrAuthFailed

		case strings.HasPrefix(msg, "PUSH_REPLY"):
			done, err := acc.AddPushReply(msg)
			if err != nil {
				return nil, err
			}
			if done {
				// Profile options go first. A pushed option with one value
				// (for example ifconfig-ipv6) thus replaces the local one.
				acc.options = append(append([]string(nil), c.cfg.LocalOptions...), acc.options...)
				return acc.Build(c.cfg.Topology)
			}

		case strings.HasPrefix(msg, "RESTART"):
			return nil, ErrServerRestart

		case strings.HasPrefix(msg, "HALT"):
			return nil, ErrServerHalt

		case strings.HasPrefix(msg, "INFO_PRE,") || strings.HasPrefix(msg, "INFO,"):
			banner := msg[strings.IndexByte(msg, ',')+1:]
			if c.onBanner != nil && banner != "" {
				c.onBanner(banner)
			}
		}
	}
}

// A UDP socket can report a size error from a previous send on the next read.
// The error applies to one datagram. Only a valid packet resets the receive timer.
func (c *Client) reportMTUError(tr PacketTransport, err error) bool {
	if !tr.Proto().IsUDP() || !errors.Is(err, syscall.EMSGSIZE) {
		return false
	}
	if c.onMTUError != nil {
		c.mtuWarning.Do(c.onMTUError)
	}
	return true
}

func (c *Client) readTransportLoop(ctx context.Context, tr PacketTransport) {
	buf := make([]byte, 64*1024)
	for {
		n, err := tr.ReadPacket(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if c.reportMTUError(tr, err) {
				continue
			}
			c.mu.Lock()
			est := c.established
			rc0 := c.controlChannels[0]
			c.mu.Unlock()
			if est {
				c.shutdown(fmt.Errorf("transport read: %w", err))
			} else if rc0 != nil {
				rc0.CloseWithError(fmt.Errorf("transport read: %w", err))
			}
			return
		}
		if n == 0 {
			continue
		}
		raw := buf[:n]
		opcode, keyID, ok := PeekHeader(raw)
		if !ok {
			continue
		}

		switch opcode {
		case OpcodeDataV2, OpcodeDataV1:
			c.handleDataPacket(keyID, raw)

		default:
			pkt, err := ParseControlPacket(raw)
			if err != nil {
				continue
			}
			c.handleControlPacket(ctx, pkt)
		}
	}
}

func (c *Client) handleDataPacket(keyID uint8, raw []byte) {
	c.mu.Lock()
	dcKey := c.dataKeys[keyID&0x07]
	c.mu.Unlock()
	if dcKey == nil {
		if c.onDebug != nil && c.debugRxErrCount.Add(1) <= 10 {
			op, _, _ := PeekHeader(raw)
			c.onDebug(fmt.Sprintf("rx data packet dropped (no key): opcode=%d key_id=%d wire_len=%d", op, keyID, len(raw)))
		}
		return
	}

	plain, err := dcKey.Decrypt(nil, raw)
	if err != nil {
		if c.onDebug != nil && c.debugRxErrCount.Add(1) <= 10 {
			op, _, _ := PeekHeader(raw)
			c.onDebug(fmt.Sprintf("rx data packet decrypt failed: opcode=%d key_id=%d wire_len=%d err=%v", op, keyID, len(raw), err))
		}
		return
	}
	// Only an authenticated packet proves that the server is alive. A forged
	// packet must not reset the ping-restart timer.
	c.lastRecvNs.Store(time.Now().UnixNano())

	if IsKeepalivePing(plain) {
		if c.onDebug != nil && c.debugRxCount.Add(1) <= 5 {
			c.onDebug(fmt.Sprintf("rx keepalive ping: key_id=%d", keyID))
		}
		return
	}
	if c.onDebug != nil && c.debugRxCount.Add(1) <= 3 {
		op, _, _ := PeekHeader(raw)
		c.onDebug(fmt.Sprintf("rx data packet ok: opcode=%d key_id=%d plain_len=%d ip_ver=%d", op, keyID, len(plain), plain[0]>>4))
	}

	if c.cfg.MSSFix > 0 {
		if maxMSS := effectiveTCPMSS(c.cfg.MSSFix, plain); maxMSS > 0 {
			ClampTCPMSS(plain, maxMSS)
		}
	}

	c.rxBytes.Add(uint64(len(plain)))
	c.rxPackets.Add(1)

	select {
	case c.inboundPkts <- plain:
	case <-c.doneCh:
	default:
		// Drop packet if consumer queue is full (standard TUN backpressure behavior).
	}
}

func (c *Client) handleControlPacket(ctx context.Context, pkt *ControlPacket) {
	keyID := pkt.KeyID & 0x07

	c.mu.Lock()
	rc := c.controlChannels[keyID]
	isSoftReset := pkt.Opcode == OpcodeControlSoftResetV1
	remoteSID := c.remoteSID
	renegBusy := c.renegInProgress
	activeKey := c.activeKeyID
	c.mu.Unlock()

	if isSoftReset && rc == nil && !remoteSID.IsZero() && pkt.SessionID == remoteSID && !renegBusy && keyID != activeKey {
		// Server-initiated key renegotiation on a new key_id.
		c.mu.Lock()
		if !c.renegInProgress && !c.closed {
			c.renegInProgress = true
			newRC := NewReliableChannel(ReliableOptions{
				KeyID:       keyID,
				LocalSID:    c.localSID,
				RemoteSID:   c.remoteSID,
				IsTCP:       c.endpoint.Proto.IsTCP(),
				WritePacket: c.transport.WritePacket,
			})
			c.controlChannels[keyID] = newRC
			rc = newRC
			c.mu.Unlock()

			_ = rc.HandlePacket(pkt)
			go func() {
				if err := c.performSoftReset(ctx, keyID, true); err != nil {
					c.shutdown(fmt.Errorf("key renegotiation failed: %w", err))
				}
			}()
			return
		}
		c.mu.Unlock()
	}

	if rc != nil {
		_ = rc.HandlePacket(pkt)
	}
}

func (c *Client) performSoftReset(ctx context.Context, newKeyID uint8, serverInitiated bool) (retErr error) {
	defer func() {
		c.mu.Lock()
		c.renegInProgress = false
		if retErr != nil && c.controlChannels[newKeyID] != nil {
			rc := c.controlChannels[newKeyID]
			c.controlChannels[newKeyID] = nil
			c.mu.Unlock()
			rc.CloseWithError(retErr)
			return
		}
		c.mu.Unlock()
	}()

	c.mu.Lock()
	rc := c.controlChannels[newKeyID]
	if rc == nil {
		rc = NewReliableChannel(ReliableOptions{
			KeyID:       newKeyID,
			LocalSID:    c.localSID,
			RemoteSID:   c.remoteSID,
			IsTCP:       c.endpoint.Proto.IsTCP(),
			WritePacket: c.transport.WritePacket,
		})
		c.controlChannels[newKeyID] = rc
	}
	ep := c.endpoint
	localSID := c.localSID
	remoteSID := c.remoteSID
	cipherName := c.activeCipher
	usePeerID := c.usePeerID
	peerID := c.peerID
	keyDerivation := c.keyDerivation
	sessionCtx := c.sessionCtx
	user := c.creds.Username
	pass := c.creds.Password
	if c.authToken != "" {
		if c.authTokenUser != "" {
			user = c.authTokenUser
		}
		pass = c.authToken
	}
	c.mu.Unlock()

	if err := rc.SendReset(OpcodeControlSoftResetV1); err != nil {
		return fmt.Errorf("send soft reset: %w", err)
	}
	if !serverInitiated {
		if _, err := c.waitResetWithContext(ctx, rc, c.handshakeWait); err != nil {
			return fmt.Errorf("wait soft reset: %w", err)
		}
	}

	tlsConn := tls.Client(rc, c.tlsConfig)
	hsCtx, cancel := context.WithTimeout(ctx, c.handshakeWait)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		return fmt.Errorf("soft reset TLS handshake: %w", err)
	}

	clientKS, err := NewKeySourceClient()
	if err != nil {
		return err
	}
	localOpts := BuildLocalOptions(c.cfg, ep)
	peerInfo := c.buildPeerInfo()

	var km2Payload []byte
	if c.cfg.AuthFederate {
		km2Payload, err = MarshalKeyMethod2ClientAWS(clientKS, localOpts, user, pass, peerInfo)
	} else {
		km2Payload, err = MarshalKeyMethod2Client(clientKS, localOpts, user, pass, peerInfo)
	}
	if err != nil {
		return err
	}
	if _, err := tlsConn.Write(km2Payload); err != nil {
		return fmt.Errorf("soft reset write key_method_2: %w", err)
	}

	_ = rc.SetReadDeadline(time.Now().Add(c.handshakeWait))
	tlsReader := bufio.NewReaderSize(tlsConn, 16*1024)
	serverKS, err := ReadKeyMethod2Server(tlsReader)
	if err != nil {
		return fmt.Errorf("soft reset read server key_method_2: %w", err)
	}
	_ = rc.SetReadDeadline(time.Time{})

	var km KeyMaterial
	if keyDerivation == "tls-ekm" {
		km, err = DeriveKeysEKM(tlsConn.ConnectionState())
		if err != nil {
			return err
		}
	} else {
		km = DeriveKeysPRF(clientKS, *serverKS, localSID, remoteSID)
	}

	newDCKey, err := NewDataChannelKey(newKeyID, cipherName, km, usePeerID, peerID)
	if err != nil {
		return err
	}

	c.mu.Lock()
	oldKeyID := c.activeKeyID
	c.dataKeys[newKeyID] = newDCKey
	c.activeKeyID = newKeyID
	c.activeTLSConn = tlsConn
	c.lastRenegAt = time.Now()
	// Clear any stale key slot two generations behind, keeping oldKeyID alive for in-flight packets.
	for i := uint8(0); i < 8; i++ {
		if i != newKeyID && i != oldKeyID {
			if c.controlChannels[i] != nil {
				c.controlChannels[i].CloseWithError(errors.New("superseded control key"))
				c.controlChannels[i] = nil
			}
			c.dataKeys[i] = nil
		}
	}
	c.mu.Unlock()

	if c.onRenegotiate != nil {
		c.onRenegotiate(newKeyID)
	}

	if sessionCtx == nil {
		sessionCtx = ctx
	}
	go c.controlMessageLoop(sessionCtx, newKeyID, tlsReader)
	return nil
}

func (c *Client) controlMessageLoop(ctx context.Context, keyID uint8, r *bufio.Reader) {
	var pushAcc PushAccumulator
	for {
		msg, err := readControlMessage(r)
		if err != nil {
			// If this control channel was superseded by a newer key_id, exit silently.
			c.mu.Lock()
			isActive := c.activeKeyID == keyID && !c.closed
			c.mu.Unlock()
			if c.onDebug != nil && isActive && ctx.Err() == nil {
				c.onDebug(fmt.Sprintf("controlMessageLoop key_id=%d exited with err: %v", keyID, err))
			}
			if !isActive || ctx.Err() != nil {
				return
			}
			return
		}
		if msg == "" {
			continue
		}

		switch {
		case strings.HasPrefix(msg, "RESTART"):
			c.shutdown(ErrServerRestart)
			return
		case strings.HasPrefix(msg, "HALT") || msg == "EXIT":
			c.shutdown(ErrServerHalt)
			return
		case strings.HasPrefix(msg, "AUTH_FAILED"):
			c.shutdown(fmt.Errorf("%w: %s", ErrAuthFailed, msg))
			return
		case strings.HasPrefix(msg, "PUSH_REPLY"):
			if c.onDebug != nil {
				c.onDebug(fmt.Sprintf("rx control key_id=%d: PUSH_REPLY len=%d", keyID, len(msg)))
			}
			done, err := pushAcc.AddPushReply(msg)
			if err != nil {
				pushAcc = PushAccumulator{}
				continue
			}
			if done {
				upd, err := pushAcc.Build(c.cfg.Topology)
				pushAcc = PushAccumulator{}
				if err == nil {
					if upd.AuthToken != "" || upd.AuthTokenUser != "" {
						c.mu.Lock()
						if upd.AuthToken != "" {
							c.authToken = upd.AuthToken
						}
						if upd.AuthTokenUser != "" {
							c.authTokenUser = upd.AuthTokenUser
						}
						c.mu.Unlock()
						if c.onDebug != nil {
							c.onDebug(fmt.Sprintf("updated auth-token on key_id=%d (token_len=%d)", keyID, len(upd.AuthToken)))
						}
					}
					for _, banner := range upd.Banners {
						if c.onBanner != nil {
							c.onBanner(banner)
						}
					}
				}
			}
		case strings.HasPrefix(msg, "INFO_PRE,") || strings.HasPrefix(msg, "INFO,"):
			banner := msg[strings.IndexByte(msg, ',')+1:]
			if c.onBanner != nil && banner != "" {
				c.onBanner(banner)
			}
		}
	}
}

func (c *Client) maintenanceLoop(ctx context.Context) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			c.tickControlChannels(now)

			c.mu.Lock()
			push := c.push
			renegSec := c.cfg.RenegSec
			lastReneg := c.lastRenegAt
			renegBusy := c.renegInProgress
			c.mu.Unlock()

			pingSec := c.cfg.Ping
			if push != nil && push.Ping > 0 {
				pingSec = push.Ping
			}
			pingRestartSec := c.cfg.PingRestart
			if push != nil && push.PingRestart > 0 {
				pingRestartSec = push.PingRestart
			}

			if pingRestartSec > 0 {
				lastRecv := time.Unix(0, c.lastRecvNs.Load())
				if now.Sub(lastRecv) > time.Duration(pingRestartSec)*time.Second {
					c.shutdown(ErrPingTimeout)
					return
				}
			}

			if pingSec > 0 {
				lastSend := time.Unix(0, c.lastSendNs.Load())
				if now.Sub(lastSend) >= time.Duration(pingSec)*time.Second {
					_ = c.SendKeepalive()
				}
			}

			if renegSec > 0 && !renegBusy && now.Sub(lastReneg) >= time.Duration(renegSec)*time.Second {
				go func() {
					if err := c.Renegotiate(ctx); err != nil {
						c.shutdown(fmt.Errorf("scheduled key renegotiation failed: %w", err))
					}
				}()
			}
		}
	}
}

func (c *Client) tickControlChannels(now time.Time) {
	c.mu.Lock()
	channels := c.controlChannels
	c.mu.Unlock()

	for _, rc := range channels {
		if rc != nil {
			_ = rc.Tick(now)
		}
	}
}

func (c *Client) emitState(stage string) {
	if c.onStateChange != nil {
		c.onStateChange(stage)
	}
}

func (c *Client) buildPeerInfo() string {
	if c.peerInfoFn != nil {
		return c.peerInfoFn(c.cfg, c.version)
	}
	return BuildPeerInfo(c.cfg, c.version)
}

// cipherAllowed reports whether name is a supported cipher that the profile permits.
func cipherAllowed(cfg *Config, name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if !IsSupportedCipher(upper) {
		return false
	}
	for _, allowed := range cfg.AllowedCiphers() {
		if allowed == upper {
			return true
		}
	}
	return false
}

// redactPushOption removes secret values from a pushed option before it is logged.
func redactPushOption(opt string) string {
	fields := strings.Fields(opt)
	if len(fields) >= 2 {
		switch strings.ToLower(fields[0]) {
		case "auth-token", "auth-token-user":
			return fields[0] + " [redacted]"
		}
	}
	return opt
}

func readControlMessage(r *bufio.Reader) (string, error) {
	raw, err := r.ReadBytes(0)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(raw), "\x00"), nil
}

func nextKeyID(cur uint8) uint8 {
	// OpenVPN cycles key_id through 1..7 after the initial key_id 0.
	next := (cur + 1) & 0x07
	if next == 0 {
		next = 1
	}
	return next
}

func effectiveTCPMSS(mssfix int, pkt []byte) uint16 {
	if mssfix <= 0 || len(pkt) == 0 {
		return 0
	}
	// OpenVPN mssfix value is max encapsulated UDP/IP payload; subtract IP + TCP + OpenVPN AEAD overhead.
	// IPv4: 20(IP) + 20(TCP) + 28(UDP/OVPN overhead) = ~68 bytes; IPv6 adds 20 bytes.
	overhead := 88
	if pkt[0]>>4 == 6 {
		overhead = 108
	}
	if mssfix <= overhead+64 {
		return 0
	}
	return uint16(mssfix - overhead)
}
