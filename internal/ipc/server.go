package ipc

import (
	"bytes"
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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// DefaultStatsInterval is the default periodic byte-counter tick interval
	// for GET /v1/events when stats_interval is omitted.
	DefaultStatsInterval = 2 * time.Second

	// DefaultSocketMode is the default Unix socket permission mode.
	DefaultSocketMode os.FileMode = 0o660

	// ReadOnlyOpenSocketMode is used when ReadOnlyOpen is true and SocketMode
	// is not explicitly specified.
	ReadOnlyOpenSocketMode os.FileMode = 0o666

	maxConnectBodyBytes int64 = 512 << 10 // 512 KiB
	maxAuthBodyBytes    int64 = 64 << 10  // 64 KiB

	staleSocketDialTimeout = 500 * time.Millisecond
)

// Handler is implemented by the daemon to handle IPC control and status calls.
type Handler interface {
	Health(ctx context.Context) HealthResponse
	Status(ctx context.Context) Status
	Subscribe(ctx context.Context, statsInterval time.Duration) (<-chan Status, func())
	Connect(ctx context.Context, cred PeerCred, req ConnectRequest) (ConnectResponse, error)
	SubmitAuth(ctx context.Context, cred PeerCred, req AuthRequest) error
	Disconnect(ctx context.Context, cred PeerCred) (Status, error)
}

// ServerOptions configures an IPC Unix-domain-socket HTTP server.
type ServerOptions struct {
	SocketPath   string
	SocketMode   os.FileMode
	SocketGroup  string
	AllowedUIDs  []int
	ReadOnlyOpen bool
	Handler      Handler
}

type peerCredContextKey struct{}

// PeerCredFromContext extracts the kernel-verified peer credentials attached
// to an incoming HTTP request context by Server.
func PeerCredFromContext(ctx context.Context) PeerCred {
	if ctx == nil {
		return PeerCred{}
	}
	cred, _ := ctx.Value(peerCredContextKey{}).(PeerCred)
	return cred
}

// Server serves the HTTP/1.1 IPC API over a Unix domain socket.
type Server struct {
	socketPath   string
	socketMode   os.FileMode
	socketGroup  string
	readOnlyOpen bool
	restrictUIDs bool
	allowedUIDs  map[int]struct{}
	handler      Handler

	httpServer *http.Server

	mu           sync.Mutex
	started      bool
	listener     net.Listener
	doneCh       chan struct{}
	serveErr     error
	shutdownCh   chan struct{}
	shutdownOnce sync.Once
}

// NewServer constructs a new IPC Server from opts without binding the socket
// yet. Call Start to listen and serve, and Shutdown to stop cleanly.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.Handler == nil {
		return nil, errors.New("ipc: ServerOptions.Handler must not be nil")
	}

	socketPath := opts.SocketPath
	if socketPath == "" {
		socketPath = DefaultSocketPath()
	}

	mode := opts.SocketMode
	if mode == 0 {
		if opts.ReadOnlyOpen {
			mode = ReadOnlyOpenSocketMode
		} else {
			mode = DefaultSocketMode
		}
	}

	var allowed map[int]struct{}
	if len(opts.AllowedUIDs) > 0 {
		allowed = make(map[int]struct{}, len(opts.AllowedUIDs)+1)
		allowed[0] = struct{}{} // always allow root
		for _, uid := range opts.AllowedUIDs {
			allowed[uid] = struct{}{}
		}
	}

	s := &Server{
		socketPath:   socketPath,
		socketMode:   mode,
		socketGroup:  opts.SocketGroup,
		readOnlyOpen: opts.ReadOnlyOpen,
		restrictUIDs: len(opts.AllowedUIDs) > 0,
		allowedUIDs:  allowed,
		handler:      opts.Handler,
		shutdownCh:   make(chan struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", s.handleHealth)
	mux.HandleFunc("/v1/status", s.handleStatus)
	mux.HandleFunc("/v1/events", s.handleEvents)
	mux.HandleFunc("/v1/connect", s.handleConnect)
	mux.HandleFunc("/v1/auth", s.handleAuth)
	mux.HandleFunc("/v1/disconnect", s.handleDisconnect)
	mux.HandleFunc("/", s.handleNotFound)

	s.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, peerCredContextKey{}, getPeerCred(c))
		},
	}

	return s, nil
}

// SocketPath returns the configured Unix socket path.
func (s *Server) SocketPath() string {
	return s.socketPath
}

// Start prepares the parent directory, validates/cleans any stale socket,
// binds the Unix domain socket, applies group ownership and file mode, and
// starts serving HTTP requests in a background goroutine.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		return errors.New("ipc: server already started")
	}

	if err := prepareSocketPath(s.socketPath); err != nil {
		return err
	}

	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return fmt.Errorf("ipc: listen unix %s: %w", s.socketPath, err)
	}

	if s.socketGroup != "" {
		grp, err := user.LookupGroup(s.socketGroup)
		if err != nil {
			_ = ln.Close()
			return fmt.Errorf("ipc: lookup socket group %q: %w", s.socketGroup, err)
		}
		gid, err := strconv.Atoi(grp.Gid)
		if err != nil {
			_ = ln.Close()
			return fmt.Errorf("ipc: invalid gid %q for group %q: %w", grp.Gid, s.socketGroup, err)
		}
		if err := os.Chown(s.socketPath, -1, gid); err != nil {
			_ = ln.Close()
			return fmt.Errorf("ipc: chown socket %s to group %q (%d): %w", s.socketPath, s.socketGroup, gid, err)
		}
	}

	if err := os.Chmod(s.socketPath, s.socketMode); err != nil {
		_ = ln.Close()
		return fmt.Errorf("ipc: chmod socket %s to %#o: %w", s.socketPath, s.socketMode, err)
	}

	s.listener = ln
	s.started = true
	s.doneCh = make(chan struct{})

	go func() {
		defer close(s.doneCh)
		if err := s.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.mu.Lock()
			s.serveErr = err
			s.mu.Unlock()
		}
	}()

	return nil
}

// Shutdown gracefully stops the HTTP server, terminates active event streams,
// waits for in-flight requests to finish (bounded by ctx), and removes the
// Unix socket file.
func (s *Server) Shutdown(ctx context.Context) error {
	s.shutdownOnce.Do(func() {
		close(s.shutdownCh)
	})

	s.mu.Lock()
	started := s.started
	doneCh := s.doneCh
	s.mu.Unlock()

	if !started {
		return nil
	}

	if ctx == nil {
		ctx = context.Background()
	}

	shutdownErr := s.httpServer.Shutdown(ctx)

	select {
	case <-doneCh:
	case <-ctx.Done():
		if shutdownErr == nil {
			shutdownErr = ctx.Err()
		}
	}

	// Ensure socket file is removed on clean shutdown (only if it is still a socket).
	if fi, err := os.Lstat(s.socketPath); err == nil && fi.Mode().Type() == os.ModeSocket {
		_ = os.Remove(s.socketPath)
	}

	return shutdownErr
}

// prepareSocketPath ensures the parent directory exists and safely removes any
// stale Unix socket at socketPath while refusing to touch active sockets or
// non-socket files.
func prepareSocketPath(socketPath string) error {
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("ipc: create socket directory %s: %w", dir, err)
	}

	fi, err := os.Lstat(socketPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("ipc: stat socket path %s: %w", socketPath, err)
	}

	// Never remove regular files, directories, symlinks, FIFOs, etc.
	if fi.Mode().Type() != os.ModeSocket {
		return fmt.Errorf("ipc: refusing to overwrite non-socket file at %s (mode %s)", socketPath, fi.Mode())
	}

	// Probe whether an active daemon is already listening on this socket.
	conn, dialErr := net.DialTimeout("unix", socketPath, staleSocketDialTimeout)
	if dialErr == nil {
		_ = conn.Close()
		return fmt.Errorf("ipc: daemon is already running on %s", socketPath)
	}

	if errors.Is(dialErr, syscall.ENOENT) || errors.Is(dialErr, os.ErrNotExist) {
		return nil
	}
	if errors.Is(dialErr, syscall.ECONNREFUSED) {
		if err := os.Remove(socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("ipc: remove stale socket %s: %w", socketPath, err)
		}
		return nil
	}

	return fmt.Errorf("ipc: existing socket %s could not be probed: %w", socketPath, dialErr)
}

func (s *Server) authorizeMutation(r *http.Request) (PeerCred, *HTTPStatusError) {
	cred := PeerCredFromContext(r.Context())

	if s.restrictUIDs {
		if !cred.Known {
			return cred, ErrForbidden(ErrCodeForbidden, "peer credentials unavailable")
		}
		if _, ok := s.allowedUIDs[cred.UID]; !ok {
			return cred, ErrForbidden(ErrCodeForbidden, fmt.Sprintf("uid %d is not permitted to perform this operation", cred.UID))
		}
		return cred, nil
	}

	if s.readOnlyOpen {
		// When the socket is opened broadly for read-only clients and no
		// AllowedUIDs were configured, only allow root or the daemon's own
		// effective UID to invoke mutating endpoints.
		if !cred.Known || (cred.UID != 0 && cred.UID != os.Geteuid()) {
			return cred, ErrForbidden(ErrCodeForbidden, fmt.Sprintf("uid %d is not permitted to perform this operation", cred.UID))
		}
	}

	return cred, nil
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotFound, ErrCodeNotFound, fmt.Sprintf("unknown endpoint %s %s", r.Method, r.URL.Path))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, http.StatusOK, s.handler.Health(r.Context()))
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, http.StatusOK, s.handler.Status(r.Context()))
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}

	useSSE, err := resolveEventFormat(r)
	if err != nil {
		writeHandlerError(w, err)
		return
	}

	statsInterval, err := parseStatsInterval(r.URL.Query().Get("stats_interval"))
	if err != nil {
		writeHandlerError(w, err)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, ErrCodeInternal, "streaming unsupported by response writer")
		return
	}

	select {
	case <-s.shutdownCh:
		writeError(w, http.StatusServiceUnavailable, "shutting_down", "daemon is shutting down")
		return
	default:
	}

	subCtx, subCancel := context.WithCancel(r.Context())
	defer subCancel()

	ch, unsub := s.handler.Subscribe(subCtx, statsInterval)
	if unsub != nil {
		defer unsub()
	}

	if useSSE {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Connection", "keep-alive")
	} else {
		w.Header().Set("Content-Type", "application/x-ndjson")
	}
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	if ch == nil {
		return
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.shutdownCh:
			return
		case st, ok := <-ch:
			if !ok {
				return
			}
			data, err := json.Marshal(st)
			if err != nil {
				return
			}
			if useSSE {
				if _, err := fmt.Fprintf(w, "id: %d\nevent: status\ndata: %s\n\n", st.Seq, data); err != nil {
					return
				}
			} else {
				line := make([]byte, len(data)+1)
				copy(line, data)
				line[len(data)] = '\n'
				if _, err := w.Write(line); err != nil {
					return
				}
			}
			flusher.Flush()
		}
	}
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	cred, authErr := s.authorizeMutation(r)
	if authErr != nil {
		writeHandlerError(w, authErr)
		return
	}

	var req ConnectRequest
	if err := decodeJSONBody(w, r, maxConnectBodyBytes, &req); err != nil {
		writeHandlerError(w, err)
		return
	}

	resp, err := s.handler.Connect(r.Context(), cred, req)
	if err != nil {
		writeHandlerError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, resp)
}

func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	cred, authErr := s.authorizeMutation(r)
	if authErr != nil {
		writeHandlerError(w, authErr)
		return
	}

	var req AuthRequest
	if err := decodeJSONBody(w, r, maxAuthBodyBytes, &req); err != nil {
		writeHandlerError(w, err)
		return
	}

	if err := s.handler.SubmitAuth(r.Context(), cred, req); err != nil {
		writeHandlerError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	cred, authErr := s.authorizeMutation(r)
	if authErr != nil {
		writeHandlerError(w, authErr)
		return
	}

	st, err := s.handler.Disconnect(r.Context(), cred)
	if err != nil {
		writeHandlerError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func requireMethod(w http.ResponseWriter, r *http.Request, want string) bool {
	if r.Method == want {
		return true
	}
	w.Header().Set("Allow", want)
	writeError(w, http.StatusMethodNotAllowed, ErrCodeMethodNotAllowed, fmt.Sprintf("method %s not allowed, expected %s", r.Method, want))
	return false
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return NewHTTPStatusError(
				http.StatusRequestEntityTooLarge,
				ErrCodePayloadTooLarge,
				fmt.Sprintf("request body exceeds maximum size of %d bytes", maxErr.Limit),
			)
		}
		return ErrBadRequest(ErrCodeBadRequest, fmt.Sprintf("read request body: %v", err))
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return ErrBadRequest(ErrCodeBadRequest, "request body must not be empty")
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return ErrBadRequest(ErrCodeBadRequest, fmt.Sprintf("invalid JSON body: %v", err))
	}
	return nil
}

func resolveEventFormat(r *http.Request) (bool, error) {
	formatParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	switch formatParam {
	case "sse":
		return true, nil
	case "ndjson":
		return false, nil
	case "":
		return acceptsEventStream(r), nil
	default:
		return false, ErrBadRequest(ErrCodeBadRequest, fmt.Sprintf("unsupported event format %q (expected ndjson or sse)", formatParam))
	}
}

func acceptsEventStream(r *http.Request) bool {
	for _, header := range r.Header.Values("Accept") {
		for _, part := range strings.Split(header, ",") {
			mediaType, _, _ := strings.Cut(part, ";")
			if strings.EqualFold(strings.TrimSpace(mediaType), "text/event-stream") {
				return true
			}
		}
	}
	return false
}

func parseStatsInterval(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultStatsInterval, nil
	}
	if raw == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, ErrBadRequest(ErrCodeBadRequest, fmt.Sprintf("invalid stats_interval %q", raw))
	}
	return d, nil
}

func writeJSON(w http.ResponseWriter, statusCode int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		writeError(w, http.StatusInternalServerError, ErrCodeInternal, "failed to encode response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_, _ = w.Write(append(data, '\n'))
}

func writeError(w http.ResponseWriter, statusCode int, code, message string) {
	data, _ := json.Marshal(APIError{Code: code, Message: message})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_, _ = w.Write(append(data, '\n'))
}

func writeHandlerError(w http.ResponseWriter, err error) {
	var httpErr HTTPStatusError
	if errors.As(err, &httpErr) {
		status := httpErr.StatusCode
		if status < 100 || status > 599 {
			status = http.StatusInternalServerError
		}
		code := httpErr.Code
		if code == "" {
			code = defaultCodeForStatus(status)
		}
		writeError(w, status, code, httpErr.Message)
		return
	}

	var apiErr APIError
	if errors.As(err, &apiErr) {
		code := apiErr.Code
		if code == "" {
			code = ErrCodeInternal
		}
		writeError(w, http.StatusInternalServerError, code, apiErr.Message)
		return
	}

	writeError(w, http.StatusInternalServerError, ErrCodeInternal, err.Error())
}

func defaultCodeForStatus(status int) string {
	switch status {
	case http.StatusBadRequest:
		return ErrCodeBadRequest
	case http.StatusForbidden:
		return ErrCodeForbidden
	case http.StatusNotFound:
		return ErrCodeNotFound
	case http.StatusMethodNotAllowed:
		return ErrCodeMethodNotAllowed
	case http.StatusConflict:
		return ErrCodeConflict
	case http.StatusRequestEntityTooLarge:
		return ErrCodePayloadTooLarge
	default:
		return ErrCodeInternal
	}
}
