package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultSAMLBindIP is the loopback IP address bound by the ephemeral SAML
	// callback HTTP server.
	DefaultSAMLBindIP = "127.0.0.1"

	// DefaultSAMLPort is the default AWS Client VPN SAML ACS callback port.
	DefaultSAMLPort uint16 = 35001

	maxSAMLCallbackBodyBytes int64 = 1 << 20 // 1 MiB
	samlShutdownTimeout            = 2 * time.Second
)

const samlCompleteHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>aws-vpn-cli Authentication Complete</title>
<style>
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: #0f172a;
    color: #e2e8f0;
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 100vh;
    margin: 0;
  }
  .card {
    background: #1e293b;
    border: 1px solid #334155;
    border-radius: 12px;
    padding: 2rem 2.5rem;
    max-width: 480px;
    text-align: center;
    box-shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
  }
  h1 {
    font-size: 1.25rem;
    margin: 0 0 0.75rem 0;
    color: #38bdf8;
  }
  p {
    margin: 0;
    line-height: 1.5;
    color: #cbd5e1;
  }
</style>
</head>
<body>
  <div class="card">
    <h1>Authentication Complete</h1>
    <p>Authentication complete — you can close this tab and return to aws-vpn-cli.</p>
  </div>
</body>
</html>
`

// samlCallbackServer is an ephemeral loopback HTTP server started only during
// awaiting_auth to receive the browser SAMLResponse POST callback.
type samlCallbackServer struct {
	listener    net.Listener
	addr        string
	port        uint16
	server      *http.Server
	respCh      chan string
	deliverOnce sync.Once
	closeOnce   sync.Once
	serveDone   chan struct{}
}

// startSAMLCallbackServer binds a strictly loopback TCP listener on bindIP:port
// and starts serving POST callbacks. Pass port 0 in tests to bind an ephemeral
// OS-assigned loopback port.
func startSAMLCallbackServer(bindIP string, port uint16) (*samlCallbackServer, error) {
	if strings.TrimSpace(bindIP) == "" {
		bindIP = DefaultSAMLBindIP
	}
	parsedIP, err := netip.ParseAddr(strings.TrimSpace(bindIP))
	if err != nil {
		return nil, fmt.Errorf("invalid SAML bind IP %q: %w", bindIP, err)
	}
	parsedIP = parsedIP.Unmap()
	if !parsedIP.IsLoopback() {
		return nil, fmt.Errorf("SAML bind IP %q must be a loopback address", bindIP)
	}

	listenAddr := net.JoinHostPort(parsedIP.String(), strconv.Itoa(int(port)))
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", listenAddr, err)
	}

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		return nil, fmt.Errorf("unexpected listener address type %T", ln.Addr())
	}

	s := &samlCallbackServer{
		listener:  ln,
		addr:      ln.Addr().String(),
		port:      uint16(tcpAddr.Port),
		respCh:    make(chan string, 1),
		serveDone: make(chan struct{}),
	}

	s.server = &http.Server{
		Handler:           http.HandlerFunc(s.handleCallback),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       15 * time.Second,
	}

	go func() {
		defer close(s.serveDone)
		_ = s.server.Serve(ln)
	}()

	return s, nil
}

// Addr returns the bound host:port address of the callback server.
func (s *samlCallbackServer) Addr() string {
	return s.addr
}

// Port returns the bound TCP port of the callback server.
func (s *samlCallbackServer) Port() uint16 {
	return s.port
}

// Response returns a channel that receives the raw SAMLResponse once when
// delivered by the browser callback.
func (s *samlCallbackServer) Response() <-chan string {
	return s.respCh
}

// Close gracefully shuts down the ephemeral HTTP server with a short timeout.
// It is safe to call multiple times.
func (s *samlCallbackServer) Close() error {
	var shutdownErr error
	s.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), samlShutdownTimeout)
		defer cancel()
		shutdownErr = s.server.Shutdown(ctx)
		if shutdownErr != nil {
			_ = s.server.Close()
		}
		<-s.serveDone
	})
	return shutdownErr
}

func (s *samlCallbackServer) handleCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
		mediaType, _, err := mime.ParseMediaType(ct)
		if err != nil || mediaType != "application/x-www-form-urlencoded" {
			http.Error(w, "unsupported content type; expected application/x-www-form-urlencoded", http.StatusUnsupportedMediaType)
			return
		}
	}

	limited := http.MaxBytesReader(w, r.Body, maxSAMLCallbackBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "SAML callback body exceeds 1 MiB limit", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "failed to read SAML callback body", http.StatusBadRequest)
		return
	}

	values, err := url.ParseQuery(string(body))
	if err != nil {
		http.Error(w, "invalid form-encoded SAML callback body", http.StatusBadRequest)
		return
	}

	samlResp := values.Get("SAMLResponse")
	if strings.TrimSpace(samlResp) == "" {
		http.Error(w, "missing SAMLResponse parameter", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, samlCompleteHTML)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	s.deliverOnce.Do(func() {
		s.respCh <- samlResp
	})
}
