// Package ipc implements the HTTP/1.1-over-Unix-Domain-Socket control protocol
// between the privileged aws-vpn-cli daemon and unprivileged clients (CLI,
// Waybar, macOS MenuBarExtra, etc.).
package ipc

import (
	"fmt"
	"net/http"
	"os"
	"runtime"
	"time"
)

// EnvSocketPath overrides the default daemon Unix socket path when set.
const EnvSocketPath = "AWS_VPN_CLI_SOCKET"

const (
	// DefaultLinuxSocketPath is the default Unix socket path on Linux.
	DefaultLinuxSocketPath = "/run/aws-vpn-cli/daemon.sock"
	// DefaultDarwinSocketPath is the default Unix socket path on macOS.
	DefaultDarwinSocketPath = "/var/run/aws-vpn-cli/daemon.sock"
)

// State represents the lifecycle state of the VPN session.
type State string

const (
	StateDisconnected        State = "disconnected"
	StateConnecting          State = "connecting"
	StateAwaitingAuth        State = "awaiting_auth"
	StateAwaitingCredentials State = "awaiting_credentials"
	StateAuthenticating      State = "authenticating"
	StateConfiguring         State = "configuring"
	StateConnected           State = "connected"
	StateReconnecting        State = "reconnecting"
	StateDisconnecting       State = "disconnecting"
)

// HealthResponse is returned by GET /v1/health.
type HealthResponse struct {
	Version string `json:"version"`
	PID     int    `json:"pid"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}

// Status is a snapshot of the daemon's current VPN state, returned by
// GET /v1/status, POST /v1/disconnect, and streamed on GET /v1/events.
type Status struct {
	Seq             uint64     `json:"seq"`
	Timestamp       time.Time  `json:"timestamp"`
	SessionID       string     `json:"session_id,omitempty"`
	State           State      `json:"state"`
	Profile         string     `json:"profile,omitempty"`
	AuthMode        string     `json:"auth_mode,omitempty"`
	ServerIP        string     `json:"server_ip,omitempty"`
	ServerPort      uint16     `json:"server_port,omitempty"`
	Proto           string     `json:"proto,omitempty"`
	TunIface        string     `json:"tun_iface,omitempty"`
	TunnelIP        string     `json:"tunnel_ip,omitempty"`
	TunnelIPv6      string     `json:"tunnel_ipv6,omitempty"`
	TunnelMode      string     `json:"tunnel_mode,omitempty"`
	Routes          []string   `json:"routes,omitempty"`
	DNSServers      []string   `json:"dns_servers,omitempty"`
	DNSDomains      []string   `json:"dns_domains,omitempty"`
	Banners         []string   `json:"banners,omitempty"`
	ConnectedSince  *time.Time `json:"connected_since,omitempty"`
	RxBytes         uint64     `json:"rx_bytes"`
	TxBytes         uint64     `json:"tx_bytes"`
	AuthURL         string     `json:"auth_url,omitempty"`
	ChallengePrompt string     `json:"challenge_prompt,omitempty"`
	ChallengeEcho   bool       `json:"challenge_echo,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
	// KillSwitchActive is true while the tunnel is down and the kill switch
	// blocks the VPN routes.
	KillSwitchActive bool `json:"kill_switch_active,omitempty"`
}

// ConnectAuth supplies optional initial credentials on POST /v1/connect.
type ConnectAuth struct {
	Username      string `json:"username,omitempty"`
	Password      string `json:"password,omitempty"`
	KeyPassphrase string `json:"key_passphrase,omitempty"`
}

// ConnectOptions configures behavior for a POST /v1/connect request.
type ConnectOptions struct {
	SAMLPort   uint16   `json:"saml_port,omitempty"`
	TimeoutSec int      `json:"timeout_sec,omitempty"`
	Replace    bool     `json:"replace,omitempty"`
	DNSDomains []string `json:"dns_domains,omitempty"`
	NoDNS      bool     `json:"no_dns,omitempty"`
	// NoKillSwitch releases the VPN routes when the tunnel stops unexpectedly.
	// The default keeps them blocked until the next connection or disconnect.
	NoKillSwitch bool `json:"no_kill_switch,omitempty"`
}

// ConnectRequest is the JSON body for POST /v1/connect.
type ConnectRequest struct {
	Profile string         `json:"profile,omitempty"`
	Config  string         `json:"config,omitempty"`
	Auth    *ConnectAuth   `json:"auth,omitempty"`
	Options ConnectOptions `json:"options,omitempty"`
}

// ConnectResponse is returned with HTTP 202 Accepted by POST /v1/connect.
type ConnectResponse struct {
	SessionID string `json:"session_id"`
	Status    Status `json:"status"`
}

// AuthRequest is the JSON body for POST /v1/auth, supplying interactive
// credentials, MFA responses, key passphrases, or SAML responses.
type AuthRequest struct {
	SessionID     string `json:"session_id,omitempty"`
	Username      string `json:"username,omitempty"`
	Password      string `json:"password,omitempty"`
	KeyPassphrase string `json:"key_passphrase,omitempty"`
	SAMLResponse  string `json:"saml_response,omitempty"`
}

// Standard machine-readable error codes returned in APIError responses.
const (
	ErrCodeBadRequest       = "bad_request"
	ErrCodeForbidden        = "forbidden"
	ErrCodeUntrustedProfile = "untrusted_profile"
	ErrCodeNotFound         = "not_found"
	ErrCodeAlreadyConnected = "already_connected"
	ErrCodeConflict         = "conflict"
	ErrCodeMethodNotAllowed = "method_not_allowed"
	ErrCodePayloadTooLarge  = "payload_too_large"
	ErrCodeInternal         = "internal_error"
)

// APIError is the wire JSON error payload returned by the daemon on non-2xx
// responses.
type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Error implements the error interface.
func (e APIError) Error() string {
	if e.Code != "" && e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	if e.Message != "" {
		return e.Message
	}
	return e.Code
}

// As allows errors.As matching against both APIError and *APIError.
func (e APIError) As(target any) bool {
	switch t := target.(type) {
	case *APIError:
		*t = e
		return true
	case **APIError:
		cp := e
		*t = &cp
		return true
	}
	return false
}

// HTTPStatusError carries an HTTP status code along with a structured error
// code and human-readable message. Handlers can return HTTPStatusError (by
// value or pointer) to map domain errors cleanly onto HTTP responses (e.g.
// 409 Conflict, 400 Bad Request, 403 Forbidden, 404 Not Found).
type HTTPStatusError struct {
	StatusCode int
	Code       string
	Message    string
}

// Error implements the error interface.
func (e HTTPStatusError) Error() string {
	if e.Code != "" && e.Message != "" {
		return fmt.Sprintf("HTTP %d (%s): %s", e.StatusCode, e.Code, e.Message)
	}
	if e.Message != "" {
		return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Message)
	}
	if e.Code != "" {
		return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Code)
	}
	return fmt.Sprintf("HTTP %d", e.StatusCode)
}

// As allows callers to unwrap HTTPStatusError via errors.As as HTTPStatusError,
// *HTTPStatusError, APIError, or *APIError.
func (e HTTPStatusError) As(target any) bool {
	switch t := target.(type) {
	case *HTTPStatusError:
		*t = e
		return true
	case **HTTPStatusError:
		cp := e
		*t = &cp
		return true
	case *APIError:
		*t = APIError{Code: e.Code, Message: e.Message}
		return true
	case **APIError:
		*t = &APIError{Code: e.Code, Message: e.Message}
		return true
	}
	return false
}

// NewHTTPStatusError creates an HTTPStatusError with the given status, code, and message.
func NewHTTPStatusError(statusCode int, code, message string) *HTTPStatusError {
	return &HTTPStatusError{
		StatusCode: statusCode,
		Code:       code,
		Message:    message,
	}
}

// ErrBadRequest returns a 400 Bad Request HTTPStatusError.
func ErrBadRequest(code, message string) *HTTPStatusError {
	if code == "" {
		code = ErrCodeBadRequest
	}
	return NewHTTPStatusError(http.StatusBadRequest, code, message)
}

// ErrForbidden returns a 403 Forbidden HTTPStatusError.
func ErrForbidden(code, message string) *HTTPStatusError {
	if code == "" {
		code = ErrCodeForbidden
	}
	return NewHTTPStatusError(http.StatusForbidden, code, message)
}

// ErrNotFound returns a 404 Not Found HTTPStatusError.
func ErrNotFound(code, message string) *HTTPStatusError {
	if code == "" {
		code = ErrCodeNotFound
	}
	return NewHTTPStatusError(http.StatusNotFound, code, message)
}

// ErrConflict returns a 409 Conflict HTTPStatusError.
func ErrConflict(code, message string) *HTTPStatusError {
	if code == "" {
		code = ErrCodeConflict
	}
	return NewHTTPStatusError(http.StatusConflict, code, message)
}

// ErrAlreadyConnected returns a 409 Conflict HTTPStatusError with code "already_connected".
func ErrAlreadyConnected(message string) *HTTPStatusError {
	if message == "" {
		message = "a VPN session is already active; pass replace=true to replace it"
	}
	return NewHTTPStatusError(http.StatusConflict, ErrCodeAlreadyConnected, message)
}

// PeerCred holds kernel-verified credentials of a connected Unix socket peer.
type PeerCred struct {
	UID   int  `json:"uid"`
	GID   int  `json:"gid"`
	PID   int  `json:"pid"`
	Known bool `json:"known"`
}

// DefaultSocketPath returns the daemon Unix socket path, checking the
// AWS_VPN_CLI_SOCKET environment variable first and otherwise falling back to
// the platform-specific default.
func DefaultSocketPath() string {
	if p := os.Getenv(EnvSocketPath); p != "" {
		return p
	}
	if runtime.GOOS == "darwin" {
		return DefaultDarwinSocketPath
	}
	return DefaultLinuxSocketPath
}
