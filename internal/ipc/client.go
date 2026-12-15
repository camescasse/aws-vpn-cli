package ipc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

// ErrDaemonNotRunning is returned (wrapped) when the daemon's Unix domain
// socket does not exist or refuses connections.
var ErrDaemonNotRunning = errors.New("aws-vpn-cli daemon is not running")

const (
	unixBaseURL       = "http://unix"
	defaultRPCTimeout = 30 * time.Second
	maxErrorBodyBytes = 64 << 10
	maxEventLineBytes = 1 << 20
)

// EventFormat selects the wire framing for WatchEvents.
type EventFormat string

const (
	FormatNDJSON EventFormat = "ndjson"
	FormatSSE    EventFormat = "sse"
)

// WatchOptions configures Client.WatchEvents.
type WatchOptions struct {
	// Format selects NDJSON (default when empty) or SSE ("sse").
	Format EventFormat
	// StatsInterval sets ?stats_interval=. Zero omits the parameter (using the
	// server default of 2s). Negative values (or DisableStats=true) send "0"
	// to disable periodic byte-counter ticks.
	StatsInterval time.Duration
	// DisableStats sends ?stats_interval=0 to suppress periodic byte ticks.
	DisableStats bool
}

// Client talks HTTP/1.1 over a Unix domain socket to the aws-vpn-cli daemon.
type Client struct {
	socketPath   string
	transport    *http.Transport
	rpcClient    *http.Client
	streamClient *http.Client
}

// NewClient creates an IPC client bound to socketPath. If socketPath is empty,
// DefaultSocketPath() is used.
func NewClient(socketPath string) *Client {
	if socketPath == "" {
		socketPath = DefaultSocketPath()
	}

	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
		DisableCompression: true,
		ForceAttemptHTTP2:  false,
	}

	return &Client{
		socketPath: socketPath,
		transport:  transport,
		rpcClient: &http.Client{
			Transport: transport,
			Timeout:   defaultRPCTimeout,
		},
		streamClient: &http.Client{
			Transport: transport,
			Timeout:   0, // No overall timeout on long-lived streaming requests.
		},
	}
}

// SocketPath returns the Unix socket path configured for this client.
func (c *Client) SocketPath() string {
	return c.socketPath
}

// CloseIdleConnections closes any idle keep-alive Unix socket connections.
func (c *Client) CloseIdleConnections() {
	c.transport.CloseIdleConnections()
}

// Health calls GET /v1/health.
func (c *Client) Health(ctx context.Context) (HealthResponse, error) {
	var resp HealthResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/health", nil, &resp); err != nil {
		return HealthResponse{}, err
	}
	return resp, nil
}

// Status calls GET /v1/status.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var resp Status
	if err := c.doJSON(ctx, http.MethodGet, "/v1/status", nil, &resp); err != nil {
		return Status{}, err
	}
	return resp, nil
}

// Connect calls POST /v1/connect (expecting 202 Accepted).
func (c *Client) Connect(ctx context.Context, req ConnectRequest) (ConnectResponse, error) {
	var resp ConnectResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/connect", req, &resp); err != nil {
		return ConnectResponse{}, err
	}
	return resp, nil
}

// SubmitAuth calls POST /v1/auth.
func (c *Client) SubmitAuth(ctx context.Context, req AuthRequest) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/auth", req, nil)
}

// Disconnect calls POST /v1/disconnect.
func (c *Client) Disconnect(ctx context.Context) (Status, error) {
	var resp Status
	if err := c.doJSON(ctx, http.MethodPost, "/v1/disconnect", nil, &resp); err != nil {
		return Status{}, err
	}
	return resp, nil
}

// WatchEvents streams Status updates from GET /v1/events in NDJSON or SSE
// format until ctx is cancelled, the server closes the stream, or fn returns a
// non-nil error.
func (c *Client) WatchEvents(ctx context.Context, opts WatchOptions, fn func(Status) error) error {
	if fn == nil {
		return errors.New("ipc: WatchEvents callback must not be nil")
	}

	format := opts.Format
	if format == "" {
		format = FormatNDJSON
	}

	query := url.Values{}
	query.Set("format", string(format))
	if opts.DisableStats || opts.StatsInterval < 0 {
		query.Set("stats_interval", "0")
	} else if opts.StatsInterval > 0 {
		query.Set("stats_interval", opts.StatsInterval.String())
	}

	endpoint := unixBaseURL + "/v1/events?" + query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	if format == FormatSSE {
		req.Header.Set("Accept", "text/event-stream")
	} else {
		req.Header.Set("Accept", "application/x-ndjson")
	}

	resp, err := c.streamClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return c.wrapTransportError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return parseErrorResponse(resp)
	}

	useSSE := format == FormatSSE
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		if mediaType, _, parseErr := mime.ParseMediaType(ct); parseErr == nil {
			switch mediaType {
			case "text/event-stream":
				useSSE = true
			case "application/x-ndjson":
				useSSE = false
			}
		}
	}

	if useSSE {
		return readSSEStream(ctx, resp.Body, fn)
	}
	return readNDJSONStream(ctx, resp.Body, fn)
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, respOut any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("ipc: marshal %s %s request: %w", method, path, err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, unixBaseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.rpcClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return c.wrapTransportError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseErrorResponse(resp)
	}

	if respOut == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
		return nil
	}

	if err := json.NewDecoder(resp.Body).Decode(respOut); err != nil {
		return fmt.Errorf("ipc: decode %s %s response: %w", method, path, err)
	}
	return nil
}

func (c *Client) wrapTransportError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("%w (%s): %w", ErrDaemonNotRunning, c.socketPath, err)
	}
	return err
}

func parseErrorResponse(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	var apiErr APIError
	if err := json.Unmarshal(body, &apiErr); err == nil && (apiErr.Code != "" || apiErr.Message != "") {
		return &HTTPStatusError{
			StatusCode: resp.StatusCode,
			Code:       apiErr.Code,
			Message:    apiErr.Message,
		}
	}
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		msg = http.StatusText(resp.StatusCode)
	}
	return &HTTPStatusError{
		StatusCode: resp.StatusCode,
		Code:       defaultCodeForStatus(resp.StatusCode),
		Message:    msg,
	}
}

func readNDJSONStream(ctx context.Context, r io.Reader, fn func(Status) error) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), maxEventLineBytes)

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var st Status
		if err := json.Unmarshal(line, &st); err != nil {
			return fmt.Errorf("ipc: decode ndjson status event: %w", err)
		}
		if err := fn(st); err != nil {
			return err
		}
	}

	if err := scanner.Err(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return nil
}

func readSSEStream(ctx context.Context, r io.Reader, fn func(Status) error) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), maxEventLineBytes)

	var (
		eventType string
		dataLines []string
	)

	dispatch := func() error {
		if len(dataLines) == 0 {
			eventType = ""
			return nil
		}
		evType := eventType
		payload := strings.Join(dataLines, "\n")
		eventType = ""
		dataLines = dataLines[:0]

		if evType != "" && evType != "status" && evType != "message" {
			return nil
		}
		var st Status
		if err := json.Unmarshal([]byte(payload), &st); err != nil {
			return fmt.Errorf("ipc: decode sse status event: %w", err)
		}
		return fn(st)
	}

	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			if err := dispatch(); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			// SSE comment / keepalive.
			continue
		}
		field, value, found := strings.Cut(line, ":")
		if found && strings.HasPrefix(value, " ") {
			value = value[1:]
		}
		switch field {
		case "event":
			eventType = value
		case "data":
			dataLines = append(dataLines, value)
		case "id", "retry":
			// Sequence number is carried inside the Status payload.
		}
	}

	if err := scanner.Err(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return nil
}
