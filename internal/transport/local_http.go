package transport

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const localHTTPIdle = 15 * time.Minute

// LocalHTTPOptions describes one authenticated, single-session listener.
type LocalHTTPOptions struct {
	Address       string
	Bearer        string
	SessionID     string
	Server        *mcp.Server
	Limits        Limits
	Timeout       time.Duration
	MaxConcurrent int
	OnClose       func()
}

// ValidListenAddress accepts only a numeric loopback address and a fixed port.
func ValidListenAddress(address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	n, err := strconv.Atoi(port)
	return ip != nil && ip.IsLoopback() && err == nil && n > 0 && n <= 65535 && strconv.Itoa(n) == port
}

// ServeLocalHTTP owns the listener and closes the SDK session on exit.
func ServeLocalHTTP(ctx context.Context, options LocalHTTPOptions) error {
	if ctx == nil || !ValidListenAddress(options.Address) || !validBearer(options.Bearer) ||
		len(options.Bearer) < 32 || options.SessionID == "" || options.Server == nil ||
		!options.Limits.valid() || options.Timeout <= 0 ||
		options.MaxConcurrent <= 0 || options.MaxConcurrent > 32 || options.OnClose == nil {
		return ErrInvalidConfig
	}
	listener, err := net.Listen("tcp", options.Address)
	if err != nil {
		return ErrTransport
	}
	listener = &limitedListener{Listener: listener, slots: make(chan struct{}, options.MaxConcurrent+4)}
	b := &localHTTPBoundary{
		options: options, done: make(chan struct{}), slots: make(chan struct{}, options.MaxConcurrent+2),
		sdk: mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return options.Server }, &mcp.StreamableHTTPOptions{
			JSONResponse: true, MaxRequestBodyBytes: int64(options.Limits.ReadBytes),
		}),
	}
	b.timer = time.AfterFunc(localHTTPIdle, b.stop)
	server := &http.Server{
		Handler: b, ReadHeaderTimeout: min(options.Timeout, 10*time.Second),
		ReadTimeout: options.Timeout, WriteTimeout: options.Timeout + 2*time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: maxHTTPHeaders,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	select {
	case <-ctx.Done():
	case <-b.done:
	case err = <-served:
	}
	b.stop()
	options.OnClose()
	_ = server.Close()
	b.sdkMu.Lock()
	b.mu.Lock()
	started := b.started
	b.mu.Unlock()
	if started {
		req, _ := http.NewRequest(http.MethodDelete, "http://127.0.0.1/mcp", nil)
		req.Header.Set("Mcp-Session-Id", options.SessionID)
		b.sdk.ServeHTTP(&boundedResponse{header: make(http.Header), max: options.Limits.WriteBytes}, req)
	}
	b.sdkMu.Unlock()
	if b.failed.Load() || err != nil && !errors.Is(err, http.ErrServerClosed) {
		return ErrTransport
	}
	return nil
}

type localHTTPBoundary struct {
	options LocalHTTPOptions
	sdk     *mcp.StreamableHTTPHandler
	sdkMu   sync.RWMutex
	mu      sync.Mutex
	started bool
	done    chan struct{}
	once    sync.Once
	failed  atomic.Bool
	timer   *time.Timer
	slots   chan struct{}
}

func (b *localHTTPBoundary) fail() {
	b.failed.Store(true)
	b.stop()
}

func (b *localHTTPBoundary) stop() {
	b.once.Do(func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.timer.Stop()
		close(b.done)
	})
}

func (b *localHTTPBoundary) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	select {
	case b.slots <- struct{}{}:
		defer func() { <-b.slots }()
	default:
		http.Error(w, "request rejected", http.StatusServiceUnavailable)
		return
	}
	if !b.authorized(r) {
		http.Error(w, "request rejected", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodGet {
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "request rejected", http.StatusMethodNotAllowed)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "request rejected", http.StatusMethodNotAllowed)
		return
	}
	if len(r.Header.Values("Mcp-Session-Id")) > 1 {
		http.Error(w, "request rejected", http.StatusBadRequest)
		return
	}
	session := r.Header.Get("Mcp-Session-Id")
	if r.Method == http.MethodDelete {
		b.mu.Lock()
		valid := b.started && session == b.options.SessionID
		b.mu.Unlock()
		if !valid {
			http.Error(w, "request rejected", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		_ = http.NewResponseController(w).Flush()
		b.stop()
		return
	}
	if r.Header.Get("Content-Encoding") != "" || r.ContentLength > int64(b.options.Limits.ReadBytes) {
		http.Error(w, "request rejected", http.StatusBadRequest)
		return
	}
	body, err := readBounded(r.Body, b.options.Limits.ReadBytes)
	if err != nil {
		http.Error(w, "request rejected", http.StatusBadRequest)
		return
	}
	message, err := decodeFrame(body, b.options.Limits.ReadDepth)
	request, ok := message.(*jsonrpc.Request)
	if err != nil || !ok || containsBearer(body, b.options.Bearer) {
		http.Error(w, "request rejected", http.StatusBadRequest)
		return
	}
	b.mu.Lock()
	select {
	case <-b.done:
		b.mu.Unlock()
		http.Error(w, "request rejected", http.StatusServiceUnavailable)
		return
	default:
	}
	initializing := !b.started && session == "" && request.Method == "initialize" && request.IsCall()
	valid := initializing || b.started && session == b.options.SessionID && request.Method != "initialize"
	if initializing {
		b.started = true
	}
	if valid {
		b.timer.Reset(localHTTPIdle)
	}
	b.mu.Unlock()
	if !valid {
		http.Error(w, "request rejected", http.StatusNotFound)
		return
	}
	if initializing {
		defer func() {
			if err != nil {
				_ = http.NewResponseController(w).Flush()
				b.fail()
			}
		}()
	}
	if !request.IsCall() && request.Method != "notifications/initialized" && request.Method != "notifications/cancelled" {
		http.Error(w, "request rejected", http.StatusBadRequest)
		_ = http.NewResponseController(w).Flush()
		b.fail()
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), b.options.Timeout+time.Second)
	defer cancel()
	clean := r.Clone(ctx)
	clean.Header = make(http.Header)
	for _, name := range []string{"Accept", "Content-Type", "Mcp-Session-Id", "Mcp-Protocol-Version"} {
		for _, value := range r.Header.Values(name) {
			clean.Header.Add(name, value)
		}
	}
	clean.Body = io.NopCloser(bytes.NewReader(body))
	clean.ContentLength = int64(len(body))
	response := &boundedResponse{header: make(http.Header), max: b.options.Limits.WriteBytes}
	b.sdkMu.RLock()
	select {
	case <-b.done:
		b.sdkMu.RUnlock()
		err = ErrTransport
		http.Error(w, "request rejected", http.StatusServiceUnavailable)
		return
	default:
	}
	b.sdk.ServeHTTP(response, clean)
	b.sdkMu.RUnlock()

	if response.overflow || response.status < 200 || response.status >= 300 {
		err = ErrTransport
		http.Error(w, "request rejected", http.StatusBadRequest)
		return
	}
	if !request.IsCall() {
		if response.status != http.StatusAccepted || response.body.Len() != 0 {
			err = ErrTransport
			http.Error(w, "request rejected", http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if response.status != http.StatusOK {
		err = ErrTransport
		http.Error(w, "request rejected", http.StatusBadGateway)
		return
	}
	msg, decodeErr := decodeFrame(response.body.Bytes(), b.options.Limits.WriteDepth)
	reply, ok := msg.(*jsonrpc.Response)
	if decodeErr != nil || !ok || reply.ID != request.ID || containsBearer(response.body.Bytes(), b.options.Bearer) {
		err = ErrTransport
		http.Error(w, "request rejected", http.StatusBadGateway)
		return
	}
	encoded, encodeErr := jsonrpc.EncodeMessage(reply)
	if encodeErr != nil || len(encoded) > b.options.Limits.WriteBytes {
		err = ErrTransport
		http.Error(w, "request rejected", http.StatusBadGateway)
		return
	}
	if initializing {
		if response.header.Get("Mcp-Session-Id") != b.options.SessionID || reply.Error != nil {
			err = ErrTransport
			http.Error(w, "request rejected", http.StatusBadGateway)
			return
		}
		w.Header().Set("Mcp-Session-Id", b.options.SessionID)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if _, writeErr := w.Write(encoded); writeErr != nil {
		err = ErrTransport
		return
	}
	if initializing && http.NewResponseController(w).Flush() != nil {
		err = ErrTransport
	}
}

func (b *localHTTPBoundary) authorized(r *http.Request) bool {
	if r.URL.Path != "/mcp" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		!sameLocalAddress(r.Host, b.options.Address) {
		return false
	}
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || net.ParseIP(remote) == nil || !net.ParseIP(remote).IsLoopback() {
		return false
	}
	origin := r.Header.Values("Origin")
	if len(origin) > 1 {
		return false
	}
	if len(origin) == 1 {
		u, err := url.Parse(origin[0])
		if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" ||
			u.ForceQuery || strings.Contains(origin[0], "#") || !sameLocalAddress(u.Host, b.options.Address) {
			return false
		}
	}
	auth := r.Header.Values("Authorization")
	expected := "Bearer " + b.options.Bearer
	return len(auth) == 1 && subtle.ConstantTimeCompare([]byte(auth[0]), []byte(expected)) == 1
}

func sameLocalAddress(actual, expected string) bool {
	host, port, err := net.SplitHostPort(actual)
	expectedHost, expectedPort, expectedErr := net.SplitHostPort(expected)
	ip, expectedIP := net.ParseIP(host), net.ParseIP(expectedHost)
	return err == nil && expectedErr == nil && ip != nil && expectedIP != nil &&
		ip.Equal(expectedIP) && port == expectedPort
}

type boundedResponse struct {
	header   http.Header
	body     bytes.Buffer
	status   int
	max      int
	overflow bool
}

func (r *boundedResponse) Header() http.Header { return r.header }
func (r *boundedResponse) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}
func (r *boundedResponse) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	if len(p) > r.max-r.body.Len() {
		r.overflow = true
		return 0, ErrFrameTooLarge
	}
	return r.body.Write(p)
}

type limitedListener struct {
	net.Listener
	slots chan struct{}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConn{Conn: conn, slots: l.slots}, nil
		default:
			_ = conn.Close()
		}
	}
}

type limitedConn struct {
	net.Conn
	slots chan struct{}
	once  sync.Once
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { <-c.slots })
	return err
}
