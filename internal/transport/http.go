package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	maxBearerBytes  = 4096
	maxHTTPHeaders  = 16 << 10
	maxSessionBytes = 256
	sseOverhead     = 8 << 10
)

// HTTP is a single-use, host-configured Streamable HTTP client transport.
type HTTP struct {
	Endpoint      string
	Bearer        string
	Lifetime      context.Context
	Limits        Limits
	Timeout       time.Duration
	MaxConcurrent int
	// OnFailure must terminate the session and be safe for concurrent calls.
	OnFailure func()

	mu   sync.Mutex
	used bool
}

// BearerFromEnvironment reads only the explicitly named host variable.
func BearerFromEnvironment(name string, environment []string) (string, error) {
	if name == "" {
		return "", nil
	}
	if !validEnvName(name) {
		return "", ErrInvalidConfig
	}
	var value string
	found := false
	for _, entry := range environment {
		key, item, ok := strings.Cut(entry, "=")
		if ok && (key == name || runtime.GOOS == "windows" && strings.EqualFold(key, name)) {
			if found {
				return "", ErrInvalidConfig
			}
			found, value = true, item
		}
	}
	if !found || !validBearer(value) {
		return "", ErrInvalidConfig
	}
	return value, nil
}

func validBearer(value string) bool {
	if len(value) == 0 || len(value) > maxBearerBytes || value[0] == '=' {
		return false
	}
	padding := false
	for _, c := range value {
		switch {
		case c == '=':
			padding = true
		case !padding && (c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
			c >= '0' && c <= '9' || strings.ContainsRune("-._~+/", c)):
		default:
			return false
		}
	}
	return true
}

func validEndpoint(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || strings.Contains(endpoint, "#") || u.Opaque != "" || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" ||
		(u.Scheme != "https" && u.Scheme != "http") {
		return false
	}
	if u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		return ip != nil && ip.IsLoopback()
	}
	return u.Hostname() != ""
}

func (t *HTTP) Connect(ctx context.Context) (mcp.Connection, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.used || t.Lifetime == nil || t.OnFailure == nil || !t.Limits.valid() || t.Timeout <= 0 || t.MaxConcurrent <= 0 || t.MaxConcurrent > 33 ||
		!validEndpoint(t.Endpoint) || (t.Bearer != "" && !validBearer(t.Bearer)) {
		return nil, ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := t.Lifetime.Err(); err != nil {
		return nil, err
	}
	t.used = true
	wire := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: t.Timeout}).DialContext,
		TLSHandshakeTimeout:    t.Timeout,
		MaxResponseHeaderBytes: maxHTTPHeaders,
		DisableCompression:     true,
		DisableKeepAlives:      true,
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	client := &http.Client{
		Transport: &httpBoundary{
			wire: wire, endpoint: t.Endpoint, bearer: t.Bearer, lifetime: t.Lifetime,
			limits: t.Limits, timeout: t.Timeout, semaphore: make(chan struct{}, t.MaxConcurrent),
			onFailure: t.OnFailure,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return (&mcp.StreamableClientTransport{
		Endpoint:             t.Endpoint,
		HTTPClient:           client,
		MaxRetries:           -1,
		DisableStandaloneSSE: true,
		MaxEventSize:         t.Limits.ReadBytes,
	}).Connect(ctx)
}

// httpBoundary validates every HTTP body before the SDK can decode it.
type httpBoundary struct {
	wire      *http.Transport
	endpoint  string
	bearer    string
	lifetime  context.Context
	limits    Limits
	timeout   time.Duration
	semaphore chan struct{}
	onFailure func()
}

func (b *httpBoundary) RoundTrip(req *http.Request) (_ *http.Response, resultErr error) {
	if req.URL.String() != b.endpoint || (req.Method != http.MethodPost && req.Method != http.MethodDelete) {
		return nil, ErrTransport
	}
	select {
	case b.semaphore <- struct{}{}:
		defer func() { <-b.semaphore }()
	default:
		return nil, ErrTransport
	}
	ctx, cancel := context.WithTimeout(req.Context(), b.timeout)
	defer cancel()
	defer func() {
		if resultErr != nil && ctx.Err() == nil && b.lifetime.Err() == nil && b.onFailure != nil {
			b.onFailure()
		}
	}()
	if req.Method != http.MethodDelete {
		stop := context.AfterFunc(b.lifetime, cancel)
		defer stop()
	}
	req = req.Clone(ctx)
	req.Header.Del("Authorization")
	if b.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+b.bearer)
	}
	var call *jsonrpc.Request
	if req.Method == http.MethodPost {
		if req.Body == nil {
			return nil, ErrTransport
		}
		body, err := readBounded(req.Body, b.limits.WriteBytes)
		closeErr := req.Body.Close()
		if err != nil || closeErr != nil {
			return nil, ErrTransport
		}
		msg, err := decodeFrame(body, b.limits.WriteDepth)
		if err != nil {
			return nil, ErrTransport
		}
		request, ok := msg.(*jsonrpc.Request)
		if !ok || !allowedHTTPMethod(request.Method) {
			return nil, ErrTransport
		}
		if request.IsCall() {
			call = request
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.GetBody = nil
		req.ContentLength = int64(len(body))
	}
	resp, err := b.wire.RoundTrip(req)
	if err != nil {
		return nil, ErrTransport
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 ||
		!validSessionHeader(resp.Header.Values("Mcp-Session-Id"), b.bearer) ||
		resp.Header.Get("Content-Encoding") != "" {
		return nil, ErrTransport
	}
	if call == nil {
		if req.Method == http.MethodPost && resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusNoContent {
			return nil, ErrTransport
		}
		resp.Body = io.NopCloser(bytes.NewReader(nil))
		resp.ContentLength = 0
		return resp, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, ErrTransport
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return nil, ErrTransport
	}
	var body []byte
	switch mediaType {
	case "application/json":
		body, err = readBounded(resp.Body, b.limits.ReadBytes)
	case "text/event-stream":
		body, err = readSSE(resp.Body, b.limits.ReadBytes)
	default:
		return nil, ErrTransport
	}
	if err != nil {
		return nil, ErrTransport
	}
	msg, err := decodeFrame(body, b.limits.ReadDepth)
	if err != nil || containsBearer(body, b.bearer) {
		return nil, ErrTransport
	}
	response, ok := msg.(*jsonrpc.Response)
	if !ok || response.ID != call.ID {
		return nil, ErrTransport
	}
	body, err = jsonrpc.EncodeMessage(response)
	if err != nil || len(body) > b.limits.ReadBytes {
		return nil, ErrTransport
	}
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Del("Content-Length")
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	return resp, nil
}

func allowedHTTPMethod(method string) bool {
	switch method {
	case "initialize", "notifications/initialized", "notifications/cancelled", "tools/list", "tools/call":
		return true
	default:
		return false
	}
}

func validSessionHeader(values []string, bearer string) bool {
	if len(values) > 1 {
		return false
	}
	if len(values) == 0 {
		return true
	}
	value := values[0]
	if value == "" || len(value) > maxSessionBytes || (bearer != "" && strings.Contains(value, bearer)) {
		return false
	}
	for _, c := range value {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func readBounded(r io.Reader, limit int) ([]byte, error) {
	if r == nil {
		return nil, ErrTransport
	}
	data, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, ErrTransport
	}
	return data, nil
}

func containsBearer(data []byte, bearer string) bool {
	if bearer == "" {
		return false
	}
	if bytes.Contains(data, []byte(bearer)) {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		token, err := dec.Token()
		if err != nil {
			return false
		}
		if text, ok := token.(string); ok {
			if strings.Contains(text, bearer) || containsEscapedBearer(text, bearer) {
				return true
			}
		}
	}
}

// ContainsBearer checks JSON and common embedded JSON escapes for a credential.
func ContainsBearer(data []byte, bearer string) bool {
	return containsBearer(data, bearer)
}

// Embedded documents may escape individual ASCII characters of the token.
func containsEscapedBearer(text, bearer string) bool {
	if !strings.Contains(text, `\`) {
		return false
	}
	var decoded strings.Builder
	decoded.Grow(len(text))
	for i := 0; i < len(text); {
		if text[i] != '\\' {
			decoded.WriteByte(text[i])
			i++
			continue
		}
		end := i
		for end < len(text) && text[end] == '\\' {
			end++
		}
		if end < len(text) && text[end] == '/' {
			decoded.WriteByte('/')
			i = end + 1
			continue
		}
		if end+5 <= len(text) && text[end] == 'u' {
			value := 0
			valid := true
			for _, c := range []byte(text[end+1 : end+5]) {
				value <<= 4
				switch {
				case c >= '0' && c <= '9':
					value += int(c - '0')
				case c >= 'a' && c <= 'f':
					value += int(c-'a') + 10
				case c >= 'A' && c <= 'F':
					value += int(c-'A') + 10
				default:
					valid = false
				}
			}
			if valid && value <= 0x7f {
				decoded.WriteByte(byte(value))
				i = end + 5
				continue
			}
		}
		decoded.WriteString(text[i:end])
		i = end
	}
	return strings.Contains(decoded.String(), bearer)
}

// readSSE accepts comments and empty priming events, then returns one message.
// The SDK receives only the validated JSON response, never an open SSE stream.
func readSSE(body io.Reader, limit int) ([]byte, error) {
	reader := bufio.NewReaderSize(io.LimitReader(body, int64(limit+sseOverhead)+1), 4096)
	var data []byte
	event := ""
	total := 0
	for {
		line, err := reader.ReadBytes('\n')
		total += len(line)
		if total > limit+sseOverhead {
			return nil, ErrTransport
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, ErrTransport
		}
		line = bytes.TrimSuffix(line, []byte{'\n'})
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if bytes.ContainsRune(line, '\r') {
			return nil, ErrTransport
		}
		if len(line) == 0 || errors.Is(err, io.EOF) {
			if len(line) != 0 {
				return nil, ErrTransport
			}
			if len(data) > 0 {
				if event != "" && event != "message" {
					return nil, ErrTransport
				}
				return data, nil
			}
			event = ""
			if errors.Is(err, io.EOF) {
				return nil, ErrTransport
			}
			continue
		}
		if line[0] == ':' {
			continue
		}
		key, value, _ := bytes.Cut(line, []byte{':'})
		value = bytes.TrimPrefix(value, []byte{' '})
		switch string(key) {
		case "data":
			if len(data) > 0 {
				data = append(data, '\n')
			}
			if len(data)+len(value) > limit {
				return nil, ErrTransport
			}
			data = append(data, value...)
		case "event":
			event = string(value)
		case "id", "retry":
		default:
			return nil, ErrTransport
		}
	}
}
