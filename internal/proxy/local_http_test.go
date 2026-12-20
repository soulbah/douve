package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/soulbah/douve/internal/policy"
)

const localTestBearer = "synthetic-local-token-0123456789abcdef"

type localAuthTransport struct{ base http.RoundTripper }

func (t localAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	copy := req.Clone(req.Context())
	copy.Header.Set("Authorization", "Bearer "+localTestBearer)
	return t.base.RoundTrip(copy)
}

func startLocalHTTPProxy(t *testing.T, options Options) (string, *lockedBuffer, chan error, context.CancelFunc) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	options.Listen = address
	options.ListenAuthEnv = "LOCAL_TOKEN"
	options.HostEnv = append(options.HostEnv, "LOCAL_TOKEN="+localTestBearer)
	options.Stdin = io.NopCloser(strings.NewReader(""))
	options.Stdout = &discardWriteCloser{}
	stderr := &lockedBuffer{}
	options.Stderr = stderr
	options.Version = "test"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, options) }()
	endpoint := "http://" + address + "/mcp"
	client := &http.Client{Timeout: 200 * time.Millisecond}
	deadline := time.Now().Add(10 * time.Second)
	for {
		response, err := client.Get(endpoint)
		if err == nil {
			_ = response.Body.Close()
			break
		}
		select {
		case runErr := <-done:
			cancel()
			t.Fatalf("local proxy stopped before listening: %v", runErr)
		default:
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("local proxy did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("local proxy did not stop")
		}
	})
	return endpoint, stderr, done, cancel
}

type discardWriteCloser struct{}

func (*discardWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (*discardWriteCloser) Close() error                { return nil }

func localRequest(t *testing.T, endpoint, method, body string, edit func(*http.Request)) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, endpoint, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+localTestBearer)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if edit != nil {
		edit(req)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	result, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(result)
}

func initializeLocalSession(t *testing.T, endpoint string) string {
	t.Helper()
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"synthetic","version":"0"}}}`
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(init))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+localTestBearer)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	response, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	sessionID := response.Header.Get("Mcp-Session-Id")
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || sessionID == "" {
		t.Fatal("synthetic session initialization failed")
	}
	return sessionID
}

func TestLocalHTTPStdioUpstreamPolicyAndBoundary(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	endpoint, stderr, done, _ := startLocalHTTPProxy(t, Options{
		Config:  loadProxyPolicy(t, 4, "5s"),
		Command: []string{executable, "-test.run=^TestProxyChild$", "--", "proxy-child"},
		HostEnv: []string{"PATH=/usr/bin:/bin"},
	})
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"synthetic","version":"0"}}}`
	for _, tt := range []struct {
		name string
		body string
		edit func(*http.Request)
	}{
		{"missing auth", init, func(r *http.Request) { r.Header.Del("Authorization") }},
		{"wrong auth", init, func(r *http.Request) { r.Header.Set("Authorization", "Bearer invalid") }},
		{"duplicate auth", init, func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+localTestBearer) }},
		{"host", init, func(r *http.Request) { r.Host = "attacker.invalid" }},
		{"origin", init, func(r *http.Request) { r.Header.Set("Origin", "http://attacker.invalid") }},
		{"multiple origins", init, func(r *http.Request) { r.Header.Add("Origin", "null"); r.Header.Add("Origin", "null") }},
		{"query", init, func(r *http.Request) { r.URL.RawQuery = "synthetic=private" }},
		{"duplicate keys", `{"jsonrpc":"2.0","method":"initialize","Method":"initialize"}`, nil},
		{"batch", `[{"jsonrpc":"2.0","method":"initialize"}]`, nil},
		{"oversized", strings.Repeat("x", 400<<10), nil},
		{"oversized chunked", strings.Repeat("x", 400<<10), func(r *http.Request) {
			r.ContentLength = -1
			r.TransferEncoding = []string{"chunked"}
		}},
		{"deep JSON", `{"jsonrpc":"2.0","method":"initialize","params":{"nested":` + strings.Repeat("[", 80) + `0` + strings.Repeat("]", 80) + `}}`, nil},
		{"compressed", init, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }},
		{"token in body", strings.Replace(init, "synthetic", localTestBearer, 1), nil},
		{"escaped token in body", strings.Replace(init, "synthetic", `\u0073`+localTestBearer[1:], 1), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			status, body := localRequest(t, endpoint, http.MethodPost, tt.body, tt.edit)
			if status < 400 || strings.Contains(body, localTestBearer) || strings.Contains(body, "attacker.invalid") {
				t.Fatal("unsafe request was not rejected generically")
			}
			if status, _ := localRequest(t, endpoint, http.MethodGet, "", func(r *http.Request) {
				r.Header.Set("Origin", strings.TrimSuffix(endpoint, "/mcp"))
			}); status != http.StatusMethodNotAllowed {
				t.Fatal("same-origin GET did not return the supported-method response")
			}
		})
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "synthetic", Version: "test"}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{}, MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: endpoint, HTTPClient: &http.Client{Transport: localAuthTransport{http.DefaultTransport}},
		MaxRetries: -1,
	}, nil)
	if err != nil {
		t.Fatalf("connect local client: %v", err)
	}
	catalog, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal("local tool discovery failed")
	}
	for _, tool := range catalog.Tools {
		if tool.Name == "blocked" {
			t.Fatal("policy-denied tool was advertised")
		}
	}
	echo := callProxyTool(t, session, "echo", map[string]any{"value": "SYNTHETIC_ALLOWED"})
	if echo.IsError || structuredString(t, echo, "value") != "SYNTHETIC_ALLOWED" {
		t.Fatal("local tool call failed")
	}
	if !callProxyTool(t, session, "blocked", map[string]any{}).IsError {
		t.Fatal("local HTTP bypassed policy")
	}
	assertPolicyDenied(t, callProxyTool(t, session, "echo", map[string]any{"value": "SYNTHETIC_REJECTED"}))
	assertPolicyDenied(t, callProxyTool(t, session, "echo", map[string]any{"value": "SYNTHETIC_ALLOWED", "source": "SYNTHETIC_PRIVATE_SOURCE"}))
	counter := callProxyTool(t, session, "counter", map[string]any{})
	if structuredString(t, counter, "echo_calls") != "1" {
		t.Fatal("local HTTP forwarded a policy-denied call")
	}
	protected := callProxyTool(t, session, "protected", map[string]any{})
	if protected.IsError || structuredString(t, protected, "password") != "[MASKED]" ||
		strings.Contains(encodedResult(t, protected), "SYNTHETIC_PASSWORD_MARKER") {
		t.Fatal("local HTTP bypassed sanitization")
	}
	for _, name := range []string{"fail", "invalid_output"} {
		result := callProxyTool(t, session, name, map[string]any{})
		if !result.IsError || strings.Contains(encodedResult(t, result), "SYNTHETIC_") {
			t.Fatal("local HTTP exposed an upstream error or invalid output")
		}
	}
	if _, err := session.ListResources(ctx, nil); err == nil {
		t.Fatal("unsupported channel was exposed")
	}
	if status, _ := localRequest(t, endpoint, http.MethodPost, init, nil); status < 400 {
		t.Fatal("second session was accepted")
	}
	if status, body := localRequest(t, endpoint, http.MethodDelete, "", func(r *http.Request) {
		r.Header.Set("Mcp-Session-Id", "wrong")
	}); status < 400 || strings.Contains(body, "wrong") {
		t.Fatal("wrong session was accepted or disclosed")
	}
	if err := session.Close(); err != nil {
		t.Fatal("session deletion failed")
	}
	select {
	case runErr := <-done:
		if runErr != nil {
			t.Fatal("proxy did not close cleanly")
		}
		// Leave a result for the cleanup function.
		done <- nil
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not stop after session deletion")
	}
	if strings.Contains(stderr.String(), localTestBearer) || strings.Contains(stderr.String(), endpoint) {
		t.Fatal("local credential or endpoint leaked to diagnostics")
	}
}

func TestLocalHTTPToHTTPUpstreamAndCancellation(t *testing.T) {
	var calls atomic.Int32
	var leaked atomic.Bool
	started := make(chan struct{}, 1)
	cancelled := make(chan struct{}, 1)
	release := make(chan struct{})
	server := mcp.NewServer(&mcp.Implementation{Name: "synthetic", Version: "test"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	server.AddTool(&mcp.Tool{Name: "wait", InputSchema: map[string]any{"type": "object"}}, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		calls.Add(1)
		started <- struct{}{}
		select {
		case <-ctx.Done():
			cancelled <- struct{}{}
			return nil, ctx.Err()
		case <-release:
			return nil, nil
		}
	})
	sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{JSONResponse: true})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer synthetic-upstream-token" ||
			strings.Contains(fmt.Sprint(r.Header), localTestBearer) {
			leaked.Store(true)
		}
		if r.Body != nil {
			body, _ := io.ReadAll(r.Body)
			if bytes.Contains(body, []byte(localTestBearer)) {
				leaked.Store(true)
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		sdk.ServeHTTP(w, r)
	}))
	defer upstream.Close()
	defer close(release)
	cfg, err := policy.Load(strings.NewReader("version: 1\ntools: {allow: [wait]}\nlimits: {call_timeout: 2s}\n"))
	if err != nil {
		t.Fatal(err)
	}
	endpoint, _, done, stopProxy := startLocalHTTPProxy(t, Options{
		Config: cfg,
		URL:    upstream.URL, AuthEnv: "UPSTREAM_TOKEN",
		HostEnv: []string{"UPSTREAM_TOKEN=synthetic-upstream-token"},
	})
	client := mcp.NewClient(&mcp.Implementation{Name: "synthetic", Version: "test"}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{}, MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: endpoint, HTTPClient: &http.Client{Transport: localAuthTransport{http.DefaultTransport}},
		MaxRetries: -1, DisableStandaloneSSE: true,
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatalf("connect local client: %v", err)
	}
	defer session.Close()
	callCtx, cancel := context.WithCancel(ctx)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		_, _ = session.CallTool(callCtx, &mcp.CallToolParams{Name: "wait", Arguments: map[string]any{}})
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("upstream call did not start")
	}
	cancel()
	select {
	case <-cancelled:
	case <-ctx.Done():
		t.Fatal("cancellation did not reach upstream")
	}
	<-finished
	timeoutResult := callProxyTool(t, session, "wait", map[string]any{})
	if !timeoutResult.IsError {
		t.Fatal("call deadline did not produce a safe error")
	}
	select {
	case <-cancelled:
	case <-ctx.Done():
		t.Fatal("deadline did not cancel the upstream call")
	}
	if calls.Load() != 2 || leaked.Load() {
		t.Fatal("local credential reached upstream")
	}
	<-started
	closeFinished := make(chan struct{})
	go func() {
		defer close(closeFinished)
		_, _ = session.CallTool(ctx, &mcp.CallToolParams{Name: "wait", Arguments: map[string]any{}})
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("shutdown test call did not start")
	}
	stopProxy()
	select {
	case runErr := <-done:
		if runErr != nil {
			t.Fatalf("proxy shutdown failed: %v", runErr)
		}
		done <- nil
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not stop with an active call")
	}
	select {
	case <-closeFinished:
	case <-time.After(5 * time.Second):
		t.Fatal("downstream call did not stop with the proxy")
	}
}

func TestLocalHTTPWithHTTPUpstreamAndPrivacy(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	var leaked atomic.Bool
	upstream, calls := syntheticHTTPServer(t, true, func(_ http.ResponseWriter, r *http.Request, _ string, _ json.RawMessage) bool {
		if strings.Contains(fmt.Sprint(r.Header), localTestBearer) || strings.Contains(fmt.Sprint(r.Header), key) {
			leaked.Store(true)
		}
		return false
	})
	config, err := policy.Load(strings.NewReader(`version: 1
tools: {allow: [business]}
privacy:
  allow_fields: [customer_id, email, status]
  mask_fields: [email]
  pseudonym_fields: [customer_id]
`))
	if err != nil {
		t.Fatal(err)
	}
	options := httpOptions(upstream.URL, config)
	options.HostEnv = append(options.HostEnv, "DOUVE_PSEUDONYM_KEY="+key)
	endpoint, stderr, _, _ := startLocalHTTPProxy(t, options)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "synthetic", Version: "test"}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{}, MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: endpoint, HTTPClient: &http.Client{Transport: localAuthTransport{http.DefaultTransport}},
		MaxRetries: -1, DisableStandaloneSSE: true,
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatal("local HTTP initialization failed")
	}
	defer session.Close()
	result := callProxyTool(t, session, "business", map[string]any{})
	body := encodedResult(t, result)
	if result.IsError || !strings.HasPrefix(structuredString(t, result, "customer_id"), "pseudonym:") ||
		structuredString(t, result, "email") != "[REDACTED]" || calls.Load() != 1 || leaked.Load() {
		t.Fatal("local HTTP did not preserve upstream privacy protections")
	}
	for _, private := range []string{"synthetic-customer-789", "person@example.test", "synthetic-hidden-value", key, localTestBearer, syntheticBearer} {
		if strings.Contains(body, private) || strings.Contains(stderr.String(), private) {
			t.Fatal("local HTTP exposed protected data or credentials")
		}
	}
}

func TestLocalHTTPRejectsCredentialInActiveSession(t *testing.T) {
	var calls atomic.Int32
	server := mcp.NewServer(&mcp.Implementation{Name: "synthetic", Version: "test"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	server.AddTool(&mcp.Tool{Name: "echo", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		calls.Add(1)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	})
	sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{JSONResponse: true})
	upstream := httptest.NewServer(sdk)
	defer upstream.Close()
	endpoint, _, done, _ := startLocalHTTPProxy(t, Options{URL: upstream.URL})
	sessionID := initializeLocalSession(t, endpoint)
	for _, value := range []string{localTestBearer, `\u0073` + localTestBearer[1:]} {
		body := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"value":"` + value + `"}}}`
		status, responseBody := localRequest(t, endpoint, http.MethodPost, body, func(r *http.Request) {
			r.Header.Set("Mcp-Session-Id", sessionID)
		})
		if status < 400 || strings.Contains(responseBody, localTestBearer) {
			t.Fatal("credential was not rejected before forwarding")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("credential-bearing call reached upstream")
	}
	if status, _ := localRequest(t, endpoint, http.MethodDelete, "", func(r *http.Request) {
		r.Header.Set("Mcp-Session-Id", sessionID)
	}); status != http.StatusNoContent {
		t.Fatal("valid session deletion failed")
	}
	select {
	case runErr := <-done:
		if runErr != nil {
			t.Fatalf("session deletion did not close the proxy cleanly: %v", runErr)
		}
		done <- nil
	case <-time.After(5 * time.Second):
		t.Fatal("session deletion did not stop the proxy")
	}
}

func TestLocalHTTPUnsupportedNotificationClosesSession(t *testing.T) {
	server := mcp.NewServer(&mcp.Implementation{Name: "synthetic", Version: "test"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	upstream := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{JSONResponse: true}))
	defer upstream.Close()
	endpoint, _, done, _ := startLocalHTTPProxy(t, Options{URL: upstream.URL})
	id := initializeLocalSession(t, endpoint)
	status, body := localRequest(t, endpoint, http.MethodPost,
		`{"jsonrpc":"2.0","method":"notifications/synthetic-private"}`,
		func(r *http.Request) { r.Header.Set("Mcp-Session-Id", id) })
	if status < 400 || strings.Contains(body, "synthetic-private") {
		t.Fatal("unsupported notification was not rejected safely")
	}
	select {
	case runErr := <-done:
		if runErr != ErrDownstream {
			t.Fatalf("unsupported notification did not fail the session: %v", runErr)
		}
		done <- runErr
	case <-time.After(5 * time.Second):
		t.Fatal("unsupported notification did not close the session")
	}
}

func TestLocalHTTPInvalidInitializationClosesProxy(t *testing.T) {
	server := mcp.NewServer(&mcp.Implementation{Name: "synthetic", Version: "test"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	upstream := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{JSONResponse: true}))
	defer upstream.Close()
	endpoint, _, done, _ := startLocalHTTPProxy(t, Options{URL: upstream.URL})
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"synthetic","version":"0"}}}`
	status, _ := localRequest(t, endpoint, http.MethodPost, body, func(r *http.Request) {
		r.Header.Set("Content-Type", "text/plain")
	})
	if status < 400 {
		t.Fatal("invalid initialization was accepted")
	}
	select {
	case runErr := <-done:
		if runErr != ErrDownstream {
			t.Fatalf("invalid initialization did not fail the session: %v", runErr)
		}
		done <- runErr
	case <-time.After(5 * time.Second):
		t.Fatal("invalid initialization did not close the proxy")
	}
}

func TestLocalHTTPRejectsCredentialReuseBeforeUpstream(t *testing.T) {
	for _, tt := range []struct {
		name    string
		options Options
	}{
		{"environment", Options{Command: []string{"unused"}, HostEnv: []string{"LOCAL_TOKEN=" + localTestBearer, "OTHER=" + localTestBearer}, Config: loadLocalEnvPolicy(t)}},
		{"command", Options{Command: []string{"unused", localTestBearer}, HostEnv: []string{"LOCAL_TOKEN=" + localTestBearer}}},
		{"http credential", Options{URL: "http://127.0.0.1:1/mcp", AuthEnv: "LOCAL_TOKEN", HostEnv: []string{"LOCAL_TOKEN=" + localTestBearer}}},
		{"duplicate value", Options{URL: "http://127.0.0.1:1/mcp", AuthEnv: "OTHER", HostEnv: []string{"LOCAL_TOKEN=" + localTestBearer, "OTHER=" + localTestBearer}}},
		{"encoded URL", Options{URL: "http://127.0.0.1:1/%73" + localTestBearer[1:], HostEnv: []string{"LOCAL_TOKEN=" + localTestBearer}}},
		{"pseudonym key", Options{Command: []string{"unused"}, HostEnv: []string{"LOCAL_TOKEN=" + localTestBearer, "DOUVE_PSEUDONYM_KEY=" + localTestBearer}}},
		{"short token", Options{Command: []string{"unused"}, HostEnv: []string{"LOCAL_TOKEN=short"}}},
		{"non-loopback", Options{Command: []string{"unused"}, HostEnv: []string{"LOCAL_TOKEN=" + localTestBearer}, Listen: "0.0.0.0:1234"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.options.ListenAuthEnv = "LOCAL_TOKEN"
			if tt.options.Listen == "" {
				tt.options.Listen = "127.0.0.1:1234"
			}
			tt.options.Stdin = io.NopCloser(strings.NewReader(""))
			tt.options.Stdout = &discardWriteCloser{}
			tt.options.Stderr = io.Discard
			if err := Run(context.Background(), tt.options); err != ErrConfig {
				t.Fatalf("credential or address was accepted: %v", err)
			}
		})
	}
}

func loadLocalEnvPolicy(t *testing.T) *policy.Config {
	t.Helper()
	cfg, err := policy.Load(strings.NewReader("version: 1\nupstream: {pass_env: [OTHER]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
