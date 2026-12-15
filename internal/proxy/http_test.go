package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/soulbah/douve/internal/policy"
)

const syntheticBearer = "synthetic-bearer-8347"

func syntheticHTTPServer(t *testing.T, jsonResponse bool, intercept func(http.ResponseWriter, *http.Request, string, json.RawMessage) bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	server := mcp.NewServer(&mcp.Implementation{Name: "synthetic-upstream", Version: "test"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
		PageSize:     1,
	})
	mcp.AddTool(server, &mcp.Tool{Name: "echo"}, func(_ context.Context, _ *mcp.CallToolRequest, input proxyEchoInput) (*mcp.CallToolResult, proxyEchoOutput, error) {
		return nil, proxyEchoOutput{Value: input.Value}, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "protected"}, func(context.Context, *mcp.CallToolRequest, proxyEmptyInput) (*mcp.CallToolResult, proxyProtectedOutput, error) {
		return nil, proxyProtectedOutput{Password: "synthetic-password", Status: "ok"}, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "blocked"}, func(context.Context, *mcp.CallToolRequest, proxyEmptyInput) (*mcp.CallToolResult, proxyValueOutput, error) {
		return nil, proxyValueOutput{Value: "unexpected"}, nil
	})
	server.AddTool(&mcp.Tool{Name: "business_error", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{
			&mcp.TextContent{Text: "status=failed password=synthetic-http-error-secret code=E42"},
		}}, nil
	})
	server.AddTool(&mcp.Tool{Name: "business", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		data := map[string]any{
			"customer_id": "synthetic-customer-789",
			"email":       "person@example.test",
			"status":      "ready",
			"hidden":      "synthetic-hidden-value",
		}
		text, err := json.Marshal(data)
		if err != nil {
			return nil, err
		}
		return &mcp.CallToolResult{
			Content:           []mcp.Content{&mcp.TextContent{Text: string(text)}},
			StructuredContent: data,
		}, nil
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{
		JSONResponse: jsonResponse,
	})
	calls := &atomic.Int32{}
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+syntheticBearer || r.Header.Get("Cookie") != "" || r.Header.Get("Proxy-Authorization") != "" {
			http.Error(w, "unexpected authentication", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet {
			t.Error("unexpected standalone or resumed SSE request")
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
			return
		}
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
			if err != nil {
				t.Error("failed to read synthetic request")
				return
			}
			_ = r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(body))
			var envelope struct {
				Method string          `json:"method"`
				ID     json.RawMessage `json:"id"`
			}
			if json.Unmarshal(body, &envelope) != nil {
				t.Error("invalid synthetic request")
				return
			}
			if envelope.Method == "tools/call" {
				calls.Add(1)
			}
			if intercept != nil && intercept(w, r, envelope.Method, envelope.ID) {
				return
			}
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(httpServer.Close)
	return httpServer, calls
}

func httpOptions(url string, config *policy.Config) Options {
	return Options{
		Config: config, URL: url, AuthEnv: "SYNTHETIC_HTTP_TOKEN",
		HostEnv: []string{"SYNTHETIC_HTTP_TOKEN=" + syntheticBearer},
	}
}

func TestHTTPProxyJSONAndSSE(t *testing.T) {
	for _, jsonResponse := range []bool{true, false} {
		t.Run(fmt.Sprint("json=", jsonResponse), func(t *testing.T) {
			server, calls := syntheticHTTPServer(t, jsonResponse, nil)
			config, err := policy.Load(strings.NewReader(`version: 1
tools:
  allow: [echo, protected]
  constraints:
    echo:
      type: object
      properties:
        value: {type: string, const: allowed}
      required: [value]
      additionalProperties: false
`))
			if err != nil {
				t.Fatal(err)
			}
			session, stderr, closeProxy := startProxyWithOptions(t, httpOptions(server.URL, config))
			defer closeProxy()
			info := session.InitializeResult()
			if info.ServerInfo.Name != "douve" || info.Capabilities.Resources != nil || info.Capabilities.Prompts != nil {
				t.Fatal("upstream identity or unsupported capabilities exposed")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			catalog, err := session.ListTools(ctx, nil)
			if err != nil || len(catalog.Tools) != 2 {
				t.Fatalf("unexpected filtered catalog: %v", err)
			}
			if _, err := session.ListResources(ctx, nil); err == nil {
				t.Fatal("resources unexpectedly allowed")
			}
			echo := callProxyTool(t, session, "echo", map[string]any{"value": "allowed"})
			if echo.IsError || structuredString(t, echo, "value") != "allowed" {
				t.Fatal("valid HTTP tool call failed")
			}
			protected := callProxyTool(t, session, "protected", map[string]any{})
			if protected.IsError || structuredString(t, protected, "password") != "[REDACTED]" ||
				strings.Contains(encodedResult(t, protected), "synthetic-password") {
				t.Fatal("HTTP result was not sanitized")
			}
			if !callProxyTool(t, session, "echo", map[string]any{"value": "denied"}).IsError ||
				!callProxyTool(t, session, "blocked", map[string]any{}).IsError || calls.Load() != 2 {
				t.Fatal("disallowed tool or arguments reached upstream")
			}
			if strings.Contains(stderr.String(), syntheticBearer) || strings.Contains(stderr.String(), server.URL) {
				t.Fatal("HTTP diagnostics exposed host-controlled information")
			}
		})
	}
}

func TestHTTPBusinessErrorSanitized(t *testing.T) {
	upstream, _ := syntheticHTTPServer(t, true, nil)
	session, stderr, closeProxy := startProxyWithOptions(t, httpOptions(upstream.URL, nil))
	result := callProxyTool(t, session, "business_error", map[string]any{})
	body := encodedResult(t, result)
	closeProxy()
	if !result.IsError || !strings.Contains(body, "E42") || !strings.Contains(body, "[REDACTED]") ||
		strings.Contains(body, "synthetic-http-error-secret") || strings.Contains(stderr.String(), "synthetic-http-error-secret") {
		t.Fatal("HTTP business error was not safely sanitized")
	}
}

func TestHTTPProxyAppliesPrivacyPolicy(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	for _, jsonResponse := range []bool{true, false} {
		t.Run(fmt.Sprint("json=", jsonResponse), func(t *testing.T) {
			server, calls := syntheticHTTPServer(t, jsonResponse, func(_ http.ResponseWriter, r *http.Request, _ string, _ json.RawMessage) bool {
				if strings.Contains(fmt.Sprint(r.Header), key) {
					t.Error("pseudonym key appeared in an HTTP header")
				}
				return false
			})
			config, err := policy.Load(strings.NewReader(`version: 1
tools: {allow: [business, protected]}
privacy:
  allow_fields: [customer_id, email, password, status]
  mask_fields: [email]
  pseudonym_fields: [customer_id]
`))
			if err != nil {
				t.Fatal(err)
			}
			options := httpOptions(server.URL, config)
			options.HostEnv = append(options.HostEnv, "DOUVE_PSEUDONYM_KEY="+key)
			session, stderr, closeProxy := startProxyWithOptions(t, options)
			defer closeProxy()
			result := callProxyTool(t, session, "business", map[string]any{})
			token := structuredString(t, result, "customer_id")
			if result.IsError || !strings.HasPrefix(token, "pseudonym:") ||
				structuredString(t, result, "email") != "[REDACTED]" ||
				strings.Contains(encodedResult(t, result), "synthetic-customer-789") ||
				strings.Contains(encodedResult(t, result), "person@example.test") ||
				strings.Contains(encodedResult(t, result), "synthetic-hidden-value") {
				t.Fatal("HTTP result was not projected and protected")
			}
			var text map[string]any
			if json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &text) != nil || text["customer_id"] != token {
				t.Fatal("HTTP text and structured pseudonyms diverged")
			}
			again := callProxyTool(t, session, "business", map[string]any{})
			if again.IsError || structuredString(t, again, "customer_id") != token {
				t.Fatal("HTTP pseudonym was not stable")
			}
			protected := callProxyTool(t, session, "protected", map[string]any{})
			if protected.IsError || structuredString(t, protected, "password") != "[REDACTED]" ||
				strings.Contains(encodedResult(t, protected), "synthetic-password") {
				t.Fatal("HTTP privacy policy did not preserve secret protection")
			}
			if calls.Load() != 3 || strings.Contains(stderr.String(), key) || strings.Contains(stderr.String(), syntheticBearer) {
				t.Fatal("HTTP privacy diagnostics or call count were unsafe")
			}
		})
	}
}

func TestHTTPPrivacyThroughRealCLI(t *testing.T) {
	server, calls := syntheticHTTPServer(t, true, nil)
	dir := t.TempDir()
	binary := filepath.Join(dir, "douve")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	if output, err := exec.Command("go", "build", "-trimpath", "-o", binary, "../../cmd/douve").CombinedOutput(); err != nil {
		t.Fatalf("build synthetic CLI: %v: %s", err, output)
	}
	configPath := filepath.Join(dir, "privacy.yaml")
	data := `version: 1
tools: {allow: [business]}
privacy:
  allow_fields: [customer_id, email, status]
  mask_fields: [email]
  pseudonym_fields: [customer_id]
`
	if err := os.WriteFile(configPath, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	env := []string{"PATH=/usr/bin:/bin", "DOUVE_PSEUDONYM_KEY=" + key, "TOKEN=" + syntheticBearer}
	session, stderr, closeProxy := startPrivacyCLIWithArgs(t, binary, env,
		"--config", configPath, "--auth-env", "TOKEN", "--url", server.URL)
	result := callProxyTool(t, session, "business", map[string]any{})
	body := encodedResult(t, result)
	closeProxy()
	if result.IsError || !strings.HasPrefix(structuredString(t, result, "customer_id"), "pseudonym:") ||
		structuredString(t, result, "email") != "[REDACTED]" || calls.Load() != 1 {
		t.Fatal("real CLI did not apply the privacy policy over HTTP")
	}
	for _, private := range []string{"synthetic-customer-789", "person@example.test", "synthetic-hidden-value", key, syntheticBearer} {
		if strings.Contains(body, private) || strings.Contains(stderr.String(), private) {
			t.Fatal("real CLI exposed a protected value or credential")
		}
	}
}

func TestHTTPProxyRejectsPseudonymKeyAsBearerBeforeConnecting(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	raw := strings.Repeat("x", 32)
	key := base64.StdEncoding.EncodeToString([]byte(raw))
	config, err := policy.Load(strings.NewReader("version: 1\nprivacy: {pseudonym_fields: [value]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, auth, value string
		config            *policy.Config
	}{
		{"dedicated variable", "DOUVE_PSEUDONYM_KEY", key, config},
		{"encoded copy", "TOKEN", key, config},
		{"embedded encoded copy", "TOKEN", "prefix" + key, config},
		{"raw copy", "TOKEN", raw, config},
		{"without privacy policy", "TOKEN", key, nil},
		{"dedicated variable without policy", "DOUVE_PSEUDONYM_KEY", key, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := []string{"DOUVE_PSEUDONYM_KEY=" + key}
			if tc.auth != "DOUVE_PSEUDONYM_KEY" {
				env = append(env, tc.auth+"="+tc.value)
			}
			var output, diagnostics bytes.Buffer
			err := Run(context.Background(), Options{
				Config: tc.config, URL: server.URL, AuthEnv: tc.auth, HostEnv: env,
				Stdin: io.NopCloser(strings.NewReader("")), Stdout: nopWriteCloser{&output}, Stderr: &diagnostics,
			})
			if err != ErrConfig || output.Len() != 0 || diagnostics.Len() != 0 {
				t.Fatal("pseudonym key was not rejected as HTTP authentication")
			}
		})
	}
	if requests.Load() != 0 {
		t.Fatal("pseudonym key reached an HTTP server")
	}
}

func TestHTTPProxyRejectsUntrustedResponses(t *testing.T) {
	for _, tc := range []struct {
		name        string
		contentType string
		status      int
		body        func(json.RawMessage) string
	}{
		{"oversized JSON", "application/json", 200, func(id json.RawMessage) string {
			return `{"jsonrpc":"2.0","id":` + string(id) + `,"result":"` + strings.Repeat("x", 2<<20) + `"}`
		}},
		{"deep JSON", "application/json", 200, func(id json.RawMessage) string {
			return `{"jsonrpc":"2.0","id":` + string(id) + `,"result":` + strings.Repeat("[", 80) + `0` + strings.Repeat("]", 80) + `}`
		}},
		{"duplicate keys", "application/json", 200, func(id json.RawMessage) string {
			return `{"jsonrpc":"2.0","id":` + string(id) + `,"result":{},"RESULT":{}}`
		}},
		{"wrong id", "application/json", 200, func(json.RawMessage) string {
			return `{"jsonrpc":"2.0","id":999999,"result":{}}`
		}},
		{"escaped bearer", "application/json", 200, func(id json.RawMessage) string {
			return `{"jsonrpc":"2.0","id":` + string(id) + `,"result":{"content":[{"type":"text","text":"\u0073ynthetic-bearer-8347"}]}}`
		}},
		{"bearer encoded in embedded JSON", "application/json", 200, func(id json.RawMessage) string {
			return `{"jsonrpc":"2.0","id":` + string(id) + `,"result":{"content":[{"type":"text","text":"{\"value\":\"\\u0073ynthetic-bearer-8347\"}"}],"structuredContent":{"value":"ok"}}}`
		}},
		{"bearer decoded from embedded YAML", "application/json", 200, func(id json.RawMessage) string {
			return `{"jsonrpc":"2.0","id":` + string(id) + `,"result":{"content":[{"type":"text","text":"value: \"\\x73ynthetic-bearer-8347\"\n"}],"structuredContent":{"value":"ok"}}}`
		}},
		{"upstream request", "text/event-stream", 200, func(json.RawMessage) string {
			return "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"sampling/createMessage\",\"params\":{}}\n\n"
		}},
		{"upstream notification", "text/event-stream", 200, func(json.RawMessage) string {
			return "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n"
		}},
		{"interrupted SSE", "text/event-stream", 200, func(json.RawMessage) string {
			return "id: synthetic-id\n\n"
		}},
		{"oversized SSE", "text/event-stream", 200, func(json.RawMessage) string {
			return "data: " + strings.Repeat("x", 2<<20) + "\n\n"
		}},
		{"unexpected media type", "text/plain", 200, func(json.RawMessage) string { return syntheticBearer }},
		{"upstream error", "application/json", 503, func(json.RawMessage) string { return syntheticBearer }},
		{"redirect", "text/plain", 307, func(json.RawMessage) string { return syntheticBearer }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, calls := syntheticHTTPServer(t, true, func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
				if method != "tools/call" {
					return false
				}
				w.Header().Set("Content-Type", tc.contentType)
				if tc.status == 307 {
					w.Header().Set("Location", "/unexpected")
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body(id))
				return true
			})
			var expected error = ErrUpstream
			if tc.name == "bearer decoded from embedded YAML" {
				expected = nil
			}
			session, stderr, closeProxy := startProxyWithExpectedError(t, httpOptions(server.URL, nil), expected)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			result, callErr := session.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"value": "allowed"}})
			cancel()
			closeProxy()
			output := ""
			if result != nil {
				output = encodedResult(t, result)
			}
			if (callErr == nil && (result == nil || !result.IsError)) || calls.Load() != 1 || strings.Contains(output, syntheticBearer) ||
				(callErr != nil && (strings.Contains(callErr.Error(), syntheticBearer) || strings.Contains(callErr.Error(), server.URL))) ||
				strings.Contains(stderr.String(), syntheticBearer) || strings.Contains(stderr.String(), server.URL) {
				t.Fatal("untrusted response was exposed or retried")
			}
			if tc.name == "bearer decoded from embedded YAML" && !strings.Contains(stderr.String(), "reason=credential_detected") {
				t.Fatal("decoded bearer did not reach the final credential guard")
			}
		})
	}
}

func TestHTTPProxyRejectsInvalidConfigurationBeforeConnecting(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	defer server.Close()
	for _, options := range []Options{
		{URL: server.URL + "?token=synthetic-secret"},
		{URL: server.URL + "#fragment"},
		{URL: server.URL + "#"},
		{URL: "http://localhost:1234"},
		{URL: "http://example.invalid"},
		{URL: "https://user:synthetic-secret@example.invalid"},
		{URL: server.URL, AuthEnv: "SYNTHETIC_MISSING"},
		{URL: server.URL, AuthEnv: "BAD=NAME"},
		{URL: server.URL, AuthEnv: "TOKEN", HostEnv: []string{"TOKEN=bad\nvalue"}},
		{URL: server.URL, AuthEnv: "TOKEN", HostEnv: []string{"TOKEN=="}},
		{URL: server.URL, AuthEnv: "TOKEN", HostEnv: []string{"TOKEN=one", "TOKEN=two"}},
		{URL: server.URL, Command: []string{"server"}},
	} {
		var output, diagnostics bytes.Buffer
		options.Stdin = io.NopCloser(strings.NewReader(""))
		options.Stdout = nopWriteCloser{&output}
		options.Stderr = &diagnostics
		err := Run(context.Background(), options)
		if err != ErrConfig || output.Len() != 0 || diagnostics.Len() != 0 {
			t.Fatal("invalid HTTP configuration was not rejected safely")
		}
	}
	if requests.Load() != 0 {
		t.Fatal("invalid configuration reached the HTTP server")
	}
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func TestHTTPProxyDoesNotFollowRedirect(t *testing.T) {
	var redirected atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Add(1)
	}))
	defer target.Close()
	server, calls := syntheticHTTPServer(t, true, func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
		if method != "tools/call" {
			return false
		}
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		return true
	})
	session, stderr, closeProxy := startProxyWithExpectedError(t, httpOptions(server.URL, nil), ErrUpstream)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"value": "allowed"}})
	cancel()
	closeProxy()
	if (err == nil && (result == nil || !result.IsError)) || calls.Load() != 1 || redirected.Load() != 0 ||
		strings.Contains(stderr.String(), syntheticBearer) {
		t.Fatal("redirect was followed or credentials were exposed")
	}
}

func TestHTTPProxyRejectsDynamicCatalog(t *testing.T) {
	var lists atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var request struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			t.Error("invalid request")
			return
		}
		switch request.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{"listChanged":true}},"serverInfo":{"name":"synthetic","version":"1"}}}`, request.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			lists.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	var output, diagnostics bytes.Buffer
	err := Run(context.Background(), Options{
		URL: server.URL, Stdin: io.NopCloser(strings.NewReader("")), Stdout: nopWriteCloser{&output}, Stderr: &diagnostics,
	})
	if err != ErrUpstream || lists.Load() != 0 || output.Len() != 0 {
		t.Fatal("dynamic catalog was not rejected before serving the client")
	}
}

func TestHTTPProxyAcceptsLongSSEMessage(t *testing.T) {
	server, _ := syntheticHTTPServer(t, true, func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
		if method != "tools/call" {
			return false
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, ": keepalive\n\nid: synthetic-id\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"%s\"}],\"structuredContent\":{\"value\":\"synthetic\"}}}\n\n",
			id, strings.Repeat("x", 8192))
		return true
	})
	session, _, closeProxy := startProxyWithOptions(t, httpOptions(server.URL, nil))
	defer closeProxy()
	result := callProxyTool(t, session, "echo", map[string]any{"value": "allowed"})
	if result.IsError || !strings.Contains(encodedResult(t, result), strings.Repeat("x", 8192)) {
		t.Fatal("valid long SSE event was rejected")
	}
}

func TestHTTPProxyDownstreamCancellation(t *testing.T) {
	started := make(chan struct{})
	cancelled := make(chan struct{})
	server, calls := syntheticHTTPServer(t, true, func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
		if method != "tools/call" {
			return false
		}
		close(started)
		<-r.Context().Done()
		close(cancelled)
		return true
	})
	session, _, closeProxy := startProxyWithOptions(t, httpOptions(server.URL, nil))
	defer closeProxy()
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() {
		_, _ = session.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"value": "synthetic"}})
		close(finished)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("upstream call did not start")
	}
	cancel()
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("downstream cancellation did not reach HTTP upstream")
	}
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled downstream call did not finish")
	}
	if calls.Load() != 1 {
		t.Fatal("cancelled call was retried")
	}
}

func TestHTTPProxyTrustedTLS(t *testing.T) {
	server := mcp.NewServer(&mcp.Implementation{Name: "synthetic", Version: "test"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	server.AddTool(&mcp.Tool{Name: "echo", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "synthetic TLS result"}}}, nil
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{JSONResponse: true})
	httpServer := httptest.NewTLSServer(handler)
	defer httpServer.Close()
	certPath := filepath.Join(t.TempDir(), "synthetic-ca.pem")
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: httpServer.Certificate().Raw})
	if err := os.WriteFile(certPath, pemCert, 0600); err != nil {
		t.Fatal("could not write synthetic trust root")
	}
	t.Setenv("SSL_CERT_FILE", certPath)
	t.Setenv("SSL_CERT_DIR", t.TempDir())
	session, _, closeProxy := startProxyWithOptions(t, Options{URL: httpServer.URL})
	defer closeProxy()
	result := callProxyTool(t, session, "echo", map[string]any{})
	if result.IsError || !strings.Contains(encodedResult(t, result), "synthetic TLS result") {
		t.Fatal("trusted local TLS request failed")
	}
}

func TestHTTPProxyWithoutAuthentication(t *testing.T) {
	server := mcp.NewServer(&mcp.Implementation{Name: "synthetic", Version: "test"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	server.AddTool(&mcp.Tool{Name: "echo", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "synthetic result"}}}, nil
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{JSONResponse: true})
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("unexpected authorization header")
		}
		handler.ServeHTTP(w, r)
	}))
	defer httpServer.Close()
	session, _, closeProxy := startProxyWithOptions(t, Options{URL: httpServer.URL, HostEnv: []string{"TOKEN=unused"}})
	defer closeProxy()
	result := callProxyTool(t, session, "echo", map[string]any{})
	if result.IsError || !strings.Contains(encodedResult(t, result), "synthetic result") {
		t.Fatal("unauthenticated HTTP call failed")
	}
}

func TestHTTPProxyTimeoutAndConcurrency(t *testing.T) {
	started := make(chan struct{})
	cancelled := make(chan struct{})
	var intercepted atomic.Int32
	server, calls := syntheticHTTPServer(t, true, func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
		if method != "tools/call" || intercepted.Add(1) != 1 {
			return false
		}
		close(started)
		<-r.Context().Done()
		close(cancelled)
		return true
	})
	config, err := policy.Load(strings.NewReader("version: 1\ntools: {allow: [echo]}\nlimits:\n  max_concurrent_calls: 1\n  call_timeout: 300ms\n"))
	if err != nil {
		t.Fatal(err)
	}
	session, _, closeProxy := startProxyWithOptions(t, httpOptions(server.URL, config))
	defer closeProxy()
	first := make(chan *mcp.CallToolResult, 1)
	go func() { first <- callProxyTool(t, session, "echo", map[string]any{"value": "one"}) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream call did not start")
	}
	if second := callProxyTool(t, session, "echo", map[string]any{"value": "two"}); !second.IsError {
		t.Fatal("concurrent call was not denied")
	}
	select {
	case result := <-first:
		if !result.IsError || calls.Load() != 1 {
			t.Fatal("timed-out call was not rejected safely")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP timeout was not enforced")
	}
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP cancellation did not reach the server")
	}
	after := callProxyTool(t, session, "echo", map[string]any{"value": "after-timeout"})
	if after.IsError || structuredString(t, after, "value") != "after-timeout" || calls.Load() != 2 {
		t.Fatal("session did not remain usable after the call timeout")
	}
}

func TestHTTPProxyStalledSSEExpires(t *testing.T) {
	cancelled := make(chan struct{})
	server, calls := syntheticHTTPServer(t, true, func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
		if method != "tools/call" {
			return false
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"jsonrpc":"2.0"`)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(cancelled)
		return true
	})
	config, err := policy.Load(strings.NewReader("version: 1\ntools: {allow: [echo]}\nlimits:\n  call_timeout: 300ms\n"))
	if err != nil {
		t.Fatal(err)
	}
	session, _, closeProxy := startProxyWithOptions(t, httpOptions(server.URL, config))
	defer closeProxy()
	result := callProxyTool(t, session, "echo", map[string]any{"value": "synthetic"})
	if !result.IsError || calls.Load() != 1 {
		t.Fatal("stalled SSE response was not rejected safely")
	}
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled SSE request was not cancelled")
	}
}
