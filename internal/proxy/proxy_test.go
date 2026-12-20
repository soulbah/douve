package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/soulbah/douve/internal/policy"
	"github.com/soulbah/douve/internal/transport"
)

var (
	proxyTestEchoCalls    atomic.Int32
	proxyTestBlockedCalls atomic.Int32
)

type proxyEchoInput struct {
	Value  string `json:"value"`
	Source string `json:"source,omitempty"`
}

type proxyEchoOutput struct {
	Value string `json:"value"`
}

type proxyEmptyInput struct{}

type proxyProtectedOutput struct {
	Password string `json:"password"`
	Status   string `json:"status"`
}

type proxyCounterOutput struct {
	EchoCalls    int `json:"echo_calls"`
	BlockedCalls int `json:"blocked_calls"`
}

type proxyValueOutput struct {
	Value string `json:"value"`
}

func TestProxyChild(t *testing.T) {
	if !slices.Contains(os.Args, "proxy-child") {
		return
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "synthetic-upstream", Version: "test"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{ListChanged: true}},
	})
	// This fixture verifies that the proxy uses the supported legacy handshake.
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, request mcp.Request) (mcp.Result, error) {
			if method == "server/discover" || method == "subscriptions/listen" {
				os.Exit(1)
			}
			return next(ctx, method, request)
		}
	})
	if slices.Contains(os.Args, "change-catalog") {
		mcp.AddTool(server, &mcp.Tool{Name: "change_catalog"}, func(context.Context, *mcp.CallToolRequest, proxyEmptyInput) (*mcp.CallToolResult, proxyValueOutput, error) {
			mcp.AddTool(server, &mcp.Tool{Name: "new_tool"}, func(context.Context, *mcp.CallToolRequest, proxyEmptyInput) (*mcp.CallToolResult, proxyValueOutput, error) {
				return nil, proxyValueOutput{Value: "synthetic"}, nil
			})
			return nil, proxyValueOutput{Value: "changed"}, nil
		})
	}
	mcp.AddTool(server, &mcp.Tool{Name: "echo"}, func(_ context.Context, _ *mcp.CallToolRequest, input proxyEchoInput) (*mcp.CallToolResult, proxyEchoOutput, error) {
		proxyTestEchoCalls.Add(1)
		return nil, proxyEchoOutput{Value: input.Value}, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "protected"}, func(_ context.Context, _ *mcp.CallToolRequest, _ proxyEmptyInput) (*mcp.CallToolResult, proxyProtectedOutput, error) {
		return nil, proxyProtectedOutput{Password: "SYNTHETIC_PASSWORD_MARKER", Status: "ok"}, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "custom"}, func(_ context.Context, _ *mcp.CallToolRequest, _ proxyEmptyInput) (*mcp.CallToolResult, proxyValueOutput, error) {
		return nil, proxyValueOutput{Value: "SYNTHETIC_RULE_MARKER"}, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "fail"}, func(_ context.Context, _ *mcp.CallToolRequest, _ proxyEmptyInput) (*mcp.CallToolResult, any, error) {
		return nil, nil, errors.New("SYNTHETIC_ERROR_MARKER")
	})
	mcp.AddTool(server, &mcp.Tool{Name: "error_details"}, func(_ context.Context, _ *mcp.CallToolRequest, _ proxyEmptyInput) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "status=failed password=synthetic-error-password code=E42"}}}, nil, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "environment"}, func(_ context.Context, _ *mcp.CallToolRequest, _ proxyEmptyInput) (*mcp.CallToolResult, proxyValueOutput, error) {
		return nil, proxyValueOutput{Value: os.Getenv("SYNTHETIC_ENV_MARKER")}, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "client_identity"}, func(_ context.Context, request *mcp.CallToolRequest, _ proxyEmptyInput) (*mcp.CallToolResult, proxyValueOutput, error) {
		info := request.ClientInfo()
		if info == nil {
			return nil, proxyValueOutput{}, errors.New("missing client identity")
		}
		return nil, proxyValueOutput{Value: info.Name + " " + info.Version}, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "counter"}, func(_ context.Context, _ *mcp.CallToolRequest, _ proxyEmptyInput) (*mcp.CallToolResult, proxyCounterOutput, error) {
		return nil, proxyCounterOutput{EchoCalls: int(proxyTestEchoCalls.Load()), BlockedCalls: int(proxyTestBlockedCalls.Load())}, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "blocked"}, func(_ context.Context, _ *mcp.CallToolRequest, _ proxyEmptyInput) (*mcp.CallToolResult, proxyValueOutput, error) {
		proxyTestBlockedCalls.Add(1)
		return nil, proxyValueOutput{Value: "unexpected"}, nil
	})
	server.AddTool(&mcp.Tool{
		Name:        "invalid_output",
		InputSchema: map[string]any{"type": "object", "additionalProperties": false},
		OutputSchema: map[string]any{
			"type":                 "object",
			"properties":           map[string]any{"status": map[string]any{"type": "string"}},
			"required":             []string{"status"},
			"additionalProperties": false,
		},
	}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content:           []mcp.Content{&mcp.TextContent{Text: "SYNTHETIC_INVALID_OUTPUT_MARKER"}},
			StructuredContent: map[string]any{"status": 42},
		}, nil
	})
	for i := 0; i < 40; i++ {
		name := fmt.Sprintf("page_%02d", i)
		server.AddTool(&mcp.Tool{
			Name:        name,
			InputSchema: map[string]any{"type": "object", "additionalProperties": false},
		}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{
				Content:           []mcp.Content{&mcp.TextContent{Text: "synthetic"}},
				StructuredContent: map[string]any{"ok": true},
			}, nil
		})
	}
	fmt.Fprintln(os.Stderr, "SYNTHETIC_CHILD_STDERR_MARKER")
	_ = server.Run(context.Background(), &mcp.StdioTransport{})
	os.Exit(0)
}

func TestStdioCatalogChangeClosesSession(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	session, _, closeProxy := startProxyWithExpectedError(t, Options{
		Command: []string{executable, "-test.run=^TestProxyChild$", "--", "proxy-child", "change-catalog"},
		HostEnv: []string{"PATH=/usr/bin:/bin"},
	}, ErrUpstream)
	defer closeProxy()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = session.CallTool(ctx, &mcp.CallToolParams{Name: "change_catalog", Arguments: map[string]any{}})
	for ctx.Err() == nil {
		if _, err := session.ListTools(ctx, nil); err != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("catalog change did not close the session")
}

func TestUpstreamSubscriptionAcknowledgementFailsClosed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var failure atomic.Uint32
	called := false
	handler := upstreamMiddleware(auditLog{}, &failure, cancel)(func(context.Context, string, mcp.Request) (mcp.Result, error) {
		called = true
		return nil, nil
	})
	_, err := handler(ctx, "notifications/subscriptions/acknowledged", nil)
	if err != nil || called || failure.Load() != failureUpstreamUnsupportedMessage || ctx.Err() == nil {
		t.Fatal("unsolicited subscription acknowledgement did not fail closed")
	}
}

func TestRunStdioFiltersAndSanitizes(t *testing.T) {
	config := loadProxyPolicy(t, 4, "5s")
	hostEnv := []string{
		"PATH=/usr/bin:/bin",
		"SYNTHETIC_ENV_MARKER=SYNTHETIC_ENV_SECRET_MARKER",
	}
	session, stderr, closeProxy := startProxy(t, config, hostEnv)
	defer closeProxy()

	initialize := session.InitializeResult()
	if initialize == nil || initialize.ServerInfo == nil || initialize.ServerInfo.Name != "douve" || initialize.ServerInfo.Version != "test" ||
		initialize.Capabilities == nil || initialize.Capabilities.Tools == nil ||
		initialize.Capabilities.Tools.ListChanged || initialize.Capabilities.Prompts != nil ||
		initialize.Capabilities.Resources != nil || initialize.Capabilities.Logging != nil {
		t.Fatal("proxy exposed upstream identity or unsupported capabilities")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := session.ListResources(ctx, nil); err == nil {
		t.Fatal("unsupported resources channel was accepted")
	}
	if _, err := session.ListPrompts(ctx, nil); err == nil {
		t.Fatal("unsupported prompts channel was accepted")
	}
	list, err := session.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("list filtered tools: %v", err)
	}
	names := make(map[string]bool, len(list.Tools))
	for _, tool := range list.Tools {
		names[tool.Name] = true
	}
	for _, name := range []string{"echo", "protected", "custom", "fail", "environment", "client_identity", "counter", "invalid_output"} {
		if !names[name] {
			t.Fatalf("allowed tool %q missing from catalog", name)
		}
	}
	if names["blocked"] {
		t.Fatal("disallowed tool appeared in catalog")
	}

	identity := callProxyTool(t, session, "client_identity", map[string]any{})
	if identity.IsError || structuredString(t, identity, "value") != "douve test" {
		t.Fatal("proxy did not identify itself to the upstream")
	}

	echo := callProxyTool(t, session, "echo", map[string]any{"value": "SYNTHETIC_ALLOWED"})
	if echo.IsError || structuredString(t, echo, "value") != "SYNTHETIC_ALLOWED" {
		t.Fatal("valid synthetic call failed")
	}
	invalid := callProxyTool(t, session, "echo", map[string]any{"value": "SYNTHETIC_REJECTED"})
	assertPolicyDenied(t, invalid)
	extra := callProxyTool(t, session, "echo", map[string]any{"value": "SYNTHETIC_ALLOWED", "source": "SYNTHETIC_PRIVATE_SOURCE"})
	assertPolicyDenied(t, extra)
	blocked := callProxyTool(t, session, "blocked", map[string]any{})
	if !blocked.IsError {
		t.Fatal("disallowed tool call was not denied")
	}
	counter := callProxyTool(t, session, "counter", map[string]any{})
	if structuredString(t, counter, "echo_calls") != "1" || structuredString(t, counter, "blocked_calls") != "0" {
		t.Fatal("invalid or denied calls reached the upstream")
	}

	protected := callProxyTool(t, session, "protected", map[string]any{})
	if protected.IsError || structuredString(t, protected, "password") != "[MASKED]" ||
		strings.Contains(encodedResult(t, protected), "SYNTHETIC_PASSWORD_MARKER") {
		t.Fatal("sensitive values were not removed from all result channels")
	}
	custom := callProxyTool(t, session, "custom", map[string]any{})
	if custom.IsError || structuredString(t, custom, "value") != "[MASKED]" ||
		strings.Contains(encodedResult(t, custom), "SYNTHETIC_RULE_MARKER") {
		t.Fatalf("custom redaction rules were not applied: %#v", custom)
	}
	failed := callProxyTool(t, session, "fail", map[string]any{})
	if !failed.IsError || strings.Contains(encodedResult(t, failed), "SYNTHETIC_ERROR_MARKER") {
		t.Fatal("upstream tool error leaked")
	}
	environment := callProxyTool(t, session, "environment", map[string]any{})
	if environment.IsError || structuredString(t, environment, "value") != "" ||
		strings.Contains(encodedResult(t, environment), "SYNTHETIC_ENV_SECRET_MARKER") {
		t.Fatal("unapproved host environment reached the upstream")
	}
	invalidOutput := callProxyTool(t, session, "invalid_output", map[string]any{})
	if !invalidOutput.IsError || strings.Contains(encodedResult(t, invalidOutput), "SYNTHETIC_INVALID_OUTPUT_MARKER") ||
		strings.Contains(encodedResult(t, invalidOutput), "42") {
		t.Fatal("invalid structured output was not rejected safely")
	}
	if strings.Contains(stderr.String(), "SYNTHETIC_") || strings.Contains(stderr.String(), "synthetic-upstream") {
		t.Fatal("stderr or upstream identity leaked into proxy diagnostics")
	}
	if !strings.Contains(stderr.String(), `msg=douve_event`) || !strings.Contains(stderr.String(), `event=tool_call`) ||
		!strings.Contains(stderr.String(), `event=tool_denied`) {
		t.Fatal("enabled audit did not record tool decisions")
	}
}

func TestValidateConfigRejectsUnsupportedBounds(t *testing.T) {
	for _, limits := range []string{
		"max_response_bytes: 16777217",
		"max_request_bytes: 67108864",
		"max_depth: 129",
		"max_concurrent_calls: 33",
	} {
		config, err := policy.Load(strings.NewReader("version: 1\nlimits:\n  " + limits + "\n"))
		if err != nil {
			t.Fatalf("load synthetic config %q: %v", limits, err)
		}
		if err := ValidateConfig(config, []string{"PATH=/usr/bin:/bin"}); !errors.Is(err, ErrConfig) {
			t.Fatalf("unsupported limit accepted: %s (%v)", limits, err)
		}
	}
}

func TestNoPolicyPassesAllToolsAndCatalogIsPaged(t *testing.T) {
	session, _, closeProxy := startProxy(t, nil, []string{"PATH=/usr/bin:/bin"})
	defer closeProxy()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cursor := ""
	names := make(map[string]bool)
	for page := 0; page < 3; page++ {
		result, err := session.ListTools(ctx, &mcp.ListToolsParams{Cursor: cursor})
		if err != nil {
			t.Fatalf("list synthetic catalog page %d: %v", page, err)
		}
		if page == 0 && (len(result.Tools) != catalogPageSize || result.NextCursor == "") {
			t.Fatal("local tool catalog was not paginated")
		}
		for _, tool := range result.Tools {
			if names[tool.Name] {
				t.Fatalf("duplicate tool %q across pages", tool.Name)
			}
			names[tool.Name] = true
		}
		cursor = result.NextCursor
		if cursor == "" {
			break
		}
	}
	if len(names) != 50 || cursor != "" {
		t.Fatalf("unconfigured mode exposed %d tools across incomplete pages", len(names))
	}
	result := callProxyTool(t, session, "echo", map[string]any{"value": "synthetic", "source": "synthetic"})
	if result.IsError || structuredString(t, result, "value") != "synthetic" {
		t.Fatal("upstream-compatible optional argument was rejected without policy")
	}
}

func TestLoadedEmptyAllowlistDeniesEveryTool(t *testing.T) {
	config, err := policy.Load(strings.NewReader("version: 1\ntools: {allow: []}\n"))
	if err != nil {
		t.Fatal(err)
	}
	session, _, closeProxy := startProxy(t, config, []string{"PATH=/usr/bin:/bin"})
	defer closeProxy()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := session.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil || len(result.Tools) != 0 || result.NextCursor != "" {
		t.Fatal("an explicitly empty allowlist did not deny every tool")
	}
	denied := callProxyTool(t, session, "echo", map[string]any{"value": "SYNTHETIC_ALLOWED"})
	if !denied.IsError {
		t.Fatal("an explicitly empty allowlist permitted a tool call")
	}
}

func TestUpstreamToolErrorIsSanitizedWithoutCustomRules(t *testing.T) {
	session, _, closeProxy := startProxy(t, nil, []string{"PATH=/usr/bin:/bin"})
	defer closeProxy()
	result := callProxyTool(t, session, "error_details", map[string]any{})
	encoded, err := json.Marshal(result)
	if err != nil || !result.IsError || strings.Contains(string(encoded), "synthetic-error-password") ||
		!strings.Contains(string(encoded), "E42") || !strings.Contains(string(encoded), "[REDACTED]") {
		t.Fatal("upstream tool error was not sanitized while preserving the diagnostic")
	}
}

func TestAuditDisabled(t *testing.T) {
	config, err := policy.Load(strings.NewReader("version: 1\ntools: {allow: [echo]}\naudit: {enabled: false}\n"))
	if err != nil {
		t.Fatal(err)
	}
	session, stderr, closeProxy := startProxy(t, config, []string{"PATH=/usr/bin:/bin"})
	_ = callProxyTool(t, session, "echo", map[string]any{"value": "synthetic"})
	closeProxy()
	if stderr.String() != "" {
		t.Fatal("disabled audit emitted diagnostics")
	}
}

func TestAuditSummaryCountsAndDoesNotLeak(t *testing.T) {
	session, stderr, closeProxy := startProxy(t, nil, []string{"PATH=/usr/bin:/bin"})
	_ = callProxyTool(t, session, "echo", map[string]any{"value": "password=synthetic-audit-secret"})
	_ = callProxyTool(t, session, "unknown", map[string]any{})
	closeProxy()
	log := stderr.String()
	for _, expected := range []string{"event=started", "event=tool_allowed", "event=tool_denied", "event=response_filtered", "event=stopped", "allowed=1", "filtered=1"} {
		if !strings.Contains(log, expected) {
			t.Fatalf("audit summary is missing %q", expected)
		}
	}
	if strings.Contains(log, "denied=0") {
		t.Fatal("audit summary did not count the denied call")
	}
	if strings.Contains(log, "synthetic-audit-secret") || strings.Contains(log, "SYNTHETIC_CHILD_STDERR_MARKER") {
		t.Fatal("audit exposed a synthetic secret or child stderr")
	}
}

func TestToolErrorRejectsUnsafeContent(t *testing.T) {
	config := loadProxyPolicy(t, 1, "5s")
	runtime, err := prepare(config, []string{"PATH=/usr/bin:/bin"})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.New(config, []policy.Tool{{
		Name: "echo", InputSchema: json.RawMessage(`{"type":"object","properties":{"value":{"type":"string"}},"required":["value"],"additionalProperties":false}`),
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []*mcp.CallToolResult{
		{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: `{"password":"synthetic-private","password":"other"}`}}},
		{IsError: true, Content: []mcp.Content{&mcp.ImageContent{Data: []byte("synthetic-private"), MIMEType: "image/png"}}},
		{IsError: true},
		{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "  "}}},
	} {
		caller := fixedCaller{result: input}
		handler := toolHandler("echo", engine, runtime, caller, make(chan struct{}, 1), auditLog{})
		result, err := handler(context.Background(), &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{
			Name: "echo", Arguments: json.RawMessage(`{"value":"SYNTHETIC_ALLOWED"}`),
		}})
		if err != nil || result == nil || !result.IsError || strings.Contains(encodedResult(t, result), "synthetic-private") ||
			!strings.Contains(encodedResult(t, result), "could not be sanitized safely") {
			t.Fatal("unsafe business error was not replaced")
		}
	}
}

func TestAuditCountsTimeoutAndFilterFailure(t *testing.T) {
	config := loadProxyPolicy(t, 1, "100ms")
	runtime, err := prepare(config, []string{"PATH=/usr/bin:/bin"})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.New(config, []policy.Tool{{
		Name: "echo", InputSchema: json.RawMessage(`{"type":"object","properties":{"value":{"type":"string"}},"required":["value"],"additionalProperties":false}`),
	}})
	if err != nil {
		t.Fatal(err)
	}
	log := &lockedBuffer{}
	counts := &auditCounts{}
	audit := auditLog{enabled: true, logger: slog.New(slog.NewTextHandler(log, nil)), counts: counts}
	request := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{
		Name: "echo", Arguments: json.RawMessage(`{"value":"SYNTHETIC_ALLOWED"}`),
	}}
	blocked := &blockingCaller{started: make(chan struct{}), release: make(chan struct{})}
	result, err := toolHandler("echo", engine, runtime, blocked, make(chan struct{}, 1), audit)(context.Background(), request)
	if err != nil || result == nil || !result.IsError {
		t.Fatal("timeout did not yield a safe result")
	}
	invalid := fixedCaller{result: &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.ImageContent{
		Data: []byte("synthetic-private-binary"), MIMEType: "image/png",
	}}}}
	result, err = toolHandler("echo", engine, runtime, invalid, make(chan struct{}, 1), audit)(context.Background(), request)
	if err != nil || result == nil || !result.IsError {
		t.Fatal("unsafe error content did not yield a safe result")
	}
	audit.stop()
	text := log.String()
	for _, expected := range []string{"allowed=2", "failed=3", "timeouts=1", "reason=call_timeout", "reason=sanitization_failed"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("audit missing %q", expected)
		}
	}
	if strings.Contains(text, "synthetic-private-binary") || strings.Contains(text, "SYNTHETIC_ALLOWED") {
		t.Fatal("audit exposed raw data")
	}
}

type fixedCaller struct{ result *mcp.CallToolResult }

func (c fixedCaller) CallTool(context.Context, *mcp.CallToolParams) (*mcp.CallToolResult, error) {
	return c.result, nil
}

func TestToolHandlerBoundsConcurrencyAndCalls(t *testing.T) {
	config := loadProxyPolicy(t, 1, "100ms")
	runtime, err := prepare(config, []string{"PATH=/usr/bin:/bin"})
	if err != nil {
		t.Fatalf("prepare synthetic policy: %v", err)
	}
	engine, err := policy.New(config, []policy.Tool{{
		Name:        "echo",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"value":{"type":"string"}},"required":["value"],"additionalProperties":false}`),
	}})
	if err != nil {
		t.Fatalf("build synthetic engine: %v", err)
	}
	caller := &blockingCaller{
		started: make(chan struct{}),
		release: make(chan struct{}),
		result: &mcp.CallToolResult{
			Content:           []mcp.Content{&mcp.TextContent{Text: "synthetic"}},
			StructuredContent: map[string]any{"value": "synthetic"},
		},
	}
	handler := toolHandler("echo", engine, runtime, caller, make(chan struct{}, 1), auditLog{})
	request := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{
		Name:      "echo",
		Arguments: json.RawMessage(`{"value":"SYNTHETIC_ALLOWED"}`),
	}}
	firstDone := make(chan *mcp.CallToolResult, 1)
	go func() {
		result, _ := handler(context.Background(), request)
		firstDone <- result
	}()
	select {
	case <-caller.started:
	case <-time.After(time.Second):
		t.Fatal("first upstream call did not start")
	}
	second, err := handler(context.Background(), request)
	if err != nil || second == nil || !second.IsError || caller.calls.Load() != 1 {
		t.Fatal("concurrency limit did not reject the second call before upstream")
	}
	close(caller.release)
	select {
	case result := <-firstDone:
		if result == nil || result.IsError {
			t.Fatal("first upstream call did not complete")
		}
	case <-time.After(time.Second):
		t.Fatal("first upstream call did not finish")
	}

	timeoutCaller := &blockingCaller{
		started: make(chan struct{}),
		release: make(chan struct{}),
		result:  caller.result,
	}
	timeoutHandler := toolHandler("echo", engine, runtime, timeoutCaller, make(chan struct{}, 1), auditLog{})
	timed, err := timeoutHandler(context.Background(), request)
	if err != nil || timed == nil || !timed.IsError || timeoutCaller.calls.Load() != 1 {
		t.Fatal("timed-out upstream call did not return a safe tool error")
	}
}

type blockingCaller struct {
	started chan struct{}
	release chan struct{}
	calls   atomic.Int32
	result  *mcp.CallToolResult
}

func (c *blockingCaller) CallTool(ctx context.Context, _ *mcp.CallToolParams) (*mcp.CallToolResult, error) {
	if c.calls.Add(1) == 1 {
		close(c.started)
	}
	select {
	case <-c.release:
		return c.result, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func loadProxyPolicy(t *testing.T, concurrent int, timeout string) *policy.Config {
	t.Helper()
	dir := t.TempDir()
	rules := `[[rules]]
id = "synthetic-markers"
	regex = "SYNTHETIC_[A-Z_]+_MARKER"
`
	if err := os.WriteFile(filepath.Join(dir, "rules.toml"), []byte(rules), 0600); err != nil {
		t.Fatal(err)
	}
	data := fmt.Sprintf(`version: 1
redaction:
  replacement: "[MASKED]"
  rules_file: rules.toml
tools:
  allow: [echo, protected, custom, fail, environment, client_identity, counter, invalid_output]
  constraints:
    echo:
      type: object
      properties:
        value: {type: string, const: SYNTHETIC_ALLOWED}
      required: [value]
      additionalProperties: false
limits:
  max_concurrent_calls: %d
  call_timeout: %s
audit:
  enabled: true
`, concurrent, timeout)
	configPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(configPath, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := policy.LoadFile(configPath)
	if err != nil {
		t.Fatalf("load synthetic proxy policy: %v", err)
	}
	return config
}

func startProxy(t *testing.T, config *policy.Config, hostEnv []string) (*mcp.ClientSession, *lockedBuffer, func()) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return startProxyWithOptions(t, Options{
		Config:  config,
		Command: []string{executable, "-test.run=^TestProxyChild$", "--", "proxy-child"},
		HostEnv: hostEnv,
	})
}

func startProxyWithOptions(t *testing.T, options Options) (*mcp.ClientSession, *lockedBuffer, func()) {
	return startProxyWithExpectedError(t, options, nil)
}

func startProxyWithExpectedError(t *testing.T, options Options, expected error) (*mcp.ClientSession, *lockedBuffer, func()) {
	t.Helper()
	proxyInput, clientOutput, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	clientInput, proxyOutput, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stderr := &lockedBuffer{}
	done := make(chan error, 1)
	options.Stdin = proxyInput
	options.Stdout = proxyOutput
	options.Stderr = stderr
	options.Version = "test"
	go func() {
		done <- Run(ctx, options)
	}()

	connectCtx, connectCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer connectCancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "synthetic-client", Version: "test"}, &mcp.ClientOptions{
		Capabilities:   &mcp.ClientCapabilities{},
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	session, err := client.Connect(connectCtx, &transport.IO{
		Reader: clientInput,
		Writer: clientOutput,
		Limits: transport.Limits{ReadBytes: 2 << 20, WriteBytes: 2 << 20, ReadDepth: 256, WriteDepth: 256},
	}, nil)
	if err != nil {
		cancel()
		_ = proxyInput.Close()
		_ = proxyOutput.Close()
		_ = clientInput.Close()
		_ = clientOutput.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("proxy did not stop after failed initialization")
		}
		t.Fatalf("connect synthetic client: %v", err)
	}
	closeProxy := func() {
		_ = session.Close()
		cancel()
		_ = proxyInput.Close()
		_ = proxyOutput.Close()
		_ = clientInput.Close()
		_ = clientOutput.Close()
		select {
		case runErr := <-done:
			if !errors.Is(runErr, expected) {
				t.Errorf("proxy returned an error on client shutdown: %v", runErr)
			}
		case <-time.After(10 * time.Second):
			t.Error("proxy did not stop after client shutdown")
		}
	}
	return session, stderr, closeProxy
}

func callProxyTool(t *testing.T, session *mcp.ClientSession, name string, arguments any) *mcp.CallToolResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: arguments})
	if err != nil {
		t.Fatalf("call synthetic tool %q: %v", name, err)
	}
	if result == nil {
		t.Fatalf("tool %q returned no result", name)
	}
	return result
}

func assertPolicyDenied(t *testing.T, result *mcp.CallToolResult) {
	t.Helper()
	if result == nil || !result.IsError || len(result.Content) != 1 {
		t.Fatal("invalid arguments did not produce a policy denial")
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok || text == nil || text.Text != "The requested tool call was not permitted." ||
		encodedResult(t, result) != encodedResult(t, deniedToolResult()) {
		t.Fatal("policy denial was misleading or exposed request data")
	}
}

func encodedResult(t *testing.T, result *mcp.CallToolResult) string {
	t.Helper()
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func structuredString(t *testing.T, result *mcp.CallToolResult, key string) string {
	t.Helper()
	structured, ok := result.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("structured content for %q has type %T", key, result.StructuredContent)
	}
	value, ok := structured[key]
	if !ok {
		t.Fatalf("structured content missing %q", key)
	}
	return fmt.Sprint(value)
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(value []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(value)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
