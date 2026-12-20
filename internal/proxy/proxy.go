// Package proxy assembles the policy, bounded transports, and sanitizer
// into a single-upstream MCP tool proxy.
package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/soulbah/douve/internal/policy"
	"github.com/soulbah/douve/internal/sanitize"
	"github.com/soulbah/douve/internal/transport"
)

var (
	ErrConfig     = errors.New("invalid or unsupported proxy configuration")
	ErrUpstream   = errors.New("upstream session unavailable")
	ErrDownstream = errors.New("downstream session unavailable")
	ErrCatalog    = errors.New("upstream tool catalog unavailable")
)

const (
	frameOverhead   = 64 << 10
	catalogPageSize = 32
	maxCatalogPages = 64
	maxCursorBytes  = 4096
	processGrace    = 200 * time.Millisecond
)

const (
	failureNone uint32 = iota
	failureUpstream
	failureCatalogChanged
	failureUpstreamUnsupportedMessage
	failureDownstreamUnsupportedMessage
)

// Options contains host-controlled settings. Command is an argv vector, never
// shell text. URL and AuthEnv are host-controlled. HostEnv is a trusted snapshot.
type Options struct {
	Config        *policy.Config
	Command       []string
	URL           string
	AuthEnv       string
	Listen        string
	ListenAuthEnv string
	HostEnv       []string
	Stdin         io.ReadCloser
	Stdout        io.WriteCloser
	Stderr        io.Writer
	Version       string
}

type runtimeConfig struct {
	limits       policy.Limits
	transport    transport.Limits
	environment  []string
	sanitizer    *sanitize.Sanitizer
	auditEnabled bool
	bearer       string
	listenBearer string
}

type auditLog struct {
	logger  *slog.Logger
	enabled bool
	counts  *auditCounts
}

type auditCounts struct {
	allowed  atomic.Uint64
	denied   atomic.Uint64
	filtered atomic.Uint64
	failed   atomic.Uint64
	timeout  atomic.Uint64
}

func (a auditLog) event(event, reason, tool string, duration ...time.Duration) {
	if !a.enabled || a.logger == nil {
		return
	}
	if a.counts != nil {
		switch event {
		case "tool_allowed":
			a.counts.allowed.Add(1)
		case "tool_denied", "method_denied":
			a.counts.denied.Add(1)
		case "response_filtered":
			a.counts.filtered.Add(1)
		case "response_rejected", "upstream_error", "protocol_error", "downstream_error", "catalog_error":
			a.counts.failed.Add(1)
		}
		if reason == "call_timeout" {
			a.counts.timeout.Add(1)
		}
	}
	attrs := []any{"event", event}
	if reason != "" {
		attrs = append(attrs, "reason", reason)
	}
	if tool != "" {
		attrs = append(attrs, "tool", tool)
	}
	if len(duration) != 0 && duration[0] > 0 {
		attrs = append(attrs, "duration", duration[0])
	}
	a.logger.Info("douve_event", attrs...)
}

func (a auditLog) stop() {
	if !a.enabled || a.logger == nil || a.counts == nil {
		return
	}
	a.logger.Info("douve_event", "event", "stopped",
		"allowed", a.counts.allowed.Load(), "denied", a.counts.denied.Load(),
		"filtered", a.counts.filtered.Load(), "failed", a.counts.failed.Load(),
		"timeouts", a.counts.timeout.Load())
}

// ValidateConfig checks the policy and runtime limits without connecting.
func ValidateConfig(config *policy.Config, hostEnv []string) error {
	_, err := prepare(config, hostEnv)
	return err
}

// Run connects one host-configured upstream and serves one downstream stdio client.
func Run(ctx context.Context, options Options) error {
	if ctx == nil || options.Stdin == nil || options.Stdout == nil || options.Stderr == nil ||
		(options.URL == "" && (len(options.Command) == 0 || options.Command[0] == "" || options.AuthEnv != "")) ||
		(options.URL != "" && len(options.Command) != 0) {
		return ErrConfig
	}
	for _, part := range options.Command {
		if strings.ContainsRune(part, 0) {
			return ErrConfig
		}
	}
	config, err := prepare(options.Config, options.HostEnv)
	if err != nil {
		return ErrConfig
	}
	if (options.Listen == "") != (options.ListenAuthEnv == "") {
		return ErrConfig
	}
	if options.Listen != "" {
		bearer, err := transport.BearerFromEnvironment(options.ListenAuthEnv, options.HostEnv)
		decodedURL, decodeErr := url.PathUnescape(options.URL)
		if err != nil || len(bearer) < 32 || !transport.ValidListenAddress(options.Listen) ||
			policy.PseudonymKeyConflicts(options.ListenAuthEnv, bearer, options.HostEnv) ||
			decodeErr != nil || strings.Contains(options.URL, bearer) || strings.Contains(decodedURL, bearer) {
			return ErrConfig
		}
		for _, part := range append(slices.Clone(options.Command), config.environment...) {
			if strings.Contains(part, bearer) {
				return ErrConfig
			}
		}
		config.listenBearer = bearer
	}

	lifetime, cancel := context.WithCancel(ctx)
	defer cancel()

	upstreamLimits := transport.Limits{
		ReadBytes:  config.transport.WriteBytes,
		WriteBytes: config.transport.ReadBytes,
		ReadDepth:  config.transport.WriteDepth,
		WriteDepth: config.transport.ReadDepth,
	}
	var upstream mcp.Transport
	// The bounded transports support the legacy request and notification flow.
	// Do not let SDK defaults opt into discovery and subscription streams.
	sessionOptions := &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"}
	var failure atomic.Uint32
	if options.URL != "" {
		bearer, err := transport.BearerFromEnvironment(options.AuthEnv, options.HostEnv)
		if err != nil || policy.PseudonymKeyConflicts(options.AuthEnv, bearer, options.HostEnv) ||
			(config.listenBearer != "" && (options.AuthEnv == options.ListenAuthEnv ||
				bearer != "" && (strings.Contains(bearer, config.listenBearer) || strings.Contains(config.listenBearer, bearer)))) {
			return ErrConfig
		}
		config.bearer = bearer
		upstream = &transport.HTTP{
			Endpoint:      options.URL,
			Bearer:        bearer,
			Lifetime:      lifetime,
			Limits:        upstreamLimits,
			Timeout:       config.limits.CallTimeout,
			MaxConcurrent: config.limits.MaxConcurrentCalls + 1,
			OnFailure: func() {
				failure.CompareAndSwap(failureNone, failureUpstream)
				cancel()
			},
		}
	} else {
		upstream = &transport.Command{
			Lifetime: lifetime,
			Path:     options.Command[0],
			Args:     slices.Clone(options.Command[1:]),
			Env:      slices.Clone(config.environment),
			Limits:   upstreamLimits,
			Grace:    processGrace,
		}
	}

	version := options.Version
	if version == "" {
		version = "dev"
	}
	audit := auditLog{
		logger:  slog.New(slog.NewTextHandler(options.Stderr, nil)),
		enabled: config.auditEnabled,
		counts:  &auditCounts{},
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "douve", Version: version}, &mcp.ClientOptions{
		Capabilities:   &mcp.ClientCapabilities{},
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {
			failure.CompareAndSwap(failureNone, failureCatalogChanged)
			cancel()
		},
	})
	client.AddReceivingMiddleware(upstreamMiddleware(audit, &failure, cancel))

	connectCtx, connectCancel := context.WithTimeout(lifetime, config.limits.CallTimeout)
	upstreamSession, err := client.Connect(connectCtx, upstream, sessionOptions)
	connectCancel()
	if err != nil {
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, transport.ErrInvalidConfig) {
			return ErrConfig
		}
		audit.event("upstream_error", "connect_failed", "")
		return ErrUpstream
	}
	audit.event("started", "", "")
	defer audit.stop()
	result := upstreamSession.InitializeResult()
	if result == nil || result.ProtocolVersion < "2025-03-26" || result.ProtocolVersion > "2025-11-25" ||
		(options.URL != "" && result.Capabilities != nil && result.Capabilities.Tools != nil && result.Capabilities.Tools.ListChanged) {
		_ = upstreamSession.Close()
		audit.event("upstream_error", "unsupported_capabilities", "")
		return ErrUpstream
	}

	return serve(ctx, lifetime, cancel, options, config, audit, upstreamSession, &failure)
}

func prepare(config *policy.Config, hostEnv []string) (runtimeConfig, error) {
	limits, redaction, auditEnabled := config.Settings()
	environment, err := config.Environment(hostEnv)
	if err != nil {
		return runtimeConfig{}, ErrConfig
	}
	privacy, err := config.PrivacySettings(hostEnv)
	if err != nil {
		return runtimeConfig{}, ErrConfig
	}
	frames, err := frameLimits(limits)
	if err != nil {
		return runtimeConfig{}, err
	}
	sanitizer, err := sanitize.New(sanitize.Config{
		Replacement:        redaction.Replacement,
		MaxResponseBytes:   limits.MaxResponseBytes,
		MaxDepth:           limits.MaxDepth,
		MaxConcurrentCalls: limits.MaxConcurrentCalls,
		MaxCatalogTools:    policy.MaxTools,
		SensitiveFields:    redaction.SensitiveFields,
		AdditionalRules:    mapRules(config.AdditionalRules()),
		ProjectFields:      privacy.Project,
		AllowedFields:      privacy.AllowFields,
		MaskFields:         privacy.MaskFields,
		PseudonymFields:    privacy.PseudonymFields,
		PseudonymKey:       privacy.PseudonymKey,
	})
	if err != nil {
		return runtimeConfig{}, ErrConfig
	}
	return runtimeConfig{
		limits:       limits,
		transport:    frames,
		environment:  environment,
		sanitizer:    sanitizer,
		auditEnabled: auditEnabled,
	}, nil
}

func mapRules(rules []policy.CustomRule) []sanitize.CustomRule {
	if len(rules) == 0 {
		return nil
	}
	result := make([]sanitize.CustomRule, 0, len(rules))
	for _, rule := range rules {
		result = append(result, sanitize.CustomRule{ID: rule.ID, Pattern: rule.Pattern})
	}
	return result
}

func frameLimits(limits policy.Limits) (transport.Limits, error) {
	if limits.MaxRequestBytes <= 0 || limits.MaxRequestBytes > transport.MaxFrameBytes-frameOverhead ||
		limits.MaxResponseBytes <= 0 || limits.MaxResponseBytes > transport.MaxFrameBytes-frameOverhead ||
		limits.MaxDepth <= 0 || limits.MaxDepth > 128 ||
		limits.MaxConcurrentCalls <= 0 || limits.MaxConcurrentCalls > 32 ||
		limits.CallTimeout <= 0 {
		return transport.Limits{}, ErrConfig
	}
	depth := limits.MaxDepth + 4
	if depth > transport.MaxJSONDepth {
		return transport.Limits{}, ErrConfig
	}
	return transport.Limits{
		ReadBytes:  limits.MaxRequestBytes + frameOverhead,
		WriteBytes: limits.MaxResponseBytes + frameOverhead,
		ReadDepth:  depth,
		WriteDepth: depth,
	}, nil
}

func serve(
	ctx context.Context,
	lifetime context.Context,
	cancel context.CancelFunc,
	options Options,
	config runtimeConfig,
	audit auditLog,
	upstreamSession *mcp.ClientSession,
	failure *atomic.Uint32,
) (result error) {
	defer func() {
		cancel()
		if err := upstreamSession.Close(); err != nil {
			audit.event("upstream_error", "close_failed", "")
			if result == nil && ctx.Err() == nil {
				result = ErrUpstream
			}
		}
	}()

	go func() {
		_ = upstreamSession.Wait()
		if lifetime.Err() == nil {
			failure.CompareAndSwap(failureNone, failureUpstream)
			cancel()
		}
	}()

	tools, engine, err := discover(lifetime, upstreamSession, options.Config, config, audit)
	if err != nil {
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if state := failure.Load(); state == failureUpstream || state == failureCatalogChanged || state == failureUpstreamUnsupportedMessage {
			return ErrUpstream
		}
		audit.event("catalog_error", "discovery_failed", "")
		return ErrCatalog
	}

	sessionID := ""
	if options.Listen != "" {
		sessionID = rand.Text()
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "douve", Version: versionOrDev(options.Version)}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
		PageSize:     catalogPageSize,
		GetSessionID: func() string { return sessionID },
	})
	semaphore := make(chan struct{}, config.limits.MaxConcurrentCalls)
	for _, tool := range tools {
		name := tool.Name
		server.AddTool(tool, toolHandler(
			name,
			engine,
			config,
			upstreamSession,
			semaphore,
			audit,
		))
	}
	server.AddReceivingMiddleware(downstreamMiddleware(engine, audit, failure, cancel))

	if options.Listen != "" {
		err = transport.ServeLocalHTTP(lifetime, transport.LocalHTTPOptions{
			Address: options.Listen, Bearer: config.listenBearer, SessionID: sessionID,
			Server: server, Limits: config.transport, Timeout: config.limits.CallTimeout,
			MaxConcurrent: config.limits.MaxConcurrentCalls, OnClose: cancel,
		})
	} else {
		err = server.Run(lifetime, &transport.IO{
			Reader: options.Stdin,
			Writer: options.Stdout,
			Limits: config.transport,
		})
	}
	state := failure.Load()
	if state == failureUpstream || state == failureCatalogChanged || state == failureUpstreamUnsupportedMessage {
		audit.event("upstream_error", "session_closed", "")
		return ErrUpstream
	}
	if state == failureDownstreamUnsupportedMessage {
		audit.event("downstream_error", "unsupported_notification", "")
		return ErrDownstream
	}
	if ctx.Err() != nil {
		return nil
	}
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, mcp.ErrConnectionClosed) || errors.Is(err, context.Canceled) {
		return nil
	}
	audit.event("downstream_error", "session_failed", "")
	return ErrDownstream
}

func discover(
	ctx context.Context,
	session *mcp.ClientSession,
	config *policy.Config,
	runtime runtimeConfig,
	audit auditLog,
) ([]*mcp.Tool, *policy.Engine, error) {
	listCtx, cancel := context.WithTimeout(ctx, runtime.limits.CallTimeout)
	defer cancel()

	allTools := make([]*mcp.Tool, 0)
	totalBytes := 0
	cursor := ""
	seenCursors := make(map[string]struct{})
	for page := 0; page < maxCatalogPages; page++ {
		params := &mcp.ListToolsParams{}
		if cursor != "" {
			params.Cursor = cursor
		}
		result, err := session.ListTools(listCtx, params)
		if err != nil || result == nil || len(result.Tools) > policy.MaxTools-len(allTools) {
			return nil, nil, ErrCatalog
		}
		encoded, err := json.Marshal(result)
		if err != nil || len(encoded) > policy.MaxCatalogBytes-totalBytes {
			return nil, nil, ErrCatalog
		}
		totalBytes += len(encoded)
		for _, tool := range result.Tools {
			if tool == nil {
				return nil, nil, ErrCatalog
			}
			allTools = append(allTools, tool)
		}
		if len(result.NextCursor) > maxCursorBytes {
			return nil, nil, ErrCatalog
		}
		if result.NextCursor == "" {
			cursor = ""
			break
		}
		if len(result.Tools) == 0 {
			return nil, nil, ErrCatalog
		}
		if _, exists := seenCursors[result.NextCursor]; exists {
			return nil, nil, ErrCatalog
		}
		seenCursors[result.NextCursor] = struct{}{}
		cursor = result.NextCursor
	}
	if cursor != "" {
		return nil, nil, ErrCatalog
	}

	catalog, err := policy.SDKCatalog(allTools)
	if err != nil {
		return nil, nil, ErrCatalog
	}
	filter, err := policy.New(config, catalog)
	if err != nil {
		return nil, nil, ErrCatalog
	}
	allowed := make([]*mcp.Tool, 0, len(filter.Names()))
	for _, tool := range allTools {
		if filter.Allowed(tool.Name) {
			allowed = append(allowed, tool)
		}
	}
	safeCatalog, err := runtime.sanitizer.SanitizeToolCatalog(ctx, &mcp.ListToolsResult{Tools: allowed})
	if err != nil || containsCredential(safeCatalog, runtime.bearer) || containsCredential(safeCatalog, runtime.listenBearer) {
		return nil, nil, ErrCatalog
	}
	safeSchemas, err := policy.SDKCatalog(safeCatalog.Tools)
	if err != nil {
		return nil, nil, ErrCatalog
	}
	engine, err := policy.New(config, safeSchemas)
	if err != nil {
		return nil, nil, ErrCatalog
	}
	audit.event("catalog_ready", "", "")
	return safeCatalog.Tools, engine, nil
}

func toolHandler(
	name string,
	engine *policy.Engine,
	config runtimeConfig,
	upstream upstreamToolCaller,
	semaphore chan struct{},
	audit auditLog,
) mcp.ToolHandler {
	return func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		started := time.Now()
		if request == nil || request.Params == nil || request.Params.Name != name || !engine.Allowed(name) {
			audit.event("tool_denied", "invalid_request", name, time.Since(started))
			return sanitize.SafeToolErrorResult(), nil
		}
		select {
		case semaphore <- struct{}{}:
			defer func() { <-semaphore }()
		default:
			audit.event("tool_denied", "concurrency_limit", name, time.Since(started))
			return sanitize.SafeToolErrorResult(), nil
		}

		callCtx, cancel := context.WithTimeout(ctx, config.limits.CallTimeout)
		defer cancel()
		raw := request.Params.Arguments
		if len(raw) > config.limits.MaxRequestBytes {
			audit.event("tool_denied", "request_limit", name, time.Since(started))
			return sanitize.SafeToolErrorResult(), nil
		}
		raw = bytes.Clone(raw)
		if err := engine.ValidateCall(name, raw); err != nil {
			audit.event("tool_denied", "invalid_arguments", name, time.Since(started))
			return sanitize.SafeToolErrorResult(), nil
		}

		audit.event("tool_allowed", "", name, time.Since(started))
		result, err := upstream.CallTool(callCtx, &mcp.CallToolParams{
			Name:      name,
			Arguments: json.RawMessage(raw),
		})
		if err != nil {
			reason := "call_failed"
			if errors.Is(callCtx.Err(), context.DeadlineExceeded) {
				reason = "call_timeout"
			}
			audit.event("upstream_error", reason, name, time.Since(started))
			return sanitize.SafeToolErrorResult(), nil
		}
		if result == nil {
			audit.event("response_rejected", "empty_result", name, time.Since(started))
			return sanitize.SafeToolErrorResult(), nil
		}
		if result.IsError {
			audit.event("upstream_error", "tool_error", name, time.Since(started))
		}

		var validator sanitize.OutputSchemaValidator
		if engine.HasOutputSchema(name) {
			validator = schemaValidator{engine: engine, name: name}
		}
		safe, err := config.sanitizer.SanitizeToolResult(callCtx, result, validator)
		if err != nil {
			audit.event("response_rejected", "sanitization_failed", name, time.Since(started))
			return sanitize.SafeToolErrorResult(), nil
		}
		if safe.IsError && !hasErrorText(safe) {
			audit.event("response_rejected", "empty_tool_error", name, time.Since(started))
			return sanitize.SafeToolErrorResult(), nil
		}
		if containsCredential(safe, config.bearer) || containsCredential(safe, config.listenBearer) {
			audit.event("response_rejected", "credential_detected", name, time.Since(started))
			return sanitize.SafeToolErrorResult(), nil
		}
		audit.event("response_filtered", "", name, time.Since(started))
		audit.event("tool_call", "completed", name, time.Since(started))
		return safe, nil
	}
}

func hasErrorText(result *mcp.CallToolResult) bool {
	for _, content := range result.Content {
		if text, ok := content.(*mcp.TextContent); ok && text != nil && strings.TrimSpace(text.Text) != "" {
			return true
		}
	}
	return false
}

func containsCredential(value any, bearer string) bool {
	if bearer == "" {
		return false
	}
	data, err := json.Marshal(value)
	return err != nil || transport.ContainsBearer(data, bearer)
}

type upstreamToolCaller interface {
	CallTool(context.Context, *mcp.CallToolParams) (*mcp.CallToolResult, error)
}

type schemaValidator struct {
	engine *policy.Engine
	name   string
}

func (v schemaValidator) Validate(value any) error {
	return v.engine.ValidateSDKOutput(v.name, value)
}

func upstreamMiddleware(audit auditLog, failure *atomic.Uint32, cancel context.CancelFunc) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, request mcp.Request) (mcp.Result, error) {
			switch method {
			case "ping":
				result, err := next(ctx, method, request)
				if err != nil {
					audit.event("upstream_error", "sdk_request_failed", "")
					return nil, sanitize.SafeProtocolError()
				}
				return result, nil
			case "notifications/tools/list_changed":
				result, err := next(ctx, method, request)
				if err != nil {
					audit.event("catalog_error", "catalog_changed", "")
					cancel()
					return nil, sanitize.SafeProtocolError()
				}
				return result, nil
			default:
				notification := request == nil || !request.GetID().IsValid()
				audit.event("upstream_error", "unsupported_message", "")
				failure.CompareAndSwap(failureNone, failureUpstreamUnsupportedMessage)
				cancel()
				if notification {
					return nil, nil
				}
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "Unsupported MCP method."}
			}
		}
	}
}

func downstreamMiddleware(
	engine *policy.Engine,
	audit auditLog,
	failure *atomic.Uint32,
	cancel context.CancelFunc,
) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, request mcp.Request) (mcp.Result, error) {
			switch method {
			case "initialize", "notifications/initialized", "notifications/cancelled", "ping", "tools/list":
			case "tools/call":
				call, ok := request.(*mcp.CallToolRequest)
				if !ok || call.Params == nil {
					audit.event("tool_denied", "invalid_request", "")
					return nil, sanitize.SafeProtocolError()
				}
				if !engine.Allowed(call.Params.Name) {
					audit.event("tool_denied", "not_permitted", "")
					return deniedToolResult(), nil
				}
				if len(call.Params.InputResponses) != 0 || call.Params.RequestState != "" {
					audit.event("tool_denied", "unsupported_input_flow", call.Params.Name)
					return deniedToolResult(), nil
				}
			default:
				notification := request == nil || !request.GetID().IsValid()
				audit.event("method_denied", "unsupported_method", "")
				if notification {
					failure.CompareAndSwap(failureNone, failureDownstreamUnsupportedMessage)
					cancel()
					return nil, nil
				}
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "Unsupported MCP method."}
			}
			result, err := next(ctx, method, request)
			if err != nil {
				audit.event("protocol_error", "sdk_request_failed", "")
				return nil, sanitize.SafeProtocolError()
			}
			return result, nil
		}
	}
}

func deniedToolResult() *mcp.CallToolResult {
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: "The requested tool call was not permitted."}},
	}
}

func versionOrDev(version string) string {
	if version == "" {
		return "dev"
	}
	return version
}
