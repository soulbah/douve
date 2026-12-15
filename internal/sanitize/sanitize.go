// Package sanitize provides bounded, fail-closed sanitization for MCP tool
// results and tool catalog metadata.
package sanitize

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/redact"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultMaxResponseBytes = 1 << 20
	maxMaxResponseBytes     = 16 << 20
	defaultMaxDepth         = 64
	maxMaxDepth             = 128
	defaultMaxConcurrent    = 4
	maxMaxConcurrent        = 32
	defaultMaxSpanMatches   = 4096
	maxMaxSpanMatches       = 65536
	defaultMaxCatalogTools  = 256
	maxMaxCatalogTools      = 4096
	maxCustomRules          = 64
	maxCustomRuleBytes      = 4096
	maxReplacementBytes     = 64
)

const (
	safeFailureMessage = "The upstream response was blocked because it could not be sanitized safely."
	defaultReplacement = "[REDACTED]"
)

var (
	// ErrRejected is returned whenever untrusted data cannot be made safe.
	// Its message is deliberately independent of the rejected input.
	ErrRejected = errors.New("response rejected by sanitizer")
	ErrConfig   = errors.New("invalid sanitizer configuration")

	fieldNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
	ruleIDPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

var builtInSensitiveFields = []string{
	"password",
	"passwd",
	"passphrase",
	"secret",
	"credential",
	"credentials",
	"token",
	"access_token",
	"refresh_token",
	"api_key",
	"client_secret",
	"authorization",
	"private_key",
}

var builtInSensitiveURLFields = []string{
	"signed_url",
	"presigned_url",
}

// Config contains additive sanitizer settings. Zero limits select bounded
// defaults; no setting disables built-in detection or contextual protections.
type Config struct {
	Replacement        string
	MaxResponseBytes   int
	MaxDepth           int
	MaxConcurrentCalls int
	MaxSpanMatches     int
	MaxCatalogTools    int
	SensitiveFields    []string
	SensitiveURLFields []string
	AdditionalRules    []CustomRule
	ProjectFields      bool
	AllowedFields      []string
	MaskFields         []string
	PseudonymFields    []string
	PseudonymKey       []byte
}

// CustomRule adds one Betterleaks expression without replacing or composing
// with the embedded default rule set.
type CustomRule struct {
	ID      string
	Pattern string
}

// OutputSchemaValidator is supplied by the policy assembler. A validator
// failure rejects the complete result without exposing its diagnostic.
type OutputSchemaValidator interface {
	Validate(any) error
}

type stringRedactor interface {
	String(string) (string, error)
}

type Sanitizer struct {
	replacement        string
	maxResponseBytes   int
	maxDepth           int
	maxConcurrentCalls int
	maxSpanMatches     int
	maxCatalogTools    int
	sensitiveFields    map[string]struct{}
	sensitiveURLFields map[string]struct{}
	defaultRedactor    stringRedactor
	additionalRedactor stringRedactor
	additionalScanner  *scan.Scanner
	privacy            privacyRules
	calls              chan struct{}
}

// New constructs the Betterleaks detectors once, with regexes precompiled.
func New(cfg Config) (*Sanitizer, error) {
	var err error
	cfg.MaxResponseBytes, err = boundedDefault(cfg.MaxResponseBytes, defaultMaxResponseBytes, maxMaxResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: response byte limit", ErrConfig)
	}
	cfg.MaxDepth, err = boundedDefault(cfg.MaxDepth, defaultMaxDepth, maxMaxDepth)
	if err != nil {
		return nil, fmt.Errorf("%w: nesting depth", ErrConfig)
	}
	cfg.MaxConcurrentCalls, err = boundedDefault(cfg.MaxConcurrentCalls, defaultMaxConcurrent, maxMaxConcurrent)
	if err != nil {
		return nil, fmt.Errorf("%w: concurrent call limit", ErrConfig)
	}
	cfg.MaxSpanMatches, err = boundedDefault(cfg.MaxSpanMatches, defaultMaxSpanMatches, maxMaxSpanMatches)
	if err != nil {
		return nil, fmt.Errorf("%w: scanner match limit", ErrConfig)
	}
	cfg.MaxCatalogTools, err = boundedDefault(cfg.MaxCatalogTools, defaultMaxCatalogTools, maxMaxCatalogTools)
	if err != nil {
		return nil, fmt.Errorf("%w: catalog tool limit", ErrConfig)
	}

	replacement := cfg.Replacement
	if replacement == "" {
		replacement = defaultReplacement
	}
	if len(replacement) > maxReplacementBytes || !utf8.ValidString(replacement) {
		return nil, fmt.Errorf("%w: replacement", ErrConfig)
	}

	sensitiveFields, err := buildFieldSet(builtInSensitiveFields, cfg.SensitiveFields)
	if err != nil {
		return nil, fmt.Errorf("%w: sensitive field names", ErrConfig)
	}
	sensitiveURLFields, err := buildFieldSet(builtInSensitiveURLFields, cfg.SensitiveURLFields)
	if err != nil {
		return nil, fmt.Errorf("%w: sensitive URL field names", ErrConfig)
	}
	privacy, err := newPrivacyRules(cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: privacy settings", ErrConfig)
	}

	if len(cfg.AdditionalRules) > maxCustomRules {
		return nil, fmt.Errorf("%w: too many additional rules", ErrConfig)
	}
	customRules := make([]config.Rule, 0, len(cfg.AdditionalRules))
	seenRuleIDs := make(map[string]struct{}, len(cfg.AdditionalRules))
	for _, rule := range cfg.AdditionalRules {
		if len(rule.ID) > 128 || !ruleIDPattern.MatchString(rule.ID) || rule.Pattern == "" || len(rule.Pattern) > maxCustomRuleBytes {
			return nil, fmt.Errorf("%w: additional rule definition", ErrConfig)
		}
		if _, exists := seenRuleIDs[rule.ID]; exists {
			return nil, fmt.Errorf("%w: duplicate additional rule identifier", ErrConfig)
		}
		seenRuleIDs[rule.ID] = struct{}{}
		customRules = append(customRules, config.Rule{ID: rule.ID, Regex: rule.Pattern})
	}

	scannerOptions := []redact.Option{
		redact.WithPrecompile(),
		redact.WithReplacement(replacement),
		redact.WithMaxDecodeDepth(5),
		redact.WithMaxSpanMatches(cfg.MaxSpanMatches),
		redact.WithWorkers(1),
	}
	defaultScanner, err := redact.New(scannerOptions...)
	if err != nil {
		return nil, fmt.Errorf("%w: initialize default detector", ErrConfig)
	}

	var additionalScanner stringRedactor
	var customScanner *scan.Scanner
	if len(customRules) != 0 {
		customConfig := &config.Config{Rules: customRules}
		additionalOptions := append([]redact.Option{redact.WithConfig(customConfig)}, scannerOptions...)
		additionalScanner, err = redact.New(additionalOptions...)
		if err != nil {
			return nil, fmt.Errorf("%w: initialize additional detector", ErrConfig)
		}
		customScanner, err = scan.New(customConfig,
			scan.WithPrecompile(),
			scan.WithMaxDecodeDepth(5),
			scan.WithMaxSpanMatches(cfg.MaxSpanMatches),
			scan.WithWorkers(1),
			scan.WithAllowSignatures(),
		)
		if err != nil {
			return nil, fmt.Errorf("%w: initialize additional detector", ErrConfig)
		}
	}

	return &Sanitizer{
		replacement:        replacement,
		maxResponseBytes:   cfg.MaxResponseBytes,
		maxDepth:           cfg.MaxDepth,
		maxConcurrentCalls: cfg.MaxConcurrentCalls,
		maxSpanMatches:     cfg.MaxSpanMatches,
		maxCatalogTools:    cfg.MaxCatalogTools,
		sensitiveFields:    sensitiveFields,
		sensitiveURLFields: sensitiveURLFields,
		defaultRedactor:    defaultScanner,
		additionalRedactor: additionalScanner,
		additionalScanner:  customScanner,
		privacy:            privacy,
		calls:              make(chan struct{}, cfg.MaxConcurrentCalls),
	}, nil
}

// SanitizeToolResult returns a fresh, safe SDK result. The validator must come
// from trusted policy assembly when the selected tool declares outputSchema.
func (s *Sanitizer) SanitizeToolResult(ctx context.Context, input *mcp.CallToolResult, validator OutputSchemaValidator) (*mcp.CallToolResult, error) {
	release, err := s.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if input == nil {
		return nil, ErrRejected
	}

	budget := newBudget(s.maxResponseBytes, s.maxDepth)
	secrets := newSecretSet(s.maxSpanMatches)
	business := newBusinessValues(s.maxSpanMatches)
	if len(input.Meta) != 0 {
		meta, err := cloneJSON(map[string]any(input.Meta), 1, budget)
		if err != nil {
			return nil, ErrRejected
		}
		if err := s.collectSecrets(meta, false, 1, secrets); err != nil {
			return nil, ErrRejected
		}
		if err := s.collectBusiness(meta, true, 1, secrets, business); err != nil {
			return nil, ErrRejected
		}
	}
	if input.RequestState != "" {
		if err := budget.addString(input.RequestState); err != nil {
			return nil, ErrRejected
		}
		return nil, ErrRejected
	}
	if len(input.InputRequests) != 0 || input.NeedsInput() {
		return nil, ErrRejected
	}
	if len(input.Content) > budget.maxNodes {
		return nil, ErrRejected
	}

	prepared := make([]textPayload, 0, len(input.Content))
	for _, item := range input.Content {
		text, ok := item.(*mcp.TextContent)
		if !ok || text == nil {
			return nil, ErrRejected
		}
		if err := budget.addString(text.Text); err != nil {
			return nil, ErrRejected
		}
		if len(text.Meta) != 0 {
			meta, err := cloneJSON(map[string]any(text.Meta), 1, budget)
			if err != nil {
				return nil, ErrRejected
			}
			if err := s.collectSecrets(meta, false, 1, secrets); err != nil {
				return nil, ErrRejected
			}
			if err := s.collectBusiness(meta, true, 1, secrets, business); err != nil {
				return nil, ErrRejected
			}
		}
		if text.Annotations != nil {
			if err := budget.addString(text.Annotations.LastModified); err != nil {
				return nil, ErrRejected
			}
			if err := s.collectStringSecrets(text.Annotations.LastModified, secrets); err != nil {
				return nil, ErrRejected
			}
			if err := s.collectBusinessText(text.Annotations.LastModified, secrets, business); err != nil {
				return nil, ErrRejected
			}
			if len(text.Annotations.Audience) > budget.maxNodes {
				return nil, ErrRejected
			}
			for _, audience := range text.Annotations.Audience {
				value := string(audience)
				if err := budget.addString(value); err != nil {
					return nil, ErrRejected
				}
				if err := s.collectStringSecrets(value, secrets); err != nil {
					return nil, ErrRejected
				}
				if err := s.collectBusinessText(value, secrets, business); err != nil {
					return nil, ErrRejected
				}
			}
		}
		payload, err := s.prepareText(text.Text)
		if err != nil {
			return nil, ErrRejected
		}
		prepared = append(prepared, payload)
	}

	var structured any
	if input.StructuredContent != nil {
		structured, err = cloneJSON(input.StructuredContent, 1, budget)
		if err != nil {
			return nil, ErrRejected
		}
		if _, ok := structured.(map[string]any); !ok {
			return nil, ErrRejected
		}
	}

	if structured != nil {
		if err := s.collectSecrets(structured, false, 1, secrets); err != nil {
			return nil, ErrRejected
		}
		if err := s.collectBusiness(structured, true, 1, secrets, business); err != nil {
			return nil, ErrRejected
		}
	}
	for _, payload := range prepared {
		for _, secret := range payload.customSecrets {
			secrets.add(secret)
		}
		if payload.kind != textPlain {
			if err := s.collectSecrets(payload.value, false, 1, secrets); err != nil {
				return nil, ErrRejected
			}
			if err := s.collectBusiness(payload.value, true, 1, secrets, business); err != nil {
				return nil, ErrRejected
			}
		} else {
			if s.privacy.project {
				return nil, ErrRejected
			}
			if err := s.collectBusinessText(payload.raw, secrets, business); err != nil {
				return nil, ErrRejected
			}
		}
		if err := s.collectStringSecrets(payload.raw, secrets); err != nil {
			return nil, ErrRejected
		}
	}
	if err := secrets.prepare(s.replacement); err != nil {
		return nil, ErrRejected
	}
	if len(business.values) != 0 {
		if err := s.prepareBusiness(business, secrets); err != nil {
			return nil, ErrRejected
		}
	}

	safe := &mcp.CallToolResult{IsError: input.IsError}
	if structured != nil {
		safe.StructuredContent, err = s.transformValue(structured, false, 1, secrets)
		if err != nil {
			return nil, ErrRejected
		}
	}
	for _, payload := range prepared {
		text, err := s.transformText(payload, secrets)
		if err != nil {
			return nil, ErrRejected
		}
		safe.Content = append(safe.Content, &mcp.TextContent{Text: text})
	}

	outputBudget := newBudget(s.maxResponseBytes, s.maxDepth)
	if safe.StructuredContent != nil {
		if err := measureJSON(safe.StructuredContent, 1, outputBudget); err != nil {
			return nil, ErrRejected
		}
	}
	for _, item := range safe.Content {
		text := item.(*mcp.TextContent)
		if err := outputBudget.addString(text.Text); err != nil {
			return nil, ErrRejected
		}
	}
	if !safe.IsError && validator != nil && validator.Validate(safe.StructuredContent) != nil {
		return nil, ErrRejected
	}
	if ctx.Err() != nil {
		return nil, ErrRejected
	}
	return safe, nil
}

// SafeToolErrorResult creates a generic tool error for callers that need to
// replace a rejected result. It never includes upstream error details.
func SafeToolErrorResult() *mcp.CallToolResult {
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: safeFailureMessage}},
	}
}

// SafeProtocolError creates a generic JSON-RPC error with no upstream data.
func SafeProtocolError() *jsonrpc.Error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: safeFailureMessage}
}

func (s *Sanitizer) acquire(ctx context.Context) (func(), error) {
	if s == nil || ctx == nil || s.calls == nil {
		return nil, ErrRejected
	}
	if ctx.Err() != nil {
		return nil, ErrRejected
	}
	select {
	case s.calls <- struct{}{}:
		if ctx.Err() != nil {
			<-s.calls
			return nil, ErrRejected
		}
		return func() { <-s.calls }, nil
	case <-ctx.Done():
		return nil, ErrRejected
	}
}

func boundedDefault(value, fallback, maximum int) (int, error) {
	if value == 0 {
		return fallback, nil
	}
	if value < 1 || value > maximum {
		return 0, errors.New("out of range")
	}
	return value, nil
}

func buildFieldSet(defaults, additions []string) (map[string]struct{}, error) {
	if len(additions) > 64 {
		return nil, errors.New("too many field names")
	}
	fields := make(map[string]struct{}, len(defaults)+len(additions))
	for _, field := range append(append([]string(nil), defaults...), additions...) {
		if len(field) > 128 || !fieldNamePattern.MatchString(field) {
			return nil, errors.New("invalid field name")
		}
		fields[normalizeField(field)] = struct{}{}
	}
	return fields, nil
}

func (s *Sanitizer) redactString(input string) (string, error) {
	if s == nil || s.defaultRedactor == nil {
		return "", ErrRejected
	}
	output, err := s.defaultRedactor.String(input)
	if err != nil {
		return "", ErrRejected
	}
	if s.additionalRedactor != nil {
		output, err = s.additionalRedactor.String(output)
		if err != nil {
			return "", ErrRejected
		}
	}
	return output, nil
}

func (s *Sanitizer) collectSecrets(value any, sensitive bool, depth int, secrets *secretSet) error {
	if depth > s.maxDepth {
		return ErrRejected
	}
	switch current := value.(type) {
	case string:
		if sensitive {
			secrets.add(current)
		}
		return s.collectStringSecrets(current, secrets)
	case []any:
		for _, item := range current {
			if err := s.collectSecrets(item, sensitive, depth+1, secrets); err != nil {
				return err
			}
		}
	case map[string]any:
		kindIsSecret, err := mapKindIsSecret(current)
		if err != nil {
			return err
		}
		diffSensitive, hasDiff, err := s.diffSensitivity(current, sensitive)
		if err != nil {
			return err
		}
		diffValuesSensitive := hasDiff && diffSensitive && !sensitive
		envSensitive, err := s.envValueSensitive(current)
		if err != nil {
			return err
		}
		for key, child := range current {
			childSensitive := sensitive || s.isSensitiveField(key) || s.isSensitiveURLField(key)
			if diffValuesSensitive && (key == "oldValue" || key == "newValue") {
				childSensitive = true
			}
			if kindIsSecret && (key == "data" || key == "stringData") {
				childSensitive = true
			}
			if envSensitive && key == "value" {
				childSensitive = true
			}
			if err := s.collectSecrets(child, childSensitive, depth+1, secrets); err != nil {
				return err
			}
		}
	default:
		if sensitive {
			secrets.add(scalarSecret(current))
		}
	}
	if secrets.overflow {
		return ErrRejected
	}
	return nil
}

func (s *Sanitizer) transformValue(value any, sensitive bool, depth int, secrets *secretSet) (any, error) {
	if depth > s.maxDepth {
		return nil, ErrRejected
	}
	switch current := value.(type) {
	case string:
		if sensitive {
			return s.replacement, nil
		}
		return s.sanitizeString(current, secrets)
	case []any:
		result := make([]any, len(current))
		for i, item := range current {
			transformed, err := s.transformValue(item, sensitive, depth+1, secrets)
			if err != nil {
				return nil, err
			}
			result[i] = transformed
		}
		return result, nil
	case map[string]any:
		kindIsSecret, err := mapKindIsSecret(current)
		if err != nil {
			return nil, err
		}
		diffSensitive, hasDiff, err := s.diffSensitivity(current, sensitive)
		if err != nil {
			return nil, err
		}
		diffValuesSensitive := hasDiff && diffSensitive && !sensitive
		envSensitive, err := s.envValueSensitive(current)
		if err != nil {
			return nil, err
		}
		result := make(map[string]any, len(current))
		for key, child := range current {
			if s.privacy.project && !s.privacy.allowed[key] {
				continue
			}
			safeKey, err := s.sanitizeString(key, secrets)
			if err != nil || safeKey != key || secrets.containsIn(key) {
				return nil, ErrRejected
			}
			childSensitive := sensitive || s.isSensitiveField(key) || s.isSensitiveURLField(key) || s.privacy.mask[key]
			if diffValuesSensitive && (key == "oldValue" || key == "newValue") {
				childSensitive = true
			}
			if kindIsSecret && (key == "data" || key == "stringData") {
				childSensitive = true
			}
			if envSensitive && key == "value" {
				childSensitive = true
			}
			transformed, err := s.transformValue(child, childSensitive, depth+1, secrets)
			if err != nil {
				return nil, err
			}
			result[key] = transformed
		}
		return result, nil
	default:
		if sensitive {
			if value == nil {
				return nil, nil
			}
			return s.replacement, nil
		}
		if _, found := secrets.seen[scalarSecret(value)]; found {
			return s.replacement, nil
		}
		if secrets.business != nil {
			original := scalarSecret(value)
			if _, found := secrets.business.values[original]; found {
				return s.sanitizeString(original, secrets)
			}
		}
		return value, nil
	}
}

func (s *Sanitizer) sanitizeString(input string, secrets *secretSet) (string, error) {
	if !utf8.ValidString(input) {
		return "", ErrRejected
	}
	output, err := s.maskCapabilityURLs(input, secrets)
	if err != nil {
		return "", err
	}
	output, err = s.maskAssignments(output)
	if err != nil {
		return "", err
	}
	if output != input && s.additionalScanner != nil {
		matches, err := s.additionalScanner.ScanSpans(context.Background(), sources.Fragment{Raw: input})
		if err != nil || len(matches) != 0 {
			return "", ErrRejected
		}
	}
	output, err = replaceKnownSecrets(output, secrets, s.replacement, s.maxResponseBytes)
	if err != nil {
		return "", err
	}
	output, err = s.redactString(output)
	if err != nil {
		return "", err
	}
	if secrets.business != nil {
		return secrets.business.replace(output, s.maxResponseBytes)
	}
	return output, nil
}

func (s *Sanitizer) isSensitiveField(name string) bool {
	return sensitiveField(name, s.sensitiveFields)
}

func (s *Sanitizer) isSensitiveURLField(name string) bool {
	_, ok := s.sensitiveURLFields[normalizeField(name)]
	return ok
}
