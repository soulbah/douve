// Package policy parses host-controlled policies and validates MCP tool data.
// It is not a proxy or a complete security boundary.
package policy

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	blconfig "github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/redact"
	"go.yaml.in/yaml/v3"
)

const (
	maxConfigBytes = 1 << 20
	maxConfigDepth = 64
	maxSchemaBytes = 1 << 20
	maxYAMLOpeners = 4096
	maxRulesBytes  = 1 << 20
)

var (
	ErrConfig      = errors.New("invalid policy configuration")
	ErrCustomRules = errors.New("invalid custom redaction rules")
	envName        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	toolName       = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	ruleID         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	jsonNum        = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)
)

var defaultSensitiveFields = []string{
	"password", "passwd", "token", "access_token", "refresh_token",
	"api_key", "client_secret", "authorization", "private_key",
}

type Limits struct {
	MaxResponseBytes   int
	MaxRequestBytes    int
	MaxDepth           int
	MaxConcurrentCalls int
	CallTimeout        time.Duration
}

type Redaction struct {
	Replacement     string
	SensitiveFields []string
}

type CustomRule struct {
	ID      string
	Pattern string
}

// Config is immutable after loading. A nil Config means no policy is loaded.
type Config struct {
	loaded      bool
	allow       map[string]bool
	constraints map[string]*compiledSchema
	passEnv     []string
	redaction   Redaction
	privacy     Privacy
	customRules []CustomRule
	rulesFile   string
	limits      Limits
	audit       bool
}

func defaults() *Config {
	return &Config{
		loaded:      true,
		allow:       map[string]bool{},
		constraints: map[string]*compiledSchema{},
		redaction:   Redaction{Replacement: "[REDACTED]", SensitiveFields: slices.Clone(defaultSensitiveFields)},
		limits: Limits{
			MaxResponseBytes: 1048576, MaxRequestBytes: 262144,
			MaxDepth: 64, MaxConcurrentCalls: 4, CallTimeout: 60 * time.Second,
		},
		audit: true,
	}
}

// DefaultLimits returns limits for the unconfigured mode.
func DefaultLimits() Limits { return defaults().limits }

// Settings returns copies of the validated configuration settings. A nil
// receiver returns the defaults used in the unconfigured mode.
func (c *Config) Settings() (Limits, Redaction, bool) {
	if c == nil {
		c = defaults()
	}
	r := c.redaction
	r.SensitiveFields = slices.Clone(r.SensitiveFields)
	return c.limits, r, c.audit
}

// NewRedactor initializes the default Betterleaks rules once at assembly.
func (c *Config) NewRedactor() (*redact.Redactor, error) {
	if c != nil && !c.loaded {
		return nil, ErrConfig
	}
	_, settings, _ := c.Settings()
	options := []redact.Option{redact.WithPrecompile(), redact.WithReplacement(settings.Replacement)}
	if c != nil && len(c.customRules) != 0 {
		combined, err := blconfig.Default()
		if err != nil {
			return nil, errors.New("redactor initialization failed")
		}
		for _, rule := range c.customRules {
			combined.Rules = append(combined.Rules, blconfig.Rule{ID: rule.ID, Regex: rule.Pattern})
		}
		options = append([]redact.Option{redact.WithConfig(combined)}, options...)
	}
	r, err := redact.New(options...)
	if err != nil {
		return nil, errors.New("redactor initialization failed")
	}
	return r, nil
}

// AdditionalRules returns a copy of the validated rules loaded from rules_file.
func (c *Config) AdditionalRules() []CustomRule {
	if c == nil {
		return nil
	}
	return slices.Clone(c.customRules)
}

// Environment selects only the minimal execution environment and pass_env.
// The supplied environment must come from the trusted host, not an MCP call.
func (c *Config) Environment(host []string) ([]string, error) {
	if c != nil && !c.loaded {
		return nil, ErrConfig
	}
	allowed := map[string]bool{"PATH": true, "HOME": true, "TMPDIR": true, "TMP": true, "TEMP": true, "LANG": true, "LANGUAGE": true}
	if runtime.GOOS == "windows" {
		allowed["SYSTEMROOT"] = true
	}
	if c != nil {
		for _, name := range c.passEnv {
			if runtime.GOOS == "windows" {
				name = strings.ToUpper(name)
			}
			allowed[name] = true
		}
	}
	var pseudonymKey string
	var rawPseudonymKey string
	if c != nil && len(c.privacy.PseudonymFields) != 0 {
		for _, entry := range host {
			name, value, ok := strings.Cut(entry, "=")
			if ok && sameEnvName(name, pseudonymKeyEnv) {
				pseudonymKey = value
			}
		}
		if key, err := base64.StdEncoding.Strict().DecodeString(pseudonymKey); err == nil && len(key) == 32 {
			rawPseudonymKey = string(key)
		}
	}
	seen := map[string]bool{}
	var result []string
	for _, entry := range host {
		// Windows may expose per-drive working directories as =C:=... entries.
		// They are not ordinary environment variables and are not forwarded.
		if runtime.GOOS == "windows" && len(entry) >= 4 && entry[0] == '=' && entry[2:4] == ":=" &&
			(entry[1] >= 'A' && entry[1] <= 'Z' || entry[1] >= 'a' && entry[1] <= 'z') {
			continue
		}
		name, value, ok := strings.Cut(entry, "=")
		key := name
		if runtime.GOOS == "windows" {
			key = strings.ToUpper(name)
		}
		if !ok || !envName.MatchString(name) || seen[key] {
			return nil, ErrConfig
		}
		seen[key] = true
		if allowed[key] || strings.HasPrefix(key, "LC_") {
			if pseudonymKey != "" && strings.Contains(value, pseudonymKey) ||
				rawPseudonymKey != "" && strings.Contains(value, rawPseudonymKey) {
				return nil, ErrConfig
			}
			result = append(result, entry)
		}
	}
	return result, nil
}

// Load parses one bounded policy. Relative rules_file paths are resolved from
// the process working directory because this form has no policy-file location.
func Load(r io.Reader) (*Config, error) {
	return load(r, ".")
}

// LoadFile parses a policy and resolves relative rules_file paths beside it.
func LoadFile(path string) (*Config, error) {
	if path == "" || strings.ContainsRune(path, 0) {
		return nil, ErrConfig
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, ErrConfig
	}
	config, loadErr := load(file, filepath.Dir(path))
	closeErr := file.Close()
	if loadErr != nil {
		return nil, loadErr
	}
	if closeErr != nil {
		return nil, ErrConfig
	}
	return config, nil
}

// A loaded policy with no tools.allow permits no tools, unlike a nil *Config.
func load(r io.Reader, baseDir string) (*Config, error) {
	if r == nil {
		return nil, ErrConfig
	}
	data, err := io.ReadAll(io.LimitReader(r, maxConfigBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxConfigBytes || !utf8.Valid(data) || !boundedYAML(data) {
		return nil, ErrConfig
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc, extra yaml.Node
	if err := dec.Decode(&doc); err != nil || len(doc.Content) != 1 || dec.Decode(&extra) != io.EOF {
		return nil, ErrConfig
	}
	value, err := yamlValue(doc.Content[0], 0)
	if err != nil {
		return nil, ErrConfig
	}
	root, ok := object(value, "version", "upstream", "redaction", "privacy", "tools", "limits", "audit")
	if !ok || root["version"] != yamlInt(1) {
		return nil, ErrConfig
	}
	for _, key := range []string{"upstream", "redaction", "privacy", "tools", "limits", "audit"} {
		if v, present := root[key]; present && v == nil {
			return nil, ErrConfig
		}
	}
	c := defaults()
	if !c.parseUpstream(root["upstream"]) || !c.parseRedaction(root["redaction"]) || !c.parsePrivacy(root["privacy"]) ||
		!c.parseLimits(root["limits"]) || !c.parseAudit(root["audit"]) || !c.parseTools(root["tools"]) {
		return nil, ErrConfig
	}
	if c.rulesFile != "" {
		if err := c.loadCustomRules(baseDir); err != nil {
			return nil, ErrCustomRules
		}
	}
	return c, nil
}

func (c *Config) loadCustomRules(baseDir string) error {
	path := c.rulesFile
	if !filepath.IsAbs(path) {
		path = filepath.Join(baseDir, path)
	}
	file, err := os.Open(path)
	if err != nil {
		return ErrCustomRules
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxRulesBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(data) == 0 || len(data) > maxRulesBytes || !utf8.Valid(data) {
		return ErrCustomRules
	}
	rules, err := blconfig.ParseTOML(data, "douve-custom-rules")
	if err != nil || rules == nil || rules.PrefilterExpr != "" || rules.FilterExpr != "" ||
		len(rules.Rules) == 0 || len(rules.Rules) > 64 {
		return ErrCustomRules
	}
	seen := make(map[string]bool, len(rules.Rules))
	for _, rule := range rules.Rules {
		if !ruleID.MatchString(rule.ID) || rule.Regex == "" || len(rule.Regex) > 4096 ||
			rule.ValueGroup != 0 || rule.Path != "" || len(rule.Tags) != 0 ||
			rule.Specificity != 0 || rule.Confidence != "" || len(rule.Keywords) != 0 ||
			len(rule.Components) != 0 || rule.SkipReport || rule.ValidateExpr != "" ||
			rule.AnalyzeExpr != "" || rule.RevokeExpr != "" || rule.FilterExpr != "" ||
			len(rule.Tests) != 0 || seen[rule.ID] {
			return ErrCustomRules
		}
		if _, err := regexp.Compile(rule.Regex); err != nil {
			return ErrCustomRules
		}
		seen[rule.ID] = true
		c.customRules = append(c.customRules, CustomRule{ID: rule.ID, Pattern: rule.Regex})
	}
	return nil
}

func yamlValue(n *yaml.Node, depth int) (any, error) {
	if n == nil || depth > maxConfigDepth || n.Anchor != "" || n.Kind == yaml.AliasNode || n.Style&yaml.TaggedStyle != 0 {
		return nil, ErrConfig
	}
	switch n.Kind {
	case yaml.MappingNode:
		m := make(map[string]any, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || k.Anchor != "" || k.Style&yaml.TaggedStyle != 0 {
				return nil, ErrConfig
			}
			if _, exists := m[k.Value]; exists {
				return nil, ErrConfig
			}
			v, err := yamlValue(n.Content[i+1], depth+1)
			if err != nil {
				return nil, err
			}
			m[k.Value] = v
		}
		return m, nil
	case yaml.SequenceNode:
		a := make([]any, 0, len(n.Content))
		for _, child := range n.Content {
			v, err := yamlValue(child, depth+1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		return a, nil
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!str":
			return n.Value, nil
		case "!!bool":
			if n.Value == "true" {
				return true, nil
			}
			if n.Value == "false" {
				return false, nil
			}
		case "!!int", "!!float":
			if jsonNum.MatchString(n.Value) {
				v, err := decodeJSON([]byte(n.Value), 64, 0)
				if err != nil {
					return nil, err
				}
				if n.Tag == "!!int" {
					f := v.(float64)
					if f < -(1<<53) || f > 1<<53 {
						return nil, ErrConfig
					}
					return yamlInt(int64(f)), nil
				}
				return v, nil
			}
		case "!!null":
			if n.Value == "null" {
				return nil, nil
			}
		}
	}
	return nil, ErrConfig
}

type yamlInt int64

func object(v any, keys ...string) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	for k := range m {
		if !slices.Contains(keys, k) {
			return nil, false
		}
	}
	return m, true
}

func stringList(v any, valid func(string) bool) ([]string, bool) {
	a, ok := v.([]any)
	if !ok {
		return nil, false
	}
	result := make([]string, 0, len(a))
	seen := map[string]bool{}
	for _, x := range a {
		s, ok := x.(string)
		if !ok || !valid(s) || seen[s] {
			return nil, false
		}
		seen[s] = true
		result = append(result, s)
	}
	return result, true
}

func (c *Config) parseUpstream(v any) bool {
	if v == nil {
		return true
	}
	m, ok := object(v, "pass_env")
	if !ok {
		return false
	}
	if x, present := m["pass_env"]; present {
		c.passEnv, ok = stringList(x, envName.MatchString)
	}
	return ok
}

func (c *Config) parseRedaction(v any) bool {
	if v == nil {
		return true
	}
	m, ok := object(v, "replacement", "sensitive_fields", "rules_file")
	if !ok {
		return false
	}
	if x, present := m["replacement"]; present {
		s, ok := x.(string)
		if !ok || s == "" || len(s) > 256 {
			return false
		}
		c.redaction.Replacement = s
	}
	if x, present := m["sensitive_fields"]; present {
		fields, ok := stringList(x, func(s string) bool { return s != "" && len(s) <= 128 })
		if !ok {
			return false
		}
		for _, field := range fields {
			if !slices.Contains(c.redaction.SensitiveFields, field) {
				c.redaction.SensitiveFields = append(c.redaction.SensitiveFields, field)
			}
		}
	}
	if x, present := m["rules_file"]; present {
		path, ok := x.(string)
		if !ok || path == "" || len(path) > 4096 || strings.ContainsRune(path, 0) {
			return false
		}
		c.rulesFile = path
	}
	return true
}

func (c *Config) parseLimits(v any) bool {
	if v == nil {
		return true
	}
	m, ok := object(v, "max_response_bytes", "max_request_bytes", "max_depth", "max_concurrent_calls", "call_timeout")
	if !ok {
		return false
	}
	for _, item := range []struct {
		key string
		dst *int
		max int
	}{
		{"max_response_bytes", &c.limits.MaxResponseBytes, 64 << 20},
		{"max_request_bytes", &c.limits.MaxRequestBytes, 64 << 20},
		{"max_depth", &c.limits.MaxDepth, 256},
		{"max_concurrent_calls", &c.limits.MaxConcurrentCalls, 256},
	} {
		if x, present := m[item.key]; present {
			n, ok := x.(yamlInt)
			if !ok || n < 1 || n > yamlInt(item.max) {
				return false
			}
			*item.dst = int(n)
		}
	}
	if x, present := m["call_timeout"]; present {
		s, ok := x.(string)
		if !ok {
			return false
		}
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 || d > 10*time.Minute {
			return false
		}
		c.limits.CallTimeout = d
	}
	return true
}

func (c *Config) parseAudit(v any) bool {
	if v == nil {
		return true
	}
	m, ok := object(v, "enabled")
	if !ok {
		return false
	}
	if x, present := m["enabled"]; present {
		c.audit, ok = x.(bool)
	}
	return ok
}

func (c *Config) parseTools(v any) bool {
	if v == nil {
		return true
	}
	m, ok := object(v, "allow", "constraints")
	if !ok {
		return false
	}
	if x, present := m["allow"]; present {
		names, ok := stringList(x, toolName.MatchString)
		if !ok {
			return false
		}
		for _, name := range names {
			c.allow[name] = true
		}
	}
	if x, present := m["constraints"]; present {
		constraints, ok := x.(map[string]any)
		if !ok {
			return false
		}
		for name, value := range constraints {
			if !c.allow[name] || !validConstraint(value, 0, true) {
				return false
			}
			schema, err := compileSchemaValue(value)
			if err != nil {
				return false
			}
			c.constraints[name] = schema
		}
	}
	return true
}

// Count potential collection openers before the recursive YAML parser runs.
// Counting quoted text too is deliberately conservative.
func boundedYAML(data []byte) bool {
	count := 0
	for i, b := range data {
		if b == '[' || b == '{' || (b == '-' || b == '?' || b == ':') &&
			(i+1 == len(data) || data[i+1] == ' ' || data[i+1] == '\t' || data[i+1] == '\r' || data[i+1] == '\n') {
			count++
			if count > maxYAMLOpeners {
				return false
			}
		}
	}
	return true
}
