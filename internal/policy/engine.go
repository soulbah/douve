package policy

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var (
	ErrDenied        = errors.New("tool not permitted")
	ErrInvalidInput  = errors.New("invalid tool arguments")
	ErrInvalidOutput = errors.New("invalid structured output")
	ErrCatalog       = errors.New("invalid tool catalog")
)

const (
	// MaxTools is the maximum number of tools accepted from one upstream catalog.
	MaxTools = 1024
	// MaxCatalogBytes bounds the combined serialized catalog schemas.
	MaxCatalogBytes = 16 << 20
)

// Tool describes the exact upstream schemas captured before SDK decoding.
type Tool struct {
	Name         string
	InputSchema  json.RawMessage
	OutputSchema json.RawMessage
}

type toolSchemas struct {
	input      *compiledSchema
	output     *compiledSchema
	constraint *compiledSchema
}

// Engine is an immutable catalog and may be used concurrently.
type Engine struct {
	tools  map[string]toolSchemas
	names  []string
	limits Limits
}

// ValidateRequestFrame checks JSON ambiguity and size before SDK decoding. It
// does not validate JSON-RPC semantics or authorize the contained request.
func (c *Config) ValidateRequestFrame(raw []byte) error {
	if c != nil && !c.loaded {
		return ErrConfig
	}
	limits, _, _ := c.Settings()
	if _, err := decodeJSON(raw, limits.MaxRequestBytes, limits.MaxDepth); err != nil {
		return ErrInvalidInput
	}
	return nil
}

// ValidateResponseFrame performs the same pre-decode check for an upstream
// response, including any tool schemas embedded in discovery results.
func (c *Config) ValidateResponseFrame(raw []byte) error {
	if c != nil && !c.loaded {
		return ErrConfig
	}
	limits, _, _ := c.Settings()
	if _, err := decodeJSON(raw, limits.MaxResponseBytes, limits.MaxDepth); err != nil {
		return ErrInvalidOutput
	}
	return nil
}

// New builds a bounded catalog. A nil policy allows discovered tools; an
// explicitly loaded policy allows only its allowlist, even when it is empty.
func New(config *Config, catalog []Tool) (*Engine, error) {
	if config != nil && !config.loaded {
		return nil, ErrConfig
	}
	if len(catalog) > MaxTools {
		return nil, ErrCatalog
	}
	limits, _, _ := config.Settings()
	e := &Engine{tools: make(map[string]toolSchemas), limits: limits}
	seen := map[string]bool{}
	total := 0
	for _, tool := range catalog {
		total += len(tool.Name) + len(tool.InputSchema) + len(tool.OutputSchema)
		if total > MaxCatalogBytes {
			return nil, ErrCatalog
		}
		if !toolName.MatchString(tool.Name) || seen[tool.Name] {
			return nil, ErrCatalog
		}
		seen[tool.Name] = true
		if config != nil && !config.allow[tool.Name] {
			continue
		}
		input, err := compileUpstream(tool.InputSchema, false)
		if err != nil {
			return nil, ErrCatalog
		}
		var output *compiledSchema
		if len(tool.OutputSchema) != 0 {
			output, err = compileUpstream(tool.OutputSchema, true)
			if err != nil {
				return nil, ErrCatalog
			}
		}
		var constraint *compiledSchema
		if config != nil {
			constraint = config.constraints[tool.Name]
		}
		e.tools[tool.Name] = toolSchemas{input: input, output: output, constraint: constraint}
		e.names = append(e.names, tool.Name)
	}
	return e, nil
}

// SDKCatalog adapts SDK tool schemas. Duplicate JSON keys cannot be recovered
// after the SDK has decoded an object; use raw schemas at the transport boundary
// when duplicate-key rejection is required.
func SDKCatalog(tools []*mcp.Tool) ([]Tool, error) {
	if len(tools) > MaxTools {
		return nil, ErrCatalog
	}
	result := make([]Tool, 0, len(tools))
	for _, tool := range tools {
		if tool == nil {
			return nil, ErrCatalog
		}
		input, err := json.Marshal(tool.InputSchema)
		if err != nil {
			return nil, ErrCatalog
		}
		var output []byte
		if tool.OutputSchema != nil {
			output, err = json.Marshal(tool.OutputSchema)
			if err != nil {
				return nil, ErrCatalog
			}
		}
		result = append(result, Tool{Name: tool.Name, InputSchema: input, OutputSchema: output})
	}
	return result, nil
}

// Names returns the permitted tools in their original discovery order.
func (e *Engine) Names() []string {
	if e == nil {
		return nil
	}
	return slices.Clone(e.names)
}

func (e *Engine) Allowed(name string) bool {
	if e == nil {
		return false
	}
	_, ok := e.tools[name]
	return ok
}

// HasOutputSchema reports whether the discovered tool declared an output
// schema that must be checked after sanitization.
func (e *Engine) HasOutputSchema(name string) bool {
	if e == nil {
		return false
	}
	schemas, ok := e.tools[name]
	return ok && schemas.output != nil
}

// ValidateCall must be called for every invocation, using the exact bytes that
// will be forwarded. It does not invoke an upstream tool.
func (e *Engine) ValidateCall(name string, raw []byte) error {
	if e == nil || !e.Allowed(name) {
		return ErrDenied
	}
	value, err := decodeJSON(raw, e.limits.MaxRequestBytes, e.limits.MaxDepth)
	if err != nil {
		return ErrInvalidInput
	}
	if _, ok := value.(map[string]any); !ok {
		return ErrInvalidInput
	}
	schemas := e.tools[name]
	if !schemas.input.validate(value, len(raw)) ||
		schemas.constraint != nil && schemas.constraint.resolved.Validate(value) != nil {
		return ErrInvalidInput
	}
	return nil
}

// ValidateOutput validates structuredContent after transformation. It does not
// validate or sanitize the rest of the MCP result.
func (e *Engine) ValidateOutput(name string, raw []byte) error {
	if e == nil || !e.Allowed(name) {
		return ErrDenied
	}
	value, err := decodeJSON(raw, e.limits.MaxResponseBytes, e.limits.MaxDepth)
	if err != nil {
		return ErrInvalidOutput
	}
	if _, ok := value.(map[string]any); !ok {
		return ErrInvalidOutput
	}
	if schema := e.tools[name].output; schema != nil && !schema.validate(value, len(raw)) {
		return ErrInvalidOutput
	}
	return nil
}

// ValidateSDKCall marshals SDK arguments once and returns the validated bytes
// to forward. It cannot detect ambiguity already discarded by SDK decoding.
func (e *Engine) ValidateSDKCall(name string, arguments any) (json.RawMessage, error) {
	raw, err := json.Marshal(arguments)
	if err != nil {
		return nil, ErrInvalidInput
	}
	if err := e.ValidateCall(name, raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// ValidateSDKOutput applies output validation to an SDK structured value.
func (e *Engine) ValidateSDKOutput(name string, content any) error {
	raw, err := json.Marshal(content)
	if err != nil {
		return ErrInvalidOutput
	}
	return e.ValidateOutput(name, raw)
}
