package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const ciPolicy = `
version: 1
upstream:
  pass_env: [SYNTHETIC_CONFIG]
redaction:
  replacement: "[MASKED]"
  sensitive_fields: [logs_url]
tools:
  allow: [actions_run_trigger]
  constraints:
    actions_run_trigger:
      type: object
      additionalProperties: false
      required: [owner, repo, method, workflow_id, ref, inputs]
      properties:
        owner: {type: string, const: example-org}
        repo: {type: string, const: infrastructure}
        method: {type: string, const: run_workflow}
        workflow_id: {type: string, const: helm-diff.yml}
        ref: {type: string, const: main}
        inputs:
          type: object
          additionalProperties: false
          required: [environment, target, commit]
          properties:
            environment: {type: string, enum: [staging]}
            target: {type: string, enum: [example-chart]}
            commit: {type: string, pattern: '^[a-f0-9]{40}$'}
limits:
  max_response_bytes: 1048576
  max_request_bytes: 262144
  max_depth: 64
  max_concurrent_calls: 4
  call_timeout: 60s
audit:
  enabled: true
`

const upstreamSchema = `{
  "type":"object",
  "properties":{
    "owner":{"type":"string"},
    "repo":{"type":"string"},
    "method":{"type":"string"},
    "workflow_id":{"type":"string"},
    "ref":{"type":"string"},
    "inputs":{"type":"object"}
  },
  "required":["owner","repo","method","workflow_id","ref","inputs"]
}`

const validCall = `{"owner":"example-org","repo":"infrastructure","method":"run_workflow","workflow_id":"helm-diff.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`

func loadTestPolicy(t *testing.T, data string) *Config {
	t.Helper()
	c, err := Load(strings.NewReader(data))
	if err != nil {
		t.Fatalf("load synthetic policy: %v", err)
	}
	return c
}

func ciEngine(t *testing.T) *Engine {
	t.Helper()
	e, err := New(loadTestPolicy(t, ciPolicy), []Tool{
		{Name: "actions_run_trigger", InputSchema: json.RawMessage(upstreamSchema), OutputSchema: json.RawMessage(`{"type":"object","properties":{"status":{"type":"string"}},"required":["status"],"additionalProperties":false}`)},
		{Name: "unapproved", InputSchema: json.RawMessage(`{"type":"object"}`)},
	})
	if err != nil {
		t.Fatalf("build synthetic catalog: %v", err)
	}
	return e
}

func TestConfigStrictness(t *testing.T) {
	tests := map[string]string{
		"missing version":         "{}",
		"empty version":           "version:\n",
		"missing schema value":    "version: 1\ntools: {allow: [x], constraints: {x: {type: object, additionalProperties: false, properties: {x: {type: string, const: }}}}}\n",
		"quoted version":          "version: '1'\n",
		"float version":           "version: 1.0\n",
		"future version":          "version: 2\n",
		"duplicate top key":       "version: 1\nversion: 1\n",
		"unknown top key":         "version: 1\ncommand: ignored\n",
		"unknown nested key":      "version: 1\nupstream: {command: ignored}\n",
		"null section":            "version: 1\ntools:\n",
		"null list":               "version: 1\ntools: {allow: null}\n",
		"wrong list type":         "version: 1\ntools: {allow: echo}\n",
		"duplicate allow":         "version: 1\ntools: {allow: [echo, echo]}\n",
		"duplicate environment":   "version: 1\nupstream: {pass_env: [X, X]}\n",
		"invalid environment":     "version: 1\nupstream: {pass_env: ['X=other']}\n",
		"bad tool name":           "version: 1\ntools: {allow: ['echo space']}\n",
		"duplicate schema key":    "version: 1\ntools: {allow: [x], constraints: {x: {type: object, type: object, additionalProperties: false}}}\n",
		"anchor":                  "version: 1\nupstream: &a {pass_env: []}\ntools: *a\n",
		"explicit tag":            "version: !!int 1\n",
		"multiple documents":      "version: 1\n---\nversion: 1\n",
		"zero limit":              "version: 1\nlimits: {max_depth: 0}\n",
		"negative limit":          "version: 1\nlimits: {max_request_bytes: -1}\n",
		"fractional integer":      "version: 1\nlimits: {max_depth: 2.0}\n",
		"quoted integer":          "version: 1\nlimits: {max_depth: '2'}\n",
		"excessive limit":         "version: 1\nlimits: {max_concurrent_calls: 257}\n",
		"invalid duration":        "version: 1\nlimits: {call_timeout: 0s}\n",
		"excessive duration":      "version: 1\nlimits: {call_timeout: 11m}\n",
		"string boolean":          "version: 1\naudit: {enabled: 'true'}\n",
		"empty replacement":       "version: 1\nredaction: {replacement: ''}\n",
		"unallowed constraint":    "version: 1\ntools: {constraints: {x: {type: object, additionalProperties: false}}}\n",
		"open policy object":      "version: 1\ntools: {allow: [x], constraints: {x: {type: object}}}\n",
		"open nested object":      "version: 1\ntools: {allow: [x], constraints: {x: {type: object, additionalProperties: false, properties: {nested: {type: object}}}}}\n",
		"unknown policy keyword":  "version: 1\ntools: {allow: [x], constraints: {x: {type: object, additionalProperties: false, format: string}}}\n",
		"reference in constraint": "version: 1\ntools: {allow: [x], constraints: {x: {'$ref': '#/defs/x'}}}\n",
		"unbounded pattern":       "version: 1\ntools: {allow: [x], constraints: {x: {type: object, additionalProperties: false, properties: {x: {type: string, pattern: foo}}}}}\n",
		"partial pattern":         "version: 1\ntools: {allow: [x], constraints: {x: {type: object, additionalProperties: false, properties: {x: {type: string, pattern: '^good|evil$'}}}}}\n",
		"multiline pattern":       "version: 1\ntools: {allow: [x], constraints: {x: {type: object, additionalProperties: false, properties: {x: {type: string, pattern: '(?m)^foo$'}}}}}\n",
		"required unknown":        "version: 1\ntools: {allow: [x], constraints: {x: {type: object, additionalProperties: false, required: [unknown]}}}\n",
		"array without items":     "version: 1\ntools: {allow: [x], constraints: {x: {type: object, additionalProperties: false, properties: {x: {type: array}}}}}\n",
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(strings.NewReader(input)); !errors.Is(err, ErrConfig) {
				t.Fatalf("invalid policy accepted: %v", err)
			}
		})
	}
	if _, err := Load(strings.NewReader("version: 1\nredaction: {rules_file: /synthetic/path}\n")); !errors.Is(err, ErrCustomRules) {
		t.Fatal("custom rules did not fail closed")
	}
	if _, err := Load(strings.NewReader("version: 1\n" + strings.Repeat(" ", maxConfigBytes))); !errors.Is(err, ErrConfig) {
		t.Fatal("oversized policy accepted")
	}
	if _, err := Load(strings.NewReader("version: 1\ntools: " + strings.Repeat("[", 10000))); !errors.Is(err, ErrConfig) {
		t.Fatal("excessively nested policy accepted")
	}
}

func TestLoadFilePreservesCustomRulesError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte("version: 1\nredaction: {rules_file: missing.toml}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); !errors.Is(err, ErrCustomRules) {
		t.Fatalf("custom rules failure was not preserved: %v", err)
	}
}

func TestCustomRulesRejectUnknownFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte("version: 1\nredaction: {rules_file: rules.toml}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rules := "[[rules]]\nid = 'synthetic'\nregex = 'SECRET_[A-Z]+'\nunsupported = true\n"
	if err := os.WriteFile(filepath.Join(dir, "rules.toml"), []byte(rules), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); !errors.Is(err, ErrCustomRules) {
		t.Fatal("unknown custom rule field was accepted")
	}
}

func TestSettingsEnvironmentAndRedactor(t *testing.T) {
	c := loadTestPolicy(t, ciPolicy)
	limits, redaction, audit := c.Settings()
	if limits.MaxRequestBytes != 262144 || limits.CallTimeout != time.Minute || !audit ||
		redaction.Replacement != "[MASKED]" || !slices.Contains(redaction.SensitiveFields, "password") ||
		!slices.Contains(redaction.SensitiveFields, "logs_url") {
		t.Fatal("settings or additive sensitive fields missing")
	}
	redaction.SensitiveFields[0] = "changed"
	_, again, _ := c.Settings()
	if again.SensitiveFields[0] == "changed" {
		t.Fatal("settings expose mutable policy state")
	}
	host := []string{"PATH=/bin", "HOME=/synthetic", "LC_ALL=C", "SYNTHETIC_CONFIG=allowed", "UNAPPROVED=blocked"}
	env, err := c.Environment(host)
	if err != nil || len(env) != 4 || slices.Contains(env, "UNAPPROVED=blocked") {
		t.Fatal("environment was not restricted")
	}
	if _, err := c.Environment([]string{"PATH=a", "PATH=b"}); err == nil {
		t.Fatal("ambiguous environment accepted")
	}
	r, err := c.NewRedactor()
	if err != nil {
		t.Fatal(err)
	}
	token := "ghp_" + "nJ7aQ3xF5rT9bK2yL4wZ8mP6cV1sD0hE9uR5"
	result, err := r.String("status=ok token=" + token)
	if err != nil || strings.Contains(result, token) || !strings.Contains(result, "[MASKED]") || !strings.Contains(result, "status=ok") {
		t.Fatal("default redaction rules were not retained")
	}
}

func TestDiscoveryAndEveryCall(t *testing.T) {
	e := ciEngine(t)
	if names := e.Names(); !slices.Equal(names, []string{"actions_run_trigger"}) || e.Allowed("unapproved") {
		t.Fatal("catalog was not filtered")
	}
	if err := e.ValidateCall("actions_run_trigger", []byte(validCall)); err != nil {
		t.Fatalf("valid call rejected: %v", err)
	}
	modifications := map[string]string{
		"cancel":       strings.Replace(validCall, "run_workflow", "cancel", 1),
		"rerun":        strings.Replace(validCall, "run_workflow", "rerun", 1),
		"delete":       strings.Replace(validCall, "run_workflow", "delete", 1),
		"other owner":  strings.Replace(validCall, "example-org", "other-org", 1),
		"other repo":   strings.Replace(validCall, "infrastructure", "other", 1),
		"workflow":     strings.Replace(validCall, "helm-diff.yml", "other.yml", 1),
		"ref":          strings.Replace(validCall, `"ref":"main"`, `"ref":"other"`, 1),
		"environment":  strings.Replace(validCall, `"staging"`, `"production"`, 1),
		"extra input":  strings.Replace(validCall, `"inputs":{`, `"inputs":{"unknown":true,`, 1),
		"extra field":  strings.Replace(validCall, `"owner":`, `"extra":true,"owner":`, 1),
		"missing":      strings.Replace(validCall, `"method":"run_workflow",`, "", 1),
		"wrong type":   strings.Replace(validCall, `"repo":"infrastructure"`, `"repo":123`, 1),
		"bad commit":   strings.Replace(validCall, "0123456789abcdef0123456789abcdef01234567", "not-a-commit", 1),
		"duplicate":    strings.Replace(validCall, `"method":"run_workflow"`, `"method":"run_workflow","method":"cancel"`, 1),
		"escaped name": strings.Replace(validCall, `"method":"run_workflow"`, `"method":"run_workflow","m\u0065thod":"cancel"`, 1),
	}
	for name, input := range modifications {
		t.Run(name, func(t *testing.T) {
			if err := e.ValidateCall("actions_run_trigger", []byte(input)); !errors.Is(err, ErrInvalidInput) || strings.Contains(err.Error(), input) {
				t.Fatal("invalid call accepted or raw input leaked")
			}
		})
	}
	calls := 0
	for _, name := range []string{"unapproved", "not_discovered"} {
		if e.ValidateCall(name, []byte(validCall)) == nil {
			calls++
		}
	}
	if calls != 0 {
		t.Fatal("an unapproved call would have reached upstream")
	}
}

func TestNoPolicyDiffersFromEmptyPolicy(t *testing.T) {
	tool := []Tool{{Name: "echo", InputSchema: json.RawMessage(`{"type":"object"}`)}}
	open, err := New(nil, tool)
	if err != nil || !open.Allowed("echo") || open.Allowed("unknown") {
		t.Fatal("unconfigured catalog did not expose discovered tools")
	}
	closed, err := New(loadTestPolicy(t, "version: 1\n"), tool)
	if err != nil || closed.Allowed("echo") || len(closed.Names()) != 0 {
		t.Fatal("empty policy allowed a tool")
	}
	if _, err := New(&Config{}, tool); !errors.Is(err, ErrConfig) {
		t.Fatal("uninitialized policy accepted")
	}
	if _, err := (&Config{}).NewRedactor(); !errors.Is(err, ErrConfig) {
		t.Fatal("uninitialized redactor configuration accepted")
	}
}

func TestNumericAndArrayConstraints(t *testing.T) {
	config := loadTestPolicy(t, `
version: 1
tools:
  allow: [query]
  constraints:
    query:
      type: object
      additionalProperties: false
      required: [tail, names]
      properties:
        tail: {type: integer, minimum: 1, maximum: 200}
        names:
          type: array
          maxItems: 2
          items: {type: string, minLength: 1, maxLength: 4}
`)
	engine, err := New(config, []Tool{{Name: "query", InputSchema: json.RawMessage(`{"type":"object"}`)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{`{"tail":1,"names":["a"]}`, `{"tail":200,"names":["abcd","b"]}`} {
		if err := engine.ValidateCall("query", []byte(input)); err != nil {
			t.Fatal("valid boundary rejected")
		}
	}
	for _, input := range []string{
		`{"tail":0,"names":["a"]}`, `{"tail":201,"names":["a"]}`,
		`{"tail":"1","names":["a"]}`, `{"tail":1.5,"names":["a"]}`,
		`{"tail":1,"names":[""]}`, `{"tail":1,"names":["abcde"]}`,
		`{"tail":1,"names":["a","b","c"]}`, `{"tail":1,"names":[1]}`,
	} {
		if err := engine.ValidateCall("query", []byte(input)); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("invalid constraint boundary accepted")
		}
	}
}

func TestUpstreamSchemaIsAlwaysEnforced(t *testing.T) {
	config := loadTestPolicy(t, "version: 1\ntools: {allow: [echo]}\n")
	engine, err := New(config, []Tool{{
		Name:        "echo",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string","minLength":2}},"required":["name"],"additionalProperties":false}`),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.ValidateCall("echo", []byte(`{"name":"ok"}`)); err != nil {
		t.Fatal("valid upstream schema input rejected")
	}
	for _, input := range []string{`{}`, `{"name":5}`, `{"name":"x"}`, `{"name":"ok","extra":true}`} {
		if err := engine.ValidateCall("echo", []byte(input)); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("upstream schema violation accepted")
		}
	}
}

func TestSchemaCompilationAndOutput(t *testing.T) {
	for _, schema := range []string{
		`{"type":"object","$ref":"https://example.invalid/schema"}`,
		`{"type":"object","$ref":"#/$defs/missing","$defs":{"x":{"type":"object"}}}`,
		`{"type":"object","format":"unknown"}`,
		`{"type":"object","unknownSecurityKeyword":true}`,
		`{"type":"object","properties":{"x":{"type":"string","type":"integer"}}}`,
		`{"type":"object","properties":{"x":{"$ref":"file:///not-read"}}}`,
		`{"type":"object","required":"not-a-list"}`,
		`{"type":"object","required":null}`,
		`{"type":"object","properties":{"x":{"type":"number","maximum":null}}}`,
		`{"type":"object","properties":{"x":{"type":"number","multipleOf":0.1}}}`,
		`{"type":"object","properties":{"x":{"type":"string","enum":null}}}`,
	} {
		_, err := New(nil, []Tool{{Name: "test", InputSchema: json.RawMessage(schema)}})
		if !errors.Is(err, ErrCatalog) {
			t.Fatal("invalid or unsupported upstream schema accepted")
		}
	}
	_, err := New(nil, []Tool{{Name: "same", InputSchema: json.RawMessage(`{"type":"object"}`)}, {Name: "same", InputSchema: json.RawMessage(`{"type":"object"}`)}})
	if !errors.Is(err, ErrCatalog) {
		t.Fatal("duplicate catalog name accepted")
	}
	e := ciEngine(t)
	for _, output := range []string{`{"status":"ok"}`} {
		if err := e.ValidateOutput("actions_run_trigger", []byte(output)); err != nil {
			t.Fatal("valid structured result rejected")
		}
	}
	for _, output := range []string{`{"status":42}`, `{"status":"ok","extra":1}`, `{"status":"ok","status":"bad"}`, `null`} {
		if err := e.ValidateOutput("actions_run_trigger", []byte(output)); !errors.Is(err, ErrInvalidOutput) {
			t.Fatal("invalid structured result accepted")
		}
	}
}

func TestJSONAmbiguityAndLimits(t *testing.T) {
	e, err := New(nil, []Tool{{Name: "echo", InputSchema: json.RawMessage(`{"type":"object"}`)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range [][]byte{
		[]byte(`{"a":1,"a":2}`),
		[]byte(`{"a":{"b":1,"b":2}}`),
		[]byte(`{"a":"\uD800"}`),
		[]byte(`{"a":"\uDC00"}`),
		[]byte(`{"a":9007199254740993}`),
		[]byte(`{"a":1e999999999999999999}`),
		[]byte(`{"a":1e-1000000000}`),
		[]byte(`{} {}`),
		[]byte(`null`),
		append([]byte(`{"x":"`), append([]byte{0xff}, []byte(`"}`)...)...),
		[]byte(`{"a":` + strings.Repeat("[", 70) + `0` + strings.Repeat("]", 70) + `}`),
		bytes.Repeat([]byte(" "), DefaultLimits().MaxRequestBytes+1),
	} {
		if err := e.ValidateCall("echo", input); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("ambiguous or excessive JSON accepted")
		}
	}
	for _, input := range []string{`{"a":"\uD83D\uDE00"}`, `{"a":9007199254740992}`, `{"a":0.1}`} {
		if err := e.ValidateCall("echo", []byte(input)); err != nil {
			t.Fatalf("valid JSON rejected: %v", err)
		}
	}
}

func TestFramesAreCheckedBeforeSDKDecoding(t *testing.T) {
	var config *Config
	if err := config.ValidateRequestFrame([]byte(`{"jsonrpc":"2.0","id":1,"params":{"arguments":{"a":1}}}`)); err != nil {
		t.Fatal("valid request frame rejected")
	}
	request := []byte(`{"jsonrpc":"2.0","id":1,"params":{"arguments":{"a":1,"a":2}}}`)
	if !errors.Is(config.ValidateRequestFrame(request), ErrInvalidInput) {
		t.Fatal("ambiguous request frame accepted")
	}
	response := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"inputSchema":{"type":"object","type":"string"}}]}}`)
	if !errors.Is(config.ValidateResponseFrame(response), ErrInvalidOutput) {
		t.Fatal("ambiguous discovery frame accepted")
	}
	if !errors.Is(config.ValidateResponseFrame(bytes.Repeat([]byte(" "), DefaultLimits().MaxResponseBytes+1)), ErrInvalidOutput) {
		t.Fatal("oversized response frame accepted")
	}
}

func TestSDKAdaptersAndConcurrency(t *testing.T) {
	tools, err := SDKCatalog([]*mcp.Tool{{Name: "echo", InputSchema: map[string]any{"type": "object"}}})
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(nil, tools)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := e.ValidateSDKCall("echo", map[string]any{"message": "synthetic"})
	if err != nil || !json.Valid(raw) {
		t.Fatal("valid SDK input rejected")
	}
	if e.ValidateSDKOutput("echo", map[string]any{"message": "synthetic"}) != nil {
		t.Fatal("valid SDK output rejected")
	}
	var wg sync.WaitGroup
	constrained := ciEngine(t)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if e.ValidateCall("echo", raw) != nil || e.ValidateCall("missing", raw) != ErrDenied ||
					constrained.ValidateCall("actions_run_trigger", []byte(validCall)) != nil {
					t.Error("concurrent validation failed")
					return
				}
			}
		}()
	}
	wg.Wait()
}
