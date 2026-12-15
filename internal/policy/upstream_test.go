package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestUpstreamReferences(t *testing.T) {
	schema := `{
	  "type":"object",
	  "$defs":{"name":{"type":"string","minLength":2}},
	  "properties":{
	    "first":{"$ref":"#/$defs/name","maxLength":3},
	    "second":{"$ref":"#/$defs/name"}
	  },
	  "required":["first","second"]
	}`
	e, err := New(nil, []Tool{{Name: "test", InputSchema: json.RawMessage(schema)}})
	if err != nil {
		t.Fatal("local definitions rejected")
	}
	if err := e.ValidateCall("test", []byte(`{"first":"yes","second":"ok"}`)); err != nil {
		t.Fatal("valid referenced values rejected")
	}
	for _, raw := range []string{`{"first":"y","second":"ok"}`, `{"first":"long","second":"ok"}`, `{"first":"yes","second":4}`} {
		if err := e.ValidateCall("test", []byte(raw)); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("reference or sibling assertion ignored")
		}
	}
	legacy := `{"type":"object","definitions":{"name":{"type":"string","format":"date-time"}},"properties":{"when":{"$ref":"#/definitions/name"}}}`
	e, err = New(nil, []Tool{{Name: "test", InputSchema: json.RawMessage(legacy)}})
	if err != nil || e.ValidateCall("test", []byte(`{"when":"2024-02-29T00:00:00Z"}`)) != nil ||
		!errors.Is(e.ValidateCall("test", []byte(`{"when":"2023-02-29T00:00:00Z"}`)), ErrInvalidInput) {
		t.Fatal("legacy definitions or referenced format not enforced")
	}

	for _, schema := range []string{
		`{"type":"object","properties":{"x":{"$ref":"https://example.invalid/x"}}}`,
		`{"type":"object","properties":{"x":{"$ref":"file:///tmp/x"}}}`,
		`{"type":"object","properties":{"x":{"$ref":"#"}}}`,
		`{"type":"object","properties":{"x":{"$ref":"#/$defs/missing"}}}`,
		`{"type":"object","$defs":{"x":{"$ref":"#/$defs/x"}}}`,
		`{"type":"object","$defs":{"x":{"$ref":"#/$defs/y"},"y":{"$ref":"#/$defs/x"}}}`,
		`{"type":"object","$defs":{"x":{"properties":{"next":{"$ref":"#/$defs/x"}}}}}`,
		`{"type":"object","$defs":{"x":{"type":"string"}},"properties":{"x":{"$ref":"#/$defs/x/type"}}}`,
		`{"type":"object","$defs":{"x":{"type":"string"}},"properties":{"x":{"$ref":"#/%24defs/x"}}}`,
		`{"type":"object","$defs":{"x":{"type":"string"}},"properties":{"x":{"$ref":"#/$defs/x","$id":"https://example.invalid/"}}}`,
	} {
		if _, err := New(nil, []Tool{{Name: "test", InputSchema: json.RawMessage(schema)}}); !errors.Is(err, ErrCatalog) {
			t.Fatal("external, unresolved, cyclic or unsupported reference accepted")
		}
	}
}

func TestUpstreamReferenceExpansionBound(t *testing.T) {
	definitions := make(map[string]any)
	for i := 0; i < 13; i++ {
		name := fmt.Sprintf("n%d", i)
		if i == 12 {
			definitions[name] = map[string]any{"type": "string"}
			continue
		}
		next := fmt.Sprintf("#/$defs/n%d", i+1)
		definitions[name] = map[string]any{
			"anyOf": []any{map[string]any{"$ref": next}, map[string]any{"$ref": next}},
		}
	}
	schema, err := json.Marshal(map[string]any{
		"type": "object", "$defs": definitions,
		"properties": map[string]any{"value": map[string]any{"$ref": "#/$defs/n0"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(nil, []Tool{{Name: "test", InputSchema: schema}}); !errors.Is(err, ErrCatalog) {
		t.Fatal("exponentially expanding reference graph accepted")
	}
	properties := make(map[string]any)
	for i := 0; i < maxUpstreamNodes; i++ {
		properties[fmt.Sprintf("p%d", i)] = map[string]any{"type": "string"}
	}
	schema, err = json.Marshal(map[string]any{"type": "object", "properties": properties})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(nil, []Tool{{Name: "test", InputSchema: schema}}); !errors.Is(err, ErrCatalog) {
		t.Fatal("oversized schema graph accepted")
	}
}

func TestUpstreamValidationWorkBound(t *testing.T) {
	refs := make([]any, 1400)
	for i := range refs {
		refs[i] = map[string]any{"$ref": "#/$defs/pass"}
	}
	schema, err := json.Marshal(map[string]any{
		"type": "object", "$defs": map[string]any{"pass": true}, "allOf": refs,
	})
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(nil, []Tool{{Name: "test", InputSchema: schema}})
	if err != nil {
		t.Fatal("bounded reference graph rejected")
	}
	limit := maxValidationWork / e.tools["test"].input.work
	const prefix, suffix = `{"v":"`, `"}`
	if limit <= len(prefix)+len(suffix) || limit >= DefaultLimits().MaxRequestBytes {
		t.Fatal("test graph does not exercise the work limit")
	}
	raw := prefix + strings.Repeat("x", limit-len(prefix)-len(suffix)) + suffix
	if err := e.ValidateCall("test", []byte(raw)); err != nil {
		t.Fatal("workload at the limit rejected")
	}
	over := prefix + "x" + raw[len(prefix):]
	if err := e.ValidateCall("test", []byte(over)); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("workload over the limit accepted")
	}
}

func TestReferenceWorkIncludesEnumCost(t *testing.T) {
	values := make([]any, 400)
	values[0] = "accepted"
	for i := 1; i < len(values); i++ {
		values[i] = fmt.Sprintf("value-%d", i)
	}
	refs := make([]any, 400)
	for i := range refs {
		refs[i] = map[string]any{"$ref": "#/$defs/value"}
	}
	schema, err := json.Marshal(map[string]any{
		"type": "object", "$defs": map[string]any{"value": map[string]any{"enum": values}},
		"properties": map[string]any{"value": map[string]any{"allOf": refs}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(nil, []Tool{{Name: "test", InputSchema: schema}})
	if err != nil {
		t.Fatal("bounded enum graph rejected")
	}
	if e.tools["test"].input.work < len(values)*len(refs) {
		t.Fatal("reference workload did not account for enum comparisons")
	}
	limit := maxValidationWork / e.tools["test"].input.work
	const prefix, suffix = `{"value":"accepted","padding":"`, `"}`
	if limit <= len(prefix)+len(suffix) || limit >= DefaultLimits().MaxRequestBytes {
		t.Fatal("test graph does not exercise the work limit")
	}
	raw := prefix + strings.Repeat("x", limit-len(prefix)-len(suffix)) + suffix
	if e.ValidateCall("test", []byte(raw)) != nil ||
		!errors.Is(e.ValidateCall("test", []byte(prefix+"x"+raw[len(prefix):])), ErrInvalidInput) {
		t.Fatal("enum workload limit not enforced")
	}
}

func TestUpstreamDateTime(t *testing.T) {
	schema := `{"type":"object","properties":{"when":{"type":"string","format":"date-time"}},"required":["when"]}`
	e, err := New(nil, []Tool{{Name: "test", InputSchema: json.RawMessage(schema), OutputSchema: json.RawMessage(schema)}})
	if err != nil {
		t.Fatal("date-time schema rejected")
	}
	for _, date := range []string{
		"2024-02-29T23:59:59Z", "2024-01-01t00:00:00.123456789123z",
		"2017-01-01T00:59:60+01:00", "1990-12-31T15:59:60-08:00",
		"2024-01-01T00:00:00-00:00",
	} {
		raw, _ := json.Marshal(map[string]any{"when": date})
		if e.ValidateCall("test", raw) != nil || e.ValidateOutput("test", raw) != nil {
			t.Fatalf("valid date-time rejected: %s", date)
		}
	}
	for _, date := range []string{
		"2023-02-29T12:00:00Z", "2024-04-31T12:00:00Z", "2024-13-01T12:00:00Z",
		"2024-01-01T24:00:00Z", "2024-01-01T12:00:00+24:00", "2024-01-01T12:00:00+01:60",
		"2024-01-01T12:00:61Z", "2016-12-31T23:58:60Z", "2016-06-30T23:59:60Z",
		"2024-01-01 12:00:00Z", "2024-01-01T12:00:00", "2024-01-01T12:00:00Z\n",
	} {
		raw, _ := json.Marshal(map[string]any{"when": date})
		if !errors.Is(e.ValidateCall("test", raw), ErrInvalidInput) ||
			!errors.Is(e.ValidateOutput("test", raw), ErrInvalidOutput) {
			t.Fatalf("invalid date-time accepted: %s", date)
		}
	}
}

func TestDateTimeCombinatorsAndPropertyNames(t *testing.T) {
	for _, tc := range []struct {
		name, schema, valid, invalid string
	}{
		{"anyOf", `{"type":"object","properties":{"v":{"anyOf":[{"format":"date-time"},{"const":"2023-02-29T00:00:00Z"}]}}}`,
			`{"v":"2023-02-29T00:00:00Z"}`, `{"v":"2023-02-30T00:00:00Z"}`},
		{"not", `{"type":"object","properties":{"v":{"not":{"format":"date-time"}}}}`,
			`{"v":"2023-02-29T00:00:00Z"}`, `{"v":"2024-02-29T00:00:00Z"}`},
		{"if", `{"type":"object","properties":{"v":{"if":{"format":"date-time"},"then":{"const":"2024-02-29T00:00:00Z"},"else":{"const":"2023-02-29T00:00:00Z"}}}}`,
			`{"v":"2023-02-29T00:00:00Z"}`, `{"v":"2023-02-30T00:00:00Z"}`},
		{"keys", `{"type":"object","propertyNames":{"format":"date-time"}}`,
			`{"2024-02-29T00:00:00Z":true}`, `{"2023-02-29T00:00:00Z":true}`},
		{"existing pattern", `{"type":"object","properties":{"v":{"type":"string","format":"date-time","pattern":"Z$"}}}`,
			`{"v":"2024-01-01T00:00:00Z"}`, `{"v":"2024-01-01T00:00:00+01:00"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := New(nil, []Tool{{Name: "test", InputSchema: json.RawMessage(tc.schema)}})
			if err != nil {
				t.Fatal("supported schema rejected")
			}
			if err := e.ValidateCall("test", []byte(tc.valid)); err != nil {
				t.Fatal("valid combinator case rejected")
			}
			if err := e.ValidateCall("test", []byte(tc.invalid)); !errors.Is(err, ErrInvalidInput) {
				t.Fatal("invalid combinator case accepted")
			}
		})
	}
}

func TestDateTimeOverloadFailsClosed(t *testing.T) {
	e, err := New(nil, []Tool{{Name: "test", InputSchema: json.RawMessage(`{"type":"object","properties":{"when":{"format":"date-time"}}}`)}})
	if err != nil {
		t.Fatal(err)
	}
	var invalid []string
	for i := 0; i <= maxInvalidDates; i++ {
		invalid = append(invalid, fmt.Sprintf("2023-02-29T00:%02d:%02dZ", i/60, i%60))
	}
	atLimit, err := json.Marshal(map[string]any{"when": "2024-01-01T00:00:00Z", "other": invalid[:maxInvalidDates]})
	if err != nil || e.ValidateCall("test", atLimit) != nil {
		t.Fatal("supported date-time workload rejected")
	}
	raw, err := json.Marshal(map[string]any{"other": invalid})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.ValidateCall("test", raw); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("unsupported date-time validation workload accepted")
	}
	oversized := `{"when":"2023-02-29T00:00:00.` + strings.Repeat("1", maxInvalidDateBytes) + `Z"}`
	if err := e.ValidateCall("test", []byte(oversized)); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("oversized invalid date-time accepted")
	}
}

func TestDateTimeConcurrentValidation(t *testing.T) {
	schema := `{"type":"object","properties":{"when":{"format":"date-time"}}}`
	e, err := New(nil, []Tool{{Name: "test", InputSchema: json.RawMessage(schema), OutputSchema: json.RawMessage(schema)}})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				if e.ValidateCall("test", []byte(`{"when":"2024-02-29T00:00:00Z"}`)) != nil ||
					!errors.Is(e.ValidateOutput("test", []byte(`{"when":"2023-02-29T00:00:00Z"}`)), ErrInvalidOutput) {
					t.Error("concurrent date-time validation failed")
					return
				}
			}
		})
	}
	wg.Wait()
}
