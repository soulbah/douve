package policy

import (
	"encoding/json"
	"errors"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
)

var errInvalidSchema = errors.New("invalid or unsupported schema")

type compiledSchema struct {
	resolved *jsonschema.Resolved
	upstream *jsonschema.Schema
	formats  int
	work     int
}

func compileSchemaValue(value any) (*compiledSchema, error) {
	data, err := json.Marshal(value)
	if err != nil || len(data) > maxSchemaBytes {
		return nil, errInvalidSchema
	}
	var schema jsonschema.Schema
	if err := json.Unmarshal(data, &schema); err != nil {
		return nil, errInvalidSchema
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return nil, errInvalidSchema
	}
	return &compiledSchema{resolved: resolved}, nil
}

func compileUpstream(data []byte, output bool) (*compiledSchema, error) {
	value, err := decodeJSON(data, maxSchemaBytes, maxConfigDepth)
	if err != nil || !validUpstream(value, 0) {
		return nil, errInvalidSchema
	}
	root, ok := value.(map[string]any)
	if !ok {
		return nil, errInvalidSchema
	}
	if root["type"] != "object" {
		branches, isUnion := root["oneOf"].([]any)
		if !output || root["type"] != nil || !isUnion || len(branches) == 0 {
			return nil, errInvalidSchema
		}
	}
	var schema jsonschema.Schema
	if err := json.Unmarshal(data, &schema); err != nil {
		return nil, errInvalidSchema
	}
	formats, work, ok := prepareUpstream(&schema)
	if !ok {
		return nil, errInvalidSchema
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return nil, errInvalidSchema
	}
	return &compiledSchema{resolved: resolved, upstream: &schema, formats: formats, work: work}, nil
}

func validConstraint(value any, depth int, root bool) bool {
	if depth > maxConfigDepth {
		return false
	}
	m, ok := object(value, "type", "properties", "required", "additionalProperties", "enum", "const",
		"minimum", "maximum", "minLength", "maxLength", "items", "maxItems", "pattern")
	if !ok {
		return false
	}
	typ, ok := m["type"].(string)
	if !ok || !slices.Contains([]string{"object", "array", "string", "number", "integer", "boolean", "null"}, typ) || root && typ != "object" {
		return false
	}
	if x, present := m["enum"]; present {
		if !validEnum(x) {
			return false
		}
	}
	for k := range m {
		switch k {
		case "properties", "required", "additionalProperties":
			if typ != "object" {
				return false
			}
		case "items", "maxItems":
			if typ != "array" {
				return false
			}
		case "minimum", "maximum":
			if typ != "integer" && typ != "number" {
				return false
			}
			switch m[k].(type) {
			case yamlInt, float64:
			default:
				return false
			}
		case "minLength", "maxLength", "pattern":
			if typ != "string" {
				return false
			}
		}
	}
	for _, k := range []string{"minLength", "maxLength", "maxItems"} {
		if x, present := m[k]; present {
			n, ok := x.(yamlInt)
			if !ok || n < 0 || n > 1<<20 {
				return false
			}
		}
	}
	if x, present := m["pattern"]; present {
		pattern, ok := x.(string)
		if !ok || len(pattern) < 2 || len(pattern) > 256 || !strings.HasPrefix(pattern, "^") || !strings.HasSuffix(pattern, "$") {
			return false
		}
		parsed, err := syntax.Parse(pattern, syntax.Perl)
		if err != nil || parsed.Op != syntax.OpConcat || len(parsed.Sub) < 2 ||
			parsed.Sub[0].Op != syntax.OpBeginText || parsed.Sub[len(parsed.Sub)-1].Op != syntax.OpEndText {
			return false
		}
	}
	switch typ {
	case "object":
		if m["additionalProperties"] != false {
			return false
		}
		properties := map[string]any{}
		if x, present := m["properties"]; present {
			properties, ok = x.(map[string]any)
			if !ok {
				return false
			}
		}
		for _, child := range properties {
			if !validConstraint(child, depth+1, false) {
				return false
			}
		}
		if x, present := m["required"]; present {
			required, ok := stringList(x, func(s string) bool { return s != "" })
			if !ok {
				return false
			}
			for _, name := range required {
				if _, exists := properties[name]; !exists {
					return false
				}
			}
		}
	case "array":
		if child, present := m["items"]; !present || !validConstraint(child, depth+1, false) {
			return false
		}
	}
	return true
}

// validUpstream rejects unsupported vocabulary rather than silently ignoring it.
func validUpstream(value any, depth int) bool {
	if depth > maxConfigDepth {
		return false
	}
	if _, ok := value.(bool); ok {
		return true
	}
	m, ok := value.(map[string]any)
	if !ok {
		return false
	}
	for k, v := range m {
		switch k {
		case "$ref":
			ref, ok := v.(string)
			if !ok || !localDefinitionRef.MatchString(ref) {
				return false
			}
		case "format":
			if v != "date-time" {
				return false
			}
		case "type":
			validType := func(s string) bool {
				return slices.Contains([]string{"object", "array", "string", "number", "integer", "boolean", "null"}, s)
			}
			if s, ok := v.(string); ok {
				if !validType(s) {
					return false
				}
			} else if types, ok := stringList(v, validType); !ok || len(types) == 0 {
				return false
			}
		case "title", "description":
			if _, ok := v.(string); !ok {
				return false
			}
		case "deprecated", "readOnly", "writeOnly", "uniqueItems":
			if _, ok := v.(bool); !ok {
				return false
			}
		case "default", "const":
		case "examples":
			if _, ok := v.([]any); !ok {
				return false
			}
		case "enum":
			if !validEnum(v) {
				return false
			}
		case "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum":
			if _, ok := v.(float64); !ok {
				return false
			}
		case "minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties", "minContains", "maxContains":
			n, ok := v.(float64)
			if !ok || n < 0 || n > 1<<20 || n != float64(int(n)) {
				return false
			}
		case "pattern":
			pattern, ok := v.(string)
			if !ok || len(pattern) > 256 {
				return false
			}
			if _, err := regexp.Compile(pattern); err != nil {
				return false
			}
		case "required":
			if _, ok := stringList(v, func(string) bool { return true }); !ok {
				return false
			}
		case "dependentRequired":
			dependencies, ok := v.(map[string]any)
			if !ok {
				return false
			}
			for _, dependency := range dependencies {
				if _, ok := stringList(dependency, func(string) bool { return true }); !ok {
					return false
				}
			}
		case "properties", "patternProperties", "$defs", "definitions", "dependentSchemas":
			children, ok := v.(map[string]any)
			if !ok {
				return false
			}
			for _, child := range children {
				if !validUpstream(child, depth+1) {
					return false
				}
			}
		case "additionalProperties", "items", "contains", "propertyNames", "not", "if", "then", "else", "unevaluatedItems", "unevaluatedProperties":
			if !validUpstream(v, depth+1) {
				return false
			}
		case "allOf", "anyOf", "oneOf", "prefixItems":
			children, ok := v.([]any)
			if !ok {
				return false
			}
			for _, child := range children {
				if !validUpstream(child, depth+1) {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

func validEnum(value any) bool {
	values, ok := value.([]any)
	if !ok || len(values) == 0 || len(values) > 4096 {
		return false
	}
	seen := make(map[string]bool, len(values))
	for _, v := range values {
		data, err := json.Marshal(v)
		if err != nil || seen[string(data)] {
			return false
		}
		seen[string(data)] = true
	}
	return true
}
