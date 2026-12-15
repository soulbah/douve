package policy

import (
	"regexp"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
)

const (
	maxUpstreamNodes     = 2048
	maxUpstreamExpansion = 4096
	maxInvalidDates      = 64
	maxInvalidDateBytes  = 4096
	maxFormatWork        = 1 << 20
	maxValidationWork    = 512 << 20
	dateTimePattern      = `^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])[Tt]([01][0-9]|2[0-3]):[0-5][0-9]:([0-5][0-9]|60)(\.[0-9]+)?([Zz]|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`
)

var (
	localDefinitionRef = regexp.MustCompile(`^#/(?:\$defs|definitions)/[A-Za-z0-9_.-]+$`)
	dateTimeSyntax     = regexp.MustCompile(dateTimePattern)
)

// schemaChildren returns schema applicators, optionally including definitions.
func schemaChildren(s *jsonschema.Schema, definitions bool) []*jsonschema.Schema {
	var children []*jsonschema.Schema
	for _, m := range []map[string]*jsonschema.Schema{
		s.Properties, s.PatternProperties, s.DependentSchemas,
	} {
		for _, child := range m {
			children = append(children, child)
		}
	}
	if definitions {
		for _, m := range []map[string]*jsonschema.Schema{s.Defs, s.Definitions} {
			for _, child := range m {
				children = append(children, child)
			}
		}
	}
	for _, child := range []*jsonschema.Schema{
		s.AdditionalProperties, s.Items, s.Contains, s.PropertyNames, s.Not,
		s.If, s.Then, s.Else, s.UnevaluatedItems, s.UnevaluatedProperties,
	} {
		if child != nil {
			children = append(children, child)
		}
	}
	for _, list := range [][]*jsonschema.Schema{s.AllOf, s.AnyOf, s.OneOf, s.PrefixItems} {
		children = append(children, list...)
	}
	return children
}

func prepareUpstream(root *jsonschema.Schema) (int, int, bool) {
	var nodes []*jsonschema.Schema
	var collect func(*jsonschema.Schema) bool
	collect = func(s *jsonschema.Schema) bool {
		if s == nil || len(nodes) >= maxUpstreamNodes {
			return false
		}
		nodes = append(nodes, s)
		for _, child := range schemaChildren(s, true) {
			if !collect(child) {
				return false
			}
		}
		return true
	}
	if !collect(root) {
		return 0, 0, false
	}

	targets := make(map[*jsonschema.Schema]*jsonschema.Schema)
	for _, s := range nodes {
		if s.Ref == "" {
			continue
		}
		if !localDefinitionRef.MatchString(s.Ref) {
			return 0, 0, false
		}
		parts := strings.Split(s.Ref, "/")
		defs := root.Defs
		if parts[1] == "definitions" {
			defs = root.Definitions
		}
		targets[s] = defs[parts[2]]
		if targets[s] == nil {
			return 0, 0, false
		}
	}

	type graphInfo struct{ depth, cost, work int }
	info := make(map[*jsonschema.Schema]graphInfo)
	active := make(map[*jsonschema.Schema]bool)
	var visit func(*jsonschema.Schema, int) (graphInfo, bool)
	visit = func(s *jsonschema.Schema, depth int) (graphInfo, bool) {
		if depth > maxConfigDepth || active[s] {
			return graphInfo{}, false
		}
		if result, ok := info[s]; ok {
			return result, depth+result.depth-1 <= maxConfigDepth
		}
		active[s] = true
		result := graphInfo{
			depth: 1,
			cost:  1,
			work:  1 + len(s.Enum) + len(s.Required) + len(s.DependentRequired) + len(s.Pattern),
		}
		for pattern := range s.PatternProperties {
			result.work += len(pattern)
		}
		for _, required := range s.DependentRequired {
			result.work += len(required)
		}
		children := schemaChildren(s, false)
		if target := targets[s]; target != nil {
			children = append(children, target)
		}
		for _, child := range children {
			sub, ok := visit(child, depth+1)
			if !ok || sub.cost > maxUpstreamExpansion-result.cost {
				return graphInfo{}, false
			}
			result.cost += sub.cost
			result.work += sub.work
			result.depth = max(result.depth, sub.depth+1)
		}
		delete(active, s)
		info[s] = result
		return result, true
	}
	for _, node := range nodes {
		if _, ok := visit(node, 1); !ok {
			return 0, 0, false
		}
	}

	formats := 0
	for _, s := range nodes {
		if s.Format == "date-time" {
			formats++
			s.AllOf = append(s.AllOf, &jsonschema.Schema{Pattern: dateTimePattern})
		}
	}
	work := 0
	if len(targets) > 0 || formats > 0 {
		work = info[root].work
		if formats > 0 {
			// Static and instance-specific format assertions add two nodes.
			work *= 3
		}
	}
	return formats, work, true
}

func (s *compiledSchema) validate(value any, size int) bool {
	if s.work > 0 && size > maxValidationWork/s.work {
		return false
	}
	if s.formats == 0 {
		return s.resolved.Validate(value) == nil
	}
	invalid := make(map[string]bool)
	bytes := 0
	var collect func(any) bool
	collect = func(value any) bool {
		switch v := value.(type) {
		case string:
			if !invalid[v] && dateTimeSyntax.MatchString(v) && !validDateTime(v) {
				bytes += len(v)
				if len(invalid) >= maxInvalidDates || bytes > maxInvalidDateBytes ||
					bytes*s.formats > maxFormatWork {
					return false
				}
				invalid[v] = true
			}
		case []any:
			for _, child := range v {
				if !collect(child) {
					return false
				}
			}
		case map[string]any:
			for key, child := range v {
				if !collect(key) || !collect(child) {
					return false
				}
			}
		}
		return true
	}
	if !collect(value) {
		return false
	}
	if len(invalid) == 0 {
		return s.resolved.Validate(value) == nil
	}
	if size > maxValidationWork/s.work/len(invalid) {
		return false
	}

	// The library ignores format. Inject the invalid values into each format
	// subschema so its own combinators, conditionals and references still apply.
	values := make([]any, 0, len(invalid))
	for v := range invalid {
		values = append(values, v)
	}
	schema := s.upstream.CloneSchemas()
	var addInvalid func(*jsonschema.Schema)
	addInvalid = func(node *jsonschema.Schema) {
		if node.Format == "date-time" {
			node.AllOf = append(node.AllOf, &jsonschema.Schema{Not: &jsonschema.Schema{Enum: values}})
		}
		for _, child := range schemaChildren(node, true) {
			addInvalid(child)
		}
	}
	addInvalid(schema)
	resolved, err := schema.Resolve(nil)
	return err == nil && resolved.Validate(value) == nil
}

func validDateTime(value string) bool {
	normalized := []byte(value)
	normalized[10] = 'T'
	if normalized[len(normalized)-1] == 'z' {
		normalized[len(normalized)-1] = 'Z'
	}
	leap := string(normalized[17:19]) == "60"
	if leap {
		copy(normalized[17:19], "59")
	}
	parsed, err := time.Parse(time.RFC3339Nano, string(normalized))
	if err != nil {
		return false
	}
	if !leap {
		return true
	}
	utc := parsed.UTC()
	return utc.Hour() == 23 && utc.Minute() == 59 && leapSecondDates[utc.Format("2006-01-02")]
}

// IANA leap-seconds.list, through the last insertion on 2016-12-31.
var leapSecondDates = map[string]bool{
	"1972-06-30": true, "1972-12-31": true, "1973-12-31": true,
	"1974-12-31": true, "1975-12-31": true, "1976-12-31": true,
	"1977-12-31": true, "1978-12-31": true, "1979-12-31": true,
	"1981-06-30": true, "1982-06-30": true, "1983-06-30": true,
	"1985-06-30": true, "1987-12-31": true, "1989-12-31": true,
	"1990-12-31": true, "1992-06-30": true, "1993-06-30": true,
	"1994-06-30": true, "1995-12-31": true, "1997-06-30": true,
	"1998-12-31": true, "2005-12-31": true, "2008-12-31": true,
	"2012-06-30": true, "2015-06-30": true, "2016-12-31": true,
}
