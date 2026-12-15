package sanitize

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/soulbah/douve/internal/jsonutil"
)

type budget struct {
	maxBytes int
	used     int
	maxDepth int
	maxNodes int
	nodes    int
}

func newBudget(maxBytes, maxDepth int) *budget {
	maxNodes := maxBytes / 4
	if maxNodes < 1 {
		maxNodes = 1
	}
	if maxNodes > 100_000 {
		maxNodes = 100_000
	}
	return &budget{maxBytes: maxBytes, maxDepth: maxDepth, maxNodes: maxNodes}
}

func (b *budget) addBytes(size int) error {
	if size < 0 || size > b.maxBytes-b.used {
		return ErrRejected
	}
	b.used += size
	return nil
}

func (b *budget) addString(value string) error {
	size, err := jsonStringSize(value, b.maxBytes-b.used)
	if err != nil {
		return err
	}
	return b.addBytes(size)
}

func jsonStringSize(value string, limit int) (int, error) {
	if !utf8.ValidString(value) || limit < 2 {
		return 0, ErrRejected
	}
	size := 2
	for index := 0; index < len(value); {
		increment := 0
		char := value[index]
		switch {
		case char == '"' || char == '\\' || char == '\b' || char == '\f' || char == '\n' || char == '\r' || char == '\t':
			increment = 2
		case char < 0x20 || char == '<' || char == '>' || char == '&':
			increment = 6
		case char < utf8.RuneSelf:
			increment = 1
		default:
			r, sizeBytes := utf8.DecodeRuneInString(value[index:])
			if r == '\u2028' || r == '\u2029' {
				increment = 6
			} else {
				increment = sizeBytes
			}
			index += sizeBytes
		}
		if increment > limit-size {
			return 0, ErrRejected
		}
		size += increment
		if char < utf8.RuneSelf {
			index++
		}
	}
	return size, nil
}

func (b *budget) addNode(depth int) error {
	if depth > b.maxDepth || b.nodes >= b.maxNodes {
		return ErrRejected
	}
	b.nodes++
	return b.addBytes(1)
}

func cloneJSON(value any, depth int, b *budget) (any, error) {
	if err := b.addNode(depth); err != nil {
		return nil, err
	}
	switch current := value.(type) {
	case nil:
		return nil, b.addBytes(4)
	case bool:
		if current {
			return current, b.addBytes(4)
		}
		return current, b.addBytes(5)
	case string:
		if err := b.addString(current); err != nil {
			return nil, err
		}
		return current, nil
	case json.Number:
		if !validJSONNumber(current) {
			return nil, ErrRejected
		}
		if err := b.addBytes(len(current)); err != nil {
			return nil, err
		}
		return current, nil
	case float64:
		if math.IsNaN(current) || math.IsInf(current, 0) {
			return nil, ErrRejected
		}
		return current, b.addBytes(len(strconv.FormatFloat(current, 'g', -1, 64)))
	case float32:
		if math.IsNaN(float64(current)) || math.IsInf(float64(current), 0) {
			return nil, ErrRejected
		}
		return current, b.addBytes(len(strconv.FormatFloat(float64(current), 'g', -1, 32)))
	case int:
		return current, b.addBytes(len(strconv.Itoa(current)))
	case int8:
		return current, b.addBytes(len(strconv.FormatInt(int64(current), 10)))
	case int16:
		return current, b.addBytes(len(strconv.FormatInt(int64(current), 10)))
	case int32:
		return current, b.addBytes(len(strconv.FormatInt(int64(current), 10)))
	case int64:
		return current, b.addBytes(len(strconv.FormatInt(current, 10)))
	case uint:
		return current, b.addBytes(len(strconv.FormatUint(uint64(current), 10)))
	case uint8:
		return current, b.addBytes(len(strconv.FormatUint(uint64(current), 10)))
	case uint16:
		return current, b.addBytes(len(strconv.FormatUint(uint64(current), 10)))
	case uint32:
		return current, b.addBytes(len(strconv.FormatUint(uint64(current), 10)))
	case uint64:
		return current, b.addBytes(len(strconv.FormatUint(current, 10)))
	case map[string]any:
		if err := b.addBytes(2); err != nil {
			return nil, err
		}
		if len(current) > b.maxNodes-b.nodes {
			return nil, ErrRejected
		}
		keys := sortedKeys(current)
		result := make(map[string]any, len(current))
		for i, key := range keys {
			if i > 0 {
				if err := b.addBytes(1); err != nil {
					return nil, err
				}
			}
			if err := b.addString(key); err != nil {
				return nil, err
			}
			if err := b.addBytes(1); err != nil {
				return nil, err
			}
			child, err := cloneJSON(current[key], depth+1, b)
			if err != nil {
				return nil, err
			}
			result[key] = child
		}
		return result, nil
	case map[string]string:
		if err := b.addBytes(2); err != nil {
			return nil, err
		}
		if len(current) > b.maxNodes-b.nodes {
			return nil, ErrRejected
		}
		result := make(map[string]any, len(current))
		for i, key := range sortedKeys(current) {
			if i > 0 {
				if err := b.addBytes(1); err != nil {
					return nil, err
				}
			}
			if err := b.addString(key); err != nil {
				return nil, err
			}
			if err := b.addBytes(1); err != nil {
				return nil, err
			}
			child, err := cloneJSON(current[key], depth+1, b)
			if err != nil {
				return nil, err
			}
			result[key] = child
		}
		return result, nil
	case []any:
		if err := b.addBytes(2); err != nil {
			return nil, err
		}
		if len(current) > b.maxNodes-b.nodes {
			return nil, ErrRejected
		}
		result := make([]any, len(current))
		for i, item := range current {
			if i > 0 {
				if err := b.addBytes(1); err != nil {
					return nil, err
				}
			}
			child, err := cloneJSON(item, depth+1, b)
			if err != nil {
				return nil, err
			}
			result[i] = child
		}
		return result, nil
	case []string:
		if err := b.addBytes(2); err != nil {
			return nil, err
		}
		if len(current) > b.maxNodes-b.nodes {
			return nil, ErrRejected
		}
		result := make([]any, len(current))
		for i, item := range current {
			if i > 0 {
				if err := b.addBytes(1); err != nil {
					return nil, err
				}
			}
			child, err := cloneJSON(item, depth+1, b)
			if err != nil {
				return nil, err
			}
			result[i] = child
		}
		return result, nil
	default:
		return nil, ErrRejected
	}
}

func measureJSON(value any, depth int, b *budget) error {
	if err := b.addNode(depth); err != nil {
		return err
	}
	switch current := value.(type) {
	case nil:
		return b.addBytes(4)
	case bool:
		if current {
			return b.addBytes(4)
		}
		return b.addBytes(5)
	case string:
		return b.addString(current)
	case json.Number:
		if !validJSONNumber(current) {
			return ErrRejected
		}
		return b.addBytes(len(current))
	case float64:
		if math.IsNaN(current) || math.IsInf(current, 0) {
			return ErrRejected
		}
		return b.addBytes(len(strconv.FormatFloat(current, 'g', -1, 64)))
	case float32:
		if math.IsNaN(float64(current)) || math.IsInf(float64(current), 0) {
			return ErrRejected
		}
		return b.addBytes(len(strconv.FormatFloat(float64(current), 'g', -1, 32)))
	case int:
		return b.addBytes(len(strconv.Itoa(current)))
	case int8:
		return b.addBytes(len(strconv.FormatInt(int64(current), 10)))
	case int16:
		return b.addBytes(len(strconv.FormatInt(int64(current), 10)))
	case int32:
		return b.addBytes(len(strconv.FormatInt(int64(current), 10)))
	case int64:
		return b.addBytes(len(strconv.FormatInt(current, 10)))
	case uint:
		return b.addBytes(len(strconv.FormatUint(uint64(current), 10)))
	case uint8:
		return b.addBytes(len(strconv.FormatUint(uint64(current), 10)))
	case uint16:
		return b.addBytes(len(strconv.FormatUint(uint64(current), 10)))
	case uint32:
		return b.addBytes(len(strconv.FormatUint(uint64(current), 10)))
	case uint64:
		return b.addBytes(len(strconv.FormatUint(current, 10)))
	case map[string]any:
		if err := b.addBytes(2); err != nil {
			return err
		}
		if len(current) > b.maxNodes-b.nodes {
			return ErrRejected
		}
		index := 0
		for key, child := range current {
			if index > 0 {
				if err := b.addBytes(1); err != nil {
					return err
				}
			}
			if err := b.addString(key); err != nil {
				return err
			}
			if err := b.addBytes(1); err != nil {
				return err
			}
			if err := measureJSON(child, depth+1, b); err != nil {
				return err
			}
			index++
		}
		return nil
	case []any:
		if err := b.addBytes(2); err != nil {
			return err
		}
		if len(current) > b.maxNodes-b.nodes {
			return ErrRejected
		}
		for i, child := range current {
			if i > 0 {
				if err := b.addBytes(1); err != nil {
					return err
				}
			}
			if err := measureJSON(child, depth+1, b); err != nil {
				return err
			}
		}
		return nil
	default:
		return ErrRejected
	}
}

func parseJSON(input string, maxDepth, maxBytes int) (any, error) {
	if len(input) > maxBytes || !jsonutil.ValidUnicode([]byte(input)) {
		return nil, ErrRejected
	}
	decoder := json.NewDecoder(strings.NewReader(input))
	decoder.UseNumber()
	maxNodes := maxParseNodes(maxBytes)
	nodes := 0
	value, err := decodeJSONValue(decoder, 1, maxDepth, maxNodes, &nodes)
	if err != nil {
		return nil, ErrRejected
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrRejected
	}
	return value, nil
}

func decodeJSONValue(decoder *json.Decoder, depth, maxDepth, maxNodes int, nodes *int) (any, error) {
	if depth > maxDepth {
		return nil, ErrRejected
	}
	*nodes++
	if *nodes > maxNodes {
		return nil, ErrRejected
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch current := token.(type) {
	case json.Delim:
		switch current {
		case '{':
			result := make(map[string]any)
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok || !utf8.ValidString(key) {
					return nil, ErrRejected
				}
				if _, exists := result[key]; exists {
					return nil, ErrRejected
				}
				child, err := decodeJSONValue(decoder, depth+1, maxDepth, maxNodes, nodes)
				if err != nil {
					return nil, err
				}
				result[key] = child
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim('}') {
				return nil, ErrRejected
			}
			return result, nil
		case '[':
			result := make([]any, 0)
			for decoder.More() {
				child, err := decodeJSONValue(decoder, depth+1, maxDepth, maxNodes, nodes)
				if err != nil {
					return nil, err
				}
				result = append(result, child)
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') {
				return nil, ErrRejected
			}
			return result, nil
		default:
			return nil, ErrRejected
		}
	case string, json.Number, bool, nil:
		return current, nil
	default:
		return nil, ErrRejected
	}
}

func parseYAML(input string, maxDepth, maxBytes int) (any, error) {
	if len(input) > maxBytes || !utf8.ValidString(input) {
		return nil, ErrRejected
	}
	if err := preflightYAML(input, maxDepth, maxParseNodes(maxBytes)); err != nil {
		return nil, ErrRejected
	}
	decoder := yaml.NewDecoder(strings.NewReader(input))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		return nil, ErrRejected
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, ErrRejected
	}
	nodes := 0
	value, err := yamlNodeValue(&document, 1, maxDepth, maxParseNodes(maxBytes), &nodes)
	if err != nil {
		return nil, ErrRejected
	}
	return value, nil
}

func yamlNodeValue(node *yaml.Node, depth, maxDepth, maxNodes int, nodes *int) (any, error) {
	if depth > maxDepth || node == nil {
		return nil, ErrRejected
	}
	*nodes++
	if *nodes > maxNodes {
		return nil, ErrRejected
	}
	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) != 1 {
			return nil, ErrRejected
		}
		return yamlNodeValue(node.Content[0], depth+1, maxDepth, maxNodes, nodes)
	case yaml.MappingNode:
		if len(node.Content)%2 != 0 {
			return nil, ErrRejected
		}
		result := make(map[string]any, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			keyNode := node.Content[i]
			if keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" || keyNode.Value == "<<" || !utf8.ValidString(keyNode.Value) {
				return nil, ErrRejected
			}
			if _, exists := result[keyNode.Value]; exists {
				return nil, ErrRejected
			}
			value, err := yamlNodeValue(node.Content[i+1], depth+1, maxDepth, maxNodes, nodes)
			if err != nil {
				return nil, err
			}
			result[keyNode.Value] = value
		}
		return result, nil
	case yaml.SequenceNode:
		result := make([]any, 0, len(node.Content))
		for _, child := range node.Content {
			value, err := yamlNodeValue(child, depth+1, maxDepth, maxNodes, nodes)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		return result, nil
	case yaml.ScalarNode:
		switch node.Tag {
		case "!!str":
			return node.Value, nil
		case "!!null":
			return nil, nil
		case "!!bool":
			value, err := strconv.ParseBool(strings.ToLower(node.Value))
			if err != nil {
				return nil, ErrRejected
			}
			return value, nil
		case "!!int":
			var value any
			if err := node.Decode(&value); err != nil {
				return nil, ErrRejected
			}
			switch number := value.(type) {
			case int:
				return int64(number), nil
			case int64, uint64:
				return number, nil
			default:
				return nil, ErrRejected
			}
		case "!!float":
			var value float64
			if err := node.Decode(&value); err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
				return nil, ErrRejected
			}
			return value, nil
		case "!!timestamp":
			return node.Value, nil
		default:
			return nil, ErrRejected
		}
	case yaml.AliasNode:
		return nil, ErrRejected
	default:
		return nil, ErrRejected
	}
}

func preflightYAML(input string, maxDepth, maxNodes int) error {
	indentDepth := 0
	indents := []int{0}
	flowDepth := 0
	nodes := 0
	var quote byte
	escaped := false

	for lineStart := 0; lineStart < len(input); {
		lineEnd := strings.IndexByte(input[lineStart:], '\n')
		if lineEnd < 0 {
			lineEnd = len(input)
		} else {
			lineEnd += lineStart
		}
		line := input[lineStart:lineEnd]
		indent := 0
		for indent < len(line) && line[indent] == ' ' {
			indent++
		}
		if indent < len(line) && line[indent] == '\t' {
			return ErrRejected
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if lineEnd == len(input) {
				break
			}
			lineStart = lineEnd + 1
			continue
		}
		for len(indents) > 1 && indent < indents[len(indents)-1] {
			indents = indents[:len(indents)-1]
		}
		if indent > indents[len(indents)-1] {
			indents = append(indents, indent)
		}
		indentDepth = len(indents) - 1
		if indentDepth > maxDepth*2+2 {
			return ErrRejected
		}
		nodes++
		if nodes > maxNodes {
			return ErrRejected
		}

		for i := 0; i < len(line); i++ {
			char := line[i]
			if quote == '"' {
				if escaped {
					escaped = false
					continue
				}
				if char == '\\' {
					escaped = true
					continue
				}
				if char == '"' {
					quote = 0
				}
				continue
			}
			if quote == '\'' {
				if char == '\'' {
					if i+1 < len(line) && line[i+1] == '\'' {
						i++
					} else {
						quote = 0
					}
				}
				continue
			}
			if char == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
				break
			}
			switch char {
			case '"', '\'':
				quote = char
			case '{', '[':
				flowDepth++
				nodes++
			case '}', ']':
				flowDepth--
				if flowDepth < 0 {
					return ErrRejected
				}
			case ',':
				if flowDepth > 0 {
					nodes++
				}
			}
			if flowDepth > maxDepth || nodes > maxNodes {
				return ErrRejected
			}
		}
		if lineEnd == len(input) {
			break
		}
		lineStart = lineEnd + 1
	}
	if flowDepth != 0 || quote != 0 {
		return ErrRejected
	}
	return nil
}

func maxParseNodes(maxBytes int) int {
	nodes := maxBytes / 4
	if nodes < 1 {
		return 1
	}
	if nodes > 100_000 {
		return 100_000
	}
	return nodes
}

func validJSONNumber(value json.Number) bool {
	if value == "" {
		return false
	}
	first := value[0]
	if first != '-' && (first < '0' || first > '9') {
		return false
	}
	return json.Valid([]byte(value))
}

func scalarSecret(value any) string {
	switch current := value.(type) {
	case bool:
		return strconv.FormatBool(current)
	case string:
		return current
	case json.Number:
		return current.String()
	case int:
		return strconv.Itoa(current)
	case int8:
		return strconv.FormatInt(int64(current), 10)
	case int16:
		return strconv.FormatInt(int64(current), 10)
	case int32:
		return strconv.FormatInt(int64(current), 10)
	case int64:
		return strconv.FormatInt(current, 10)
	case uint:
		return strconv.FormatUint(uint64(current), 10)
	case uint8:
		return strconv.FormatUint(uint64(current), 10)
	case uint16:
		return strconv.FormatUint(uint64(current), 10)
	case uint32:
		return strconv.FormatUint(uint64(current), 10)
	case uint64:
		return strconv.FormatUint(current, 10)
	case float32:
		return strconv.FormatFloat(float64(current), 'g', -1, 32)
	case float64:
		return strconv.FormatFloat(current, 'g', -1, 64)
	default:
		return ""
	}
}

func mapKindIsSecret(value map[string]any) (bool, error) {
	rawKind, exists := value["kind"]
	if !exists {
		return false, nil
	}
	kind, ok := rawKind.(string)
	if !ok || strings.TrimSpace(kind) == "" {
		if _, hasData := value["data"]; hasData {
			return false, ErrRejected
		}
		if _, hasStringData := value["stringData"]; hasStringData {
			return false, ErrRejected
		}
		return false, nil
	}
	return strings.EqualFold(kind, "Secret"), nil
}

func (s *Sanitizer) envValueSensitive(value map[string]any) (bool, error) {
	rawName, hasName := value["name"]
	if !hasName {
		return false, nil
	}
	name, ok := rawName.(string)
	if !ok || strings.TrimSpace(name) == "" {
		if _, hasValue := value["value"]; hasValue {
			return false, ErrRejected
		}
		if _, hasValueFrom := value["valueFrom"]; hasValueFrom {
			return false, ErrRejected
		}
		return false, nil
	}
	if !s.isSensitiveField(name) {
		return false, nil
	}
	if reference, exists := value["valueFrom"]; exists && reference != nil {
		return false, ErrRejected
	}
	return true, nil
}

func (s *Sanitizer) diffSensitivity(value map[string]any, inherited bool) (bool, bool, error) {
	_, hasOld := value["oldValue"]
	_, hasNew := value["newValue"]
	if !hasOld && !hasNew {
		return false, false, nil
	}
	if inherited {
		return true, true, nil
	}

	foundContext := false
	isSensitive := false
	for _, key := range []string{"path", "field", "key", "name", "variable"} {
		raw, exists := value[key]
		if !exists {
			continue
		}
		name, ok := raw.(string)
		if !ok || strings.TrimSpace(name) == "" {
			return false, true, ErrRejected
		}
		foundContext = true
		if s.isSensitiveField(name) || s.sensitivePath(name) {
			isSensitive = true
		}
	}
	if !foundContext {
		return false, true, ErrRejected
	}
	return isSensitive, true, nil
}

func (s *Sanitizer) sensitivePath(path string) bool {
	segments := strings.FieldsFunc(path, func(r rune) bool {
		switch r {
		case '.', '/', '[', ']', '{', '}', ':', ' ', '\t':
			return true
		default:
			return false
		}
	})
	for _, segment := range segments {
		if s.isSensitiveField(segment) {
			return true
		}
	}
	return false
}

func sortedKeys[V any](value map[string]V) []string {
	keys := make([]string, 0, len(value))
	for key := range value {
		keys = append(keys, key)
	}
	sortStrings(keys)
	return keys
}

func sortStrings(values []string) {
	sort.Strings(values)
}
