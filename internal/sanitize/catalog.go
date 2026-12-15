package sanitize

import (
	"context"
	"encoding/json"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// SanitizeTool inspects and copies a single MCP tool definition. It does not
// authorize the tool; policy assembly must still apply its allowlist and input
// constraints.
func (s *Sanitizer) SanitizeTool(ctx context.Context, input *mcp.Tool) (*mcp.Tool, error) {
	release, err := s.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if err := s.preflightTool(input, newBudget(s.maxResponseBytes, s.maxDepth)); err != nil {
		return nil, ErrRejected
	}
	budget := newBudget(s.maxResponseBytes, s.maxDepth)
	secrets := newSecretSet(s.maxSpanMatches)
	if err := s.collectToolSecrets(input, secrets); err != nil {
		return nil, ErrRejected
	}
	if err := secrets.prepare(s.replacement); err != nil {
		return nil, ErrRejected
	}
	safe, err := s.sanitizeTool(input, budget, secrets)
	if err != nil || ctx.Err() != nil {
		return nil, ErrRejected
	}
	return safe, nil
}

// SanitizeToolCatalog returns a fresh, fully inspected catalog page. The page
// is all-or-nothing: one unsafe tool or a name collision rejects the page.
func (s *Sanitizer) SanitizeToolCatalog(ctx context.Context, input *mcp.ListToolsResult) (*mcp.ListToolsResult, error) {
	release, err := s.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if input == nil || len(input.Tools) > s.maxCatalogTools {
		return nil, ErrRejected
	}
	preflight := newBudget(s.maxResponseBytes, s.maxDepth)
	secrets := newSecretSet(s.maxSpanMatches)
	if len(input.Meta) != 0 {
		if err := measureJSON(map[string]any(input.Meta), 1, preflight); err != nil {
			return nil, ErrRejected
		}
		if err := s.collectSecrets(map[string]any(input.Meta), false, 1, secrets); err != nil {
			return nil, ErrRejected
		}
	}
	if err := preflight.addString(input.NextCursor); err != nil {
		return nil, ErrRejected
	}
	if err := s.collectStringSecrets(input.NextCursor, secrets); err != nil {
		return nil, ErrRejected
	}

	names := make(map[string]struct{}, len(input.Tools))
	for _, tool := range input.Tools {
		if tool == nil {
			return nil, ErrRejected
		}
		if _, exists := names[tool.Name]; exists {
			return nil, ErrRejected
		}
		names[tool.Name] = struct{}{}
		if err := s.preflightTool(tool, preflight); err != nil {
			return nil, ErrRejected
		}
		if err := s.collectToolSecrets(tool, secrets); err != nil {
			return nil, ErrRejected
		}
	}
	if err := secrets.prepare(s.replacement); err != nil {
		return nil, ErrRejected
	}
	if input.NextCursor != "" {
		safeCursor, err := s.sanitizeString(input.NextCursor, secrets)
		if err != nil || safeCursor != input.NextCursor {
			return nil, ErrRejected
		}
	}

	safe := *input
	safe.Meta = nil
	safe.Tools = make([]*mcp.Tool, 0, len(input.Tools))
	budget := newBudget(s.maxResponseBytes, s.maxDepth)
	if err := budget.addString(input.NextCursor); err != nil {
		return nil, ErrRejected
	}
	for _, tool := range input.Tools {
		clean, err := s.sanitizeTool(tool, budget, secrets)
		if err != nil {
			return nil, ErrRejected
		}
		safe.Tools = append(safe.Tools, clean)
	}
	if ctx.Err() != nil {
		return nil, ErrRejected
	}
	return &safe, nil
}

func (s *Sanitizer) sanitizeTool(input *mcp.Tool, budget *budget, secrets *secretSet) (*mcp.Tool, error) {
	if input == nil || input.Name == "" || !utf8.ValidString(input.Name) {
		return nil, ErrRejected
	}
	if err := budget.addString(input.Name); err != nil {
		return nil, ErrRejected
	}
	if err := budget.addString(input.Title); err != nil {
		return nil, ErrRejected
	}
	if err := budget.addString(input.Description); err != nil {
		return nil, ErrRejected
	}

	var meta any
	if len(input.Meta) != 0 {
		var err error
		meta, err = cloneJSON(map[string]any(input.Meta), 1, budget)
		if err != nil {
			return nil, ErrRejected
		}
		if err := s.collectSecrets(meta, false, 1, secrets); err != nil {
			return nil, ErrRejected
		}
	}

	var safeAnnotations *mcp.ToolAnnotations
	if input.Annotations != nil {
		annotations := input.Annotations
		if err := budget.addString(annotations.Title); err != nil {
			return nil, ErrRejected
		}
		safeTitle, err := s.sanitizeString(annotations.Title, secrets)
		if err != nil {
			return nil, ErrRejected
		}
		safeAnnotations = &mcp.ToolAnnotations{
			DestructiveHint: cloneBool(annotations.DestructiveHint),
			IdempotentHint:  annotations.IdempotentHint,
			OpenWorldHint:   cloneBool(annotations.OpenWorldHint),
			ReadOnlyHint:    annotations.ReadOnlyHint,
			Title:           safeTitle,
		}
	}

	for _, icon := range input.Icons {
		if err := budget.addString(icon.Source); err != nil {
			return nil, ErrRejected
		}
		for _, size := range icon.Sizes {
			if err := budget.addString(size); err != nil {
				return nil, ErrRejected
			}
		}
	}

	if input.InputSchema == nil {
		return nil, ErrRejected
	}
	if _, ok := input.InputSchema.(map[string]any); !ok {
		return nil, ErrRejected
	}
	inputSchema, err := cloneJSON(input.InputSchema, 1, budget)
	if err != nil {
		return nil, ErrRejected
	}
	outputSchema, err := cloneOptionalJSON(input.OutputSchema, 1, budget)
	if err != nil {
		return nil, ErrRejected
	}
	if outputSchema != nil {
		if _, ok := outputSchema.(map[string]any); !ok {
			return nil, ErrRejected
		}
	}
	if err := s.collectSchemaSecrets(inputSchema, "", "", 1, secrets); err != nil {
		return nil, ErrRejected
	}
	if outputSchema != nil {
		if err := s.collectSchemaSecrets(outputSchema, "", "", 1, secrets); err != nil {
			return nil, ErrRejected
		}
	}
	name, err := s.sanitizeString(input.Name, secrets)
	if err != nil || name != input.Name {
		return nil, ErrRejected
	}
	title, err := s.sanitizeString(input.Title, secrets)
	if err != nil {
		return nil, ErrRejected
	}
	description, err := s.sanitizeString(input.Description, secrets)
	if err != nil {
		return nil, ErrRejected
	}
	inputSchema, err = s.sanitizeSchemaValue(inputSchema, "", "", 1, secrets)
	if err != nil {
		return nil, ErrRejected
	}
	if outputSchema != nil {
		outputSchema, err = s.sanitizeSchemaValue(outputSchema, "", "", 1, secrets)
		if err != nil {
			return nil, ErrRejected
		}
	}
	if safeAnnotations != nil {
		safeAnnotations.Title, err = s.sanitizeString(safeAnnotations.Title, secrets)
		if err != nil {
			return nil, ErrRejected
		}
	}

	return &mcp.Tool{
		Annotations:  safeAnnotations,
		Description:  description,
		InputSchema:  inputSchema,
		Name:         name,
		OutputSchema: outputSchema,
		Title:        title,
		Meta:         nil,
		Icons:        nil,
	}, nil
}

func (s *Sanitizer) collectToolSecrets(input *mcp.Tool, secrets *secretSet) error {
	if input == nil {
		return ErrRejected
	}
	for _, value := range []string{input.Name, input.Title, input.Description} {
		if err := s.collectStringSecrets(value, secrets); err != nil {
			return err
		}
	}
	if input.Annotations != nil {
		if err := s.collectStringSecrets(input.Annotations.Title, secrets); err != nil {
			return err
		}
	}
	if len(input.Meta) != 0 {
		if err := s.collectSecrets(map[string]any(input.Meta), false, 1, secrets); err != nil {
			return err
		}
	}
	for _, icon := range input.Icons {
		if err := s.collectStringSecrets(icon.Source, secrets); err != nil {
			return err
		}
		for _, size := range icon.Sizes {
			if err := s.collectStringSecrets(size, secrets); err != nil {
				return err
			}
		}
	}
	if input.InputSchema != nil {
		if err := s.collectSchemaSecrets(input.InputSchema, "", "", 1, secrets); err != nil {
			return err
		}
	}
	if input.OutputSchema != nil {
		if err := s.collectSchemaSecrets(input.OutputSchema, "", "", 1, secrets); err != nil {
			return err
		}
	}
	return nil
}

func (s *Sanitizer) preflightTool(input *mcp.Tool, budget *budget) error {
	if input == nil || input.Name == "" {
		return ErrRejected
	}
	for _, value := range []string{input.Name, input.Title, input.Description} {
		if err := budget.addString(value); err != nil {
			return err
		}
	}
	if input.Annotations != nil {
		if err := budget.addString(input.Annotations.Title); err != nil {
			return err
		}
	}
	if len(input.Meta) != 0 {
		if err := measureJSON(map[string]any(input.Meta), 1, budget); err != nil {
			return err
		}
	}
	if len(input.Icons) > budget.maxNodes-budget.nodes {
		return ErrRejected
	}
	for _, icon := range input.Icons {
		if err := budget.addString(icon.Source); err != nil {
			return err
		}
		if len(icon.Sizes) > budget.maxNodes-budget.nodes {
			return ErrRejected
		}
		for _, size := range icon.Sizes {
			if err := budget.addString(size); err != nil {
				return err
			}
		}
	}
	if _, ok := input.InputSchema.(map[string]any); !ok {
		return ErrRejected
	}
	if err := measureJSON(input.InputSchema, 1, budget); err != nil {
		return err
	}
	if input.OutputSchema != nil {
		if _, ok := input.OutputSchema.(map[string]any); !ok {
			return ErrRejected
		}
		if err := measureJSON(input.OutputSchema, 1, budget); err != nil {
			return err
		}
	}
	return nil
}

func (s *Sanitizer) collectSchemaSecrets(value any, parentKey, propertyName string, depth int, secrets *secretSet) error {
	if depth > s.maxDepth {
		return ErrRejected
	}
	switch current := value.(type) {
	case map[string]any:
		for key, child := range current {
			if key == "properties" {
				properties, ok := child.(map[string]any)
				if !ok {
					return ErrRejected
				}
				for name, schema := range properties {
					if err := s.collectSchemaSecrets(schema, "", name, depth+1, secrets); err != nil {
						return err
					}
				}
				continue
			}
			if (s.isSensitiveField(propertyName) || s.isSensitiveURLField(propertyName) || s.privacyProtectsSchemaProperty(propertyName)) &&
				(schemaValueKeyword(key) || key == "$ref" || key == "$dynamicRef") && child != nil {
				return ErrRejected
			}
			if key == "description" || key == "title" {
				if text, ok := child.(string); ok {
					if err := s.collectStringSecrets(text, secrets); err != nil {
						return err
					}
				}
			}
			if err := s.collectSchemaSecrets(child, key, propertyName, depth+1, secrets); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range current {
			if err := s.collectSchemaSecrets(child, parentKey, propertyName, depth+1, secrets); err != nil {
				return err
			}
		}
	case string:
		if parentKey == "description" || parentKey == "title" {
			return s.collectStringSecrets(current, secrets)
		}
	case nil, bool, json.Number, float64, float32, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return nil
	default:
		return ErrRejected
	}
	return nil
}

func (s *Sanitizer) sanitizeSchemaValue(value any, parentKey, propertyName string, depth int, secrets *secretSet) (any, error) {
	if depth > s.maxDepth {
		return nil, ErrRejected
	}
	switch current := value.(type) {
	case map[string]any:
		result := make(map[string]any, len(current))
		for key, child := range current {
			safeKey, err := s.sanitizeString(key, secrets)
			if err != nil || safeKey != key || secrets.containsIn(key) {
				return nil, ErrRejected
			}
			if key == "properties" {
				properties, ok := child.(map[string]any)
				if !ok {
					return nil, ErrRejected
				}
				safeProperties := make(map[string]any, len(properties))
				for name, schema := range properties {
					safeName, err := s.sanitizeString(name, secrets)
					if err != nil || safeName != name || secrets.containsIn(name) {
						return nil, ErrRejected
					}
					safeSchema, err := s.sanitizeSchemaValue(schema, "", name, depth+1, secrets)
					if err != nil {
						return nil, err
					}
					safeProperties[name] = safeSchema
				}
				result[key] = safeProperties
				continue
			}
			if (s.isSensitiveField(propertyName) || s.isSensitiveURLField(propertyName) || s.privacyProtectsSchemaProperty(propertyName)) &&
				(schemaValueKeyword(key) || key == "$ref" || key == "$dynamicRef") && child != nil {
				return nil, ErrRejected
			}
			safeChild, err := s.sanitizeSchemaValue(child, key, propertyName, depth+1, secrets)
			if err != nil {
				return nil, err
			}
			result[key] = safeChild
		}
		return result, nil
	case []any:
		result := make([]any, len(current))
		for i, child := range current {
			safeChild, err := s.sanitizeSchemaValue(child, parentKey, propertyName, depth+1, secrets)
			if err != nil {
				return nil, err
			}
			result[i] = safeChild
		}
		return result, nil
	case string:
		if parentKey == "description" || parentKey == "title" {
			return s.sanitizeString(current, secrets)
		}
		safeValue, err := s.sanitizeString(current, secrets)
		if err != nil || safeValue != current {
			return nil, ErrRejected
		}
		return current, nil
	case nil, bool, json.Number, float64, float32, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return current, nil
	default:
		return nil, ErrRejected
	}
}

func schemaValueKeyword(key string) bool {
	switch key {
	case "default", "const", "enum", "examples", "example":
		return true
	default:
		return false
	}
}

func cloneOptionalJSON(value any, depth int, budget *budget) (any, error) {
	if value == nil {
		return nil, nil
	}
	return cloneJSON(value, depth, budget)
}

func cloneBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}
