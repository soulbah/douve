package sanitize

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func privacyTestKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func TestBusinessPrivacyAcrossChannels(t *testing.T) {
	key := privacyTestKey(t)
	s := newTestSanitizer(t, Config{
		MaskFields:      []string{"email"},
		PseudonymFields: []string{"customer_id"},
		PseudonymKey:    key,
	})
	input := &mcp.CallToolResult{
		StructuredContent: map[string]any{
			"records": []any{map[string]any{"email": "person@example.test", "customer_id": "customer-123"}},
			"copy":    "person@example.test customer-123",
		},
		Content: []mcp.Content{
			&mcp.TextContent{Text: `{"email":"person@example.test","customer_id":"customer-123"}`},
			&mcp.TextContent{Text: "email=person@example.test customer_id=customer-123"},
		},
	}
	result, err := s.SanitizeToolResult(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	records := result.StructuredContent.(map[string]any)["records"].([]any)
	record := records[0].(map[string]any)
	token, ok := record["customer_id"].(string)
	if !ok || !strings.HasPrefix(token, "pseudonym:") || record["email"] != defaultReplacement {
		t.Fatal("business fields were not transformed")
	}
	text := result.Content[0].(*mcp.TextContent).Text
	var jsonCopy map[string]any
	if json.Unmarshal([]byte(text), &jsonCopy) != nil || jsonCopy["customer_id"] != token || jsonCopy["email"] != defaultReplacement {
		t.Fatal("JSON text and structured content diverged")
	}
	plain := result.Content[1].(*mcp.TextContent).Text
	if !strings.Contains(plain, token) || !strings.Contains(plain, defaultReplacement) {
		t.Fatal("plain-text assignments were not protected")
	}
	assertNoSecrets(t, result, "person@example.test", "customer-123")

	again, err := s.SanitizeToolResult(context.Background(), input, nil)
	if err != nil || again.StructuredContent.(map[string]any)["records"].([]any)[0].(map[string]any)["customer_id"] != token {
		t.Fatal("pseudonym was not stable across calls")
	}
	other := newTestSanitizer(t, Config{PseudonymFields: []string{"customer_id"}, PseudonymKey: privacyTestKey(t)})
	changed, err := other.SanitizeToolResult(context.Background(), &mcp.CallToolResult{
		StructuredContent: map[string]any{"customer_id": "customer-123"},
	}, nil)
	if err != nil || changed.StructuredContent.(map[string]any)["customer_id"] == token {
		t.Fatal("different keys did not produce different pseudonyms")
	}
}

func TestBusinessPrivacyYAMLAndDiscardedMetadata(t *testing.T) {
	s := newTestSanitizer(t, Config{
		MaskFields:      []string{"email"},
		PseudonymFields: []string{"customer_id"},
		PseudonymKey:    privacyTestKey(t),
	})
	input := &mcp.CallToolResult{
		Meta: mcp.Meta{"email": "person@example.test", "customer_id": "customer-234"},
		Content: []mcp.Content{
			&mcp.TextContent{Text: "record:\n  email: person@example.test\n  customer_id: customer-234\n"},
			&mcp.TextContent{Text: "copies person@example.test customer-234"},
		},
	}
	result, err := s.SanitizeToolResult(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	yamlCopy, err := parseYAML(result.Content[0].(*mcp.TextContent).Text, 64, 1<<20)
	if err != nil {
		t.Fatal("protected YAML is invalid")
	}
	record := yamlCopy.(map[string]any)["record"].(map[string]any)
	token, ok := record["customer_id"].(string)
	if !ok || !strings.HasPrefix(token, "pseudonym:") || record["email"] != defaultReplacement ||
		!strings.Contains(result.Content[1].(*mcp.TextContent).Text, token) || result.Meta != nil {
		t.Fatal("YAML or metadata copies were not protected")
	}
	assertNoSecrets(t, result, "person@example.test", "customer-234")
}

func TestBusinessProjectionProtectsExcludedMetadataCopies(t *testing.T) {
	s := newTestSanitizer(t, Config{ProjectFields: true, AllowedFields: []string{"status"}})
	for _, test := range []struct {
		name  string
		input *mcp.CallToolResult
	}{
		{
			name: "result metadata",
			input: &mcp.CallToolResult{
				Meta:              mcp.Meta{"hidden": "synthetic-private-value"},
				StructuredContent: map[string]any{"status": "synthetic-private-value"},
			},
		},
		{
			name: "content metadata",
			input: &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{
					Meta: mcp.Meta{"hidden": "synthetic-private-value"},
					Text: `{"status":"synthetic-private-value"}`,
				}},
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := s.SanitizeToolResult(context.Background(), test.input, nil)
			if err != nil {
				t.Fatal(err)
			}
			assertNoSecrets(t, result, "synthetic-private-value")
		})
	}
}

func TestBusinessPrivacyPseudonymizesScalarCopies(t *testing.T) {
	s := newTestSanitizer(t, Config{PseudonymFields: []string{"customer_id"}, PseudonymKey: privacyTestKey(t)})
	result, err := s.SanitizeToolResult(context.Background(), &mcp.CallToolResult{
		StructuredContent: map[string]any{"customer_id": "1234567890", "copy": 1234567890},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	values := result.StructuredContent.(map[string]any)
	token, ok := values["customer_id"].(string)
	if !ok || !strings.HasPrefix(token, "pseudonym:") || values["copy"] != token {
		t.Fatal("numeric copy of an identifier was not pseudonymized")
	}
}

func TestBusinessProjectionAndSecretPriority(t *testing.T) {
	s := newTestSanitizer(t, Config{
		ProjectFields: true, AllowedFields: []string{"records", "customer_id", "password", "status", "copy"},
		PseudonymFields: []string{"customer_id", "password"}, PseudonymKey: privacyTestKey(t),
	})
	input := &mcp.CallToolResult{
		StructuredContent: map[string]any{
			"records": []any{map[string]any{
				"customer_id": "customer-456", "password": "synthetic-private-password", "status": "ready", "hidden": "private-value",
			}},
			"copy": "private-value synthetic-private-password",
		},
		Content: []mcp.Content{&mcp.TextContent{Text: `{"records":[{"customer_id":"customer-456","password":"synthetic-private-password","status":"ready","hidden":"private-value"}],"copy":"private-value synthetic-private-password"}`}},
	}
	result, err := s.SanitizeToolResult(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	record := result.StructuredContent.(map[string]any)["records"].([]any)[0].(map[string]any)
	if _, exists := record["hidden"]; exists || record["password"] != defaultReplacement || record["status"] != "ready" {
		t.Fatal("projection or secret precedence failed")
	}
	assertNoSecrets(t, result, "customer-456", "synthetic-private-password", "private-value")
}

func TestBusinessPrivacyRejectsAmbiguousResults(t *testing.T) {
	key := privacyTestKey(t)
	tests := []struct {
		name  string
		cfg   Config
		input *mcp.CallToolResult
	}{
		{"wrong case", Config{MaskFields: []string{"email"}}, testTextResult(`{"Email":"person@example.test"}`)},
		{"wrong type", Config{PseudonymFields: []string{"customer_id"}, PseudonymKey: key}, testTextResult(`{"customer_id":12}`)},
		{"empty identifier", Config{PseudonymFields: []string{"customer_id"}, PseudonymKey: key}, testTextResult(`{"customer_id":""}`)},
		{"plaintext projection", Config{ProjectFields: true, AllowedFields: []string{"status"}}, testTextResult("unstructured data")},
		{"embedded projection", Config{ProjectFields: true, AllowedFields: []string{"status"}}, testTextResult(`{"status":"{\"hidden\":\"private\"}"}`)},
		{"short copy", Config{PseudonymFields: []string{"customer_id"}, PseudonymKey: key}, testTextResult(`{"customer_id":"ab","copy":"prefix ab suffix"}`)},
		{"identifier in token", Config{PseudonymFields: []string{"customer_id"}, PseudonymKey: key}, testTextResult(`{"customer_id":"pseudonym:"}`)},
		{"duplicate keys", Config{MaskFields: []string{"email"}}, testTextResult(`{"email":"one","email":"two"}`)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertRejected(t, newTestSanitizer(t, test.cfg), test.input)
		})
	}
	s := newTestSanitizer(t, Config{MaskFields: []string{"email"}})
	_, err := s.SanitizeToolResult(context.Background(), testTextResult(`{"email":"person@example.test"}`), validatorFunc(func(any) error {
		return errors.New("synthetic schema failure")
	}))
	if !errors.Is(err, ErrRejected) {
		t.Fatal("incompatible transformed output accepted")
	}
}

func TestBusinessPrivacyPreservesSecretPrecedence(t *testing.T) {
	s := newTestSanitizer(t, Config{
		PseudonymFields: []string{"customer_id"},
		PseudonymKey:    privacyTestKey(t),
		AdditionalRules: []CustomRule{{ID: "synthetic", Pattern: `PRIVATE_MARKER_[A-Z]+`}},
	})
	for _, input := range []*mcp.CallToolResult{
		testTextResult(`{"customer_id":"synthetic-shared-value","password":"synthetic-shared-value","copy":"synthetic-shared-value"}`),
		testTextResult(`{"customer_id":"PRIVATE_MARKER_VALUE","copy":"PRIVATE_MARKER_VALUE"}`),
	} {
		result, err := s.SanitizeToolResult(context.Background(), input, nil)
		if err != nil {
			t.Fatal(err)
		}
		text := resultText(t, result)
		if strings.Contains(text, "pseudonym:") || strings.Contains(text, "synthetic-shared-value") ||
			strings.Contains(text, "PRIVATE_MARKER_VALUE") || !strings.Contains(text, defaultReplacement) {
			t.Fatal("secret was exposed or pseudonymized instead of masked")
		}
	}
}

func TestBusinessPrivacyRejectsSensitiveCatalogExamples(t *testing.T) {
	s := newTestSanitizer(t, Config{MaskFields: []string{"email"}})
	for _, field := range []string{"email", "Email"} {
		tool := testTool("synthetic", "A synthetic tool")
		tool.OutputSchema = map[string]any{
			"type": "object",
			"properties": map[string]any{
				field: map[string]any{"type": "string", "examples": []any{"person@example.test"}},
			},
		}
		if result, err := s.SanitizeTool(context.Background(), tool); result != nil || !errors.Is(err, ErrRejected) {
			t.Fatal("protected schema example was exposed")
		}
	}
}
