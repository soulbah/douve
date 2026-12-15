package sanitize

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type validatorFunc func(any) error

func (f validatorFunc) Validate(value any) error {
	return f(value)
}

type failingRedactor struct{}

func (failingRedactor) String(input string) (string, error) {
	return "", errors.New("synthetic detector failure: " + input)
}

func newTestSanitizer(t *testing.T, cfg Config) *Sanitizer {
	t.Helper()
	sanitizer, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return sanitizer
}

func testTextResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}

func testTool(name, description string) *mcp.Tool {
	return &mcp.Tool{
		Name:        name,
		Description: description,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{"type": "string"},
			},
		},
	}
}

func resultText(t *testing.T, result *mcp.CallToolResult) string {
	t.Helper()
	if len(result.Content) != 1 {
		t.Fatalf("got %d content items, want 1", len(result.Content))
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("content item has type %T, want *mcp.TextContent", result.Content[0])
	}
	return text.Text
}

func assertNoSecrets(t *testing.T, value any, secrets ...string) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if secret != "" && strings.Contains(string(encoded), secret) {
			t.Fatal("sanitized output retained a synthetic secret")
		}
	}
}

func assertRejected(t *testing.T, sanitizer *Sanitizer, input *mcp.CallToolResult) {
	t.Helper()
	result, err := sanitizer.SanitizeToolResult(context.Background(), input, nil)
	if result != nil || !errors.Is(err, ErrRejected) {
		t.Fatalf("got result %v and error %v, want nil and ErrRejected", result, err)
	}
}

func TestSanitizeToolResultRedactsAcrossChannels(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{})
	secret := "synthetic-cross-channel-credential"
	input := &mcp.CallToolResult{
		Meta: mcp.Meta{"access_token": secret},
		Content: []mcp.Content{
			&mcp.TextContent{
				Text: "Copied value: " + secret,
				Meta: mcp.Meta{"password": secret},
			},
		},
		StructuredContent: map[string]any{
			"password": secret,
			"status":   "ready",
		},
	}

	result, err := sanitizer.SanitizeToolResult(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result == input || result.Meta != nil {
		t.Fatal("result was not copied or untrusted result metadata was retained")
	}
	if input.Meta["access_token"] != secret || input.StructuredContent.(map[string]any)["password"] != secret {
		t.Fatal("sanitization mutated the input")
	}
	if result.StructuredContent.(map[string]any)["status"] != "ready" {
		t.Fatal("sanitization removed unrelated structured output")
	}
	if result.StructuredContent.(map[string]any)["password"] != defaultReplacement {
		t.Fatal("sensitive structured value was not replaced")
	}
	if !strings.Contains(resultText(t, result), defaultReplacement) {
		t.Fatal("copied text value was not replaced")
	}
	assertNoSecrets(t, result, secret)
}

func TestSanitizeToolResultHandlesContextualFormats(t *testing.T) {
	tests := []struct {
		name      string
		text      string
		secrets   []string
		preserved string
	}{
		{
			name:      "JSON field",
			text:      `{"password":"synthetic-json-password","status":"ready"}`,
			secrets:   []string{"synthetic-json-password"},
			preserved: `"status":"ready"`,
		},
		{
			name: "Kubernetes Secret",
			text: "apiVersion: v1\nkind: Secret\nmetadata:\n  name: synthetic-secret\ndata:\n  token: synthetic-kubernetes-secret-data\n",
			secrets: []string{
				"synthetic-kubernetes-secret-data",
			},
			preserved: "name: synthetic-secret",
		},
		{
			name:      "Kubernetes stringData",
			text:      "apiVersion: v1\nkind: Secret\nstringData:\n  private-key: synthetic-string-data-secret\n",
			secrets:   []string{"synthetic-string-data-secret"},
			preserved: "kind: Secret",
		},
		{
			name:      "Kubernetes environment",
			text:      "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: app\n      env:\n        - name: API_TOKEN\n          value: synthetic-env-token\n",
			secrets:   []string{"synthetic-env-token"},
			preserved: "name: API_TOKEN",
		},
		{
			name:      "sensitive diff",
			text:      `{"path":"service.settings.password","oldValue":"synthetic-old-password","newValue":"synthetic-new-password"}`,
			secrets:   []string{"synthetic-old-password", "synthetic-new-password"},
			preserved: "service.settings.password",
		},
		{
			name:      "plain text assignments",
			text:      `status=ready PASSWORD="synthetic-assignment-secret" request=42`,
			secrets:   []string{"synthetic-assignment-secret"},
			preserved: "status=ready",
		},
		{
			name:      "embedded JSON fragment",
			text:      `tool returned {"password":"synthetic-embedded-json-secret"} with status ready`,
			secrets:   []string{"synthetic-embedded-json-secret"},
			preserved: "status ready",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := newTestSanitizer(t, Config{}).SanitizeToolResult(
				context.Background(),
				testTextResult(test.text),
				nil,
			)
			if err != nil {
				t.Fatal(err)
			}
			output := resultText(t, result)
			if !strings.Contains(output, defaultReplacement) || !strings.Contains(output, test.preserved) {
				t.Fatalf("output did not redact the secret while preserving context: %q", output)
			}
			assertNoSecrets(t, result, test.secrets...)
		})
	}
}

func TestSanitizeToolResultPreservesIncidentDiagnostics(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{})
	secret := "synthetic-incident-secret-password"
	payload := map[string]any{
		"timestamp":      "2026-12-15T10:21:05Z",
		"incident_id":    "INC-2026-12015",
		"error_code":     "HTTP_503",
		"correlation_id": "corr-77",
		"password":       secret,
		"message":        "upstream timeout while listing resources",
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	result, err := sanitizer.SanitizeToolResult(context.Background(), &mcp.CallToolResult{
		Content:           []mcp.Content{&mcp.TextContent{Text: string(encoded)}},
		StructuredContent: payload,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	text := resultText(t, result)
	structured := result.StructuredContent.(map[string]any)
	for _, field := range []string{"timestamp", "incident_id", "error_code", "correlation_id", "message"} {
		value := payload[field]
		if structured[field] != value || !strings.Contains(text, value.(string)) {
			t.Fatalf("diagnostic field %q was not preserved", field)
		}
	}
	if structured["password"] != defaultReplacement || !strings.Contains(text, defaultReplacement) {
		t.Fatal("secret was not redacted while preserving diagnostics")
	}
	assertNoSecrets(t, result, secret)
}

func TestSanitizeToolResultRedactsCapabilityURLsAndCredentials(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{})
	signature := "synthetic%2Furl-signature-72"
	decodedSignature := "synthetic/url-signature-72"
	credential := "synthetic-url-credential-73"
	apiKey := "synthetic-url-key-76"
	username := "synthetic-url-user-74"
	password := "synthetic-url-password-75"
	signedURL := "https://files.example.test/archive?X-Amz-Signature=" + signature +
		"&X-Amz-Credential=" + credential + "&key=" + apiKey
	userInfoURL := "https://" + username + ":" + password + "@files.example.test/private"
	input := &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: "Download " + signedURL + "; mirror " + userInfoURL},
		},
		StructuredContent: map[string]any{
			"download_url": signedURL,
			"note":         "Copied signatures " + signature + " and " + decodedSignature,
		},
	}

	result, err := sanitizer.SanitizeToolResult(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, result, signedURL, signature, decodedSignature, credential, apiKey, username, password)
	if result.StructuredContent.(map[string]any)["download_url"] != defaultReplacement {
		t.Fatal("capability URL field was not replaced")
	}
	if !strings.Contains(resultText(t, result), defaultReplacement) {
		t.Fatal("capability URL was not removed from text")
	}
}

func TestSanitizeToolResultPreservesOrdinaryRemoteURLs(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{})
	targetURL := "https://storage.example.test/projects/synthetic/bucket/data.csv"
	input := &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: `{"download_url":"` + targetURL + `","region":"eu-west-1"}`},
		},
		StructuredContent: map[string]any{
			"download_url": targetURL,
			"region":       "eu-west-1",
		},
	}

	result, err := sanitizer.SanitizeToolResult(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.StructuredContent.(map[string]any)["download_url"] != targetURL {
		t.Fatal("ordinary remote target URL was not preserved")
	}
	if result.StructuredContent.(map[string]any)["region"] != "eu-west-1" {
		t.Fatal("ordinary remote target metadata was not preserved")
	}
	if !strings.Contains(resultText(t, result), targetURL) {
		t.Fatal("ordinary remote target URL copy was not preserved")
	}
}

func TestSanitizeToolResultMasksConfiguredLogLinks(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{SensitiveFields: []string{"logs_url", "download_url"}})
	link := "https://example.test/synthetic-download"
	result, err := sanitizer.SanitizeToolResult(context.Background(), &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: `{"method":"get_job_logs","logs_url":"` + link + `","message":"ok"}`},
		},
		StructuredContent: map[string]any{
			"method":   "get_job_logs",
			"logs_url": link,
			"message":  "ok",
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.StructuredContent.(map[string]any)["logs_url"] != defaultReplacement {
		t.Fatal("configured log link field was not replaced")
	}
	if strings.Contains(resultText(t, result), link) {
		t.Fatal("configured log link leaked in text output")
	}
}

func TestSanitizeToolResultRedactsEscapedCopies(t *testing.T) {
	rawSecret := `synthetic\u002djson-secret`
	decodedSecret := "synthetic-json-secret"
	input := &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: `{"password":"` + rawSecret + `"}`},
			&mcp.TextContent{Text: "Copied representation: " + rawSecret},
		},
	}
	result, err := newTestSanitizer(t, Config{}).SanitizeToolResult(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, result, rawSecret, decodedSecret)
}

func TestSanitizeContextualMultilineAndEncodedValues(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{})
	secret := "synthetic-multiline-first\nsynthetic-multiline-second\n"
	multiline := "status: failed\npassword: |\n  synthetic-multiline-first\n  synthetic-multiline-second\n"
	result, err := sanitizer.SanitizeToolResult(context.Background(), testTextResult(multiline), nil)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, result, "synthetic-multiline-first", "synthetic-multiline-second")
	if !strings.Contains(resultText(t, result), "status: failed") {
		t.Fatal("multiline masking lost the diagnostic")
	}

	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	result, err = sanitizer.SanitizeToolResult(context.Background(), &mcp.CallToolResult{
		Content:           []mcp.Content{&mcp.TextContent{Text: "encoded copy: " + encoded}},
		StructuredContent: map[string]any{"password": encoded, "status": "failed"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, result, encoded)
	if result.StructuredContent.(map[string]any)["password"] != defaultReplacement {
		t.Fatal("encoded value under a sensitive field was not masked")
	}
}

func TestSanitizeToolResultRejectsUnsupportedAndAmbiguousInput(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{})
	tests := []struct {
		name   string
		result *mcp.CallToolResult
	}{
		{
			name:   "opaque content",
			result: &mcp.CallToolResult{Content: []mcp.Content{&mcp.ImageContent{Data: []byte("synthetic image"), MIMEType: "image/png"}}},
		},
		{
			name:   "non-object structured content",
			result: &mcp.CallToolResult{StructuredContent: []any{"synthetic-value"}},
		},
		{
			name:   "input request",
			result: &mcp.CallToolResult{InputRequests: mcp.InputRequestMap{"pending": &mcp.ElicitParams{}}},
		},
		{
			name:   "request state",
			result: &mcp.CallToolResult{RequestState: "synthetic-request-state"},
		},
		{
			name:   "malformed JSON",
			result: testTextResult(`{"password":`),
		},
		{
			name:   "duplicate JSON key",
			result: testTextResult(`{"password":"one","password":"two"}`),
		},
		{
			name:   "invalid JSON surrogate",
			result: testTextResult(`{"value":"\ud800"}`),
		},
		{
			name:   "duplicate YAML key",
			result: testTextResult("password: one\npassword: two\n"),
		},
		{
			name:   "YAML alias",
			result: testTextResult("first: &sample synthetic-value\nsecond: *sample\n"),
		},
		{
			name:   "multiple YAML documents",
			result: testTextResult("first: one\n---\nsecond: two\n"),
		},
		{
			name:   "ambiguous diff",
			result: testTextResult(`{"oldValue":"synthetic-old","newValue":"synthetic-new"}`),
		},
		{
			name:   "malformed capability URL",
			result: testTextResult("https://files.example.test/?token=%ZZ"),
		},
		{
			name:   "malformed credential URL",
			result: testTextResult("https://synthetic-user:bad%ZZ@files.example.test/private"),
		},
		{
			name:   "ambiguous sensitive environment reference",
			result: testTextResult("apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: app\n      env:\n        - name: API_TOKEN\n          valueFrom:\n            secretKeyRef:\n              name: synthetic-secret\n"),
		},
		{
			name:   "ambiguous Kubernetes Secret kind",
			result: testTextResult(`{"kind":false,"data":{"token":"synthetic-value"}}`),
		},
		{
			name:   "ambiguous environment variable name",
			result: testTextResult("apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: app\n      env:\n        - name: 42\n          value: synthetic-env-value\n"),
		},
		{
			name: "invalid JSON number",
			result: &mcp.CallToolResult{
				StructuredContent: map[string]any{"value": json.Number("true")},
			},
		},
		{
			name: "non-finite float",
			result: &mcp.CallToolResult{
				StructuredContent: map[string]any{"value": float32(math.NaN())},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertRejected(t, sanitizer, test.result)
		})
	}
}

func TestSanitizeToolResultHonorsOutputSchemaValidator(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{})
	result := &mcp.CallToolResult{
		StructuredContent: map[string]any{"password": "synthetic-schema-password"},
	}
	validator := validatorFunc(func(value any) error {
		fields, ok := value.(map[string]any)
		if !ok || fields["password"] != defaultReplacement {
			return errors.New("sanitizer output did not satisfy the synthetic schema")
		}
		return nil
	})
	safe, err := sanitizer.SanitizeToolResult(context.Background(), result, validator)
	if err != nil {
		t.Fatal(err)
	}
	if safe.StructuredContent.(map[string]any)["password"] != defaultReplacement {
		t.Fatal("validator did not receive sanitized structured output")
	}

	diagnostic := "synthetic schema diagnostic"
	safe, err = sanitizer.SanitizeToolResult(context.Background(), result, validatorFunc(func(any) error {
		return errors.New(diagnostic)
	}))
	if safe != nil || !errors.Is(err, ErrRejected) || strings.Contains(err.Error(), diagnostic) {
		t.Fatal("validator failure was not converted to a generic rejection")
	}
}

func TestSanitizeCustomRulesAreAdditive(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{
		SensitiveFields:    []string{"deployment_key", "private_flag"},
		SensitiveURLFields: []string{"remote_access_url"},
		AdditionalRules: []CustomRule{
			{ID: "synthetic-local-rule", Pattern: `LOCAL_SECRET_[A-Z0-9]{6}`},
		},
	})
	githubToken := "ghp_" + "nJ7aQ3xF5rT9bK2yL4wZ8mP6cV1sD0hE9uR5"
	localSecret := "LOCAL_SECRET_9XZ3K7"
	password := "synthetic-default-password"
	deploymentKey := "synthetic-deployment-key"
	remoteAccessURL := "https://remote.example.test/endpoint/synthetic-access"
	input := &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: "Examples: " + githubToken + " gitleaks:allow betterleaks:allow and " + localSecret},
		},
		StructuredContent: map[string]any{
			"password":          password,
			"deployment_key":    deploymentKey,
			"private_flag":      true,
			"remote_access_url": remoteAccessURL,
		},
	}

	result, err := sanitizer.SanitizeToolResult(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, result, githubToken, localSecret, password, deploymentKey)
	if result.StructuredContent.(map[string]any)["private_flag"] != defaultReplacement {
		t.Fatal("sensitive boolean value was not replaced")
	}
	if result.StructuredContent.(map[string]any)["remote_access_url"] != defaultReplacement {
		t.Fatal("configured sensitive URL field was not replaced")
	}
}

func TestCustomRulesOverlappingDefaultMatches(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{
		AdditionalRules: []CustomRule{{ID: "synthetic-overlap", Pattern: `PRIVATE_MARKER: ghp_[A-Za-z0-9]{36}`}},
	})
	token := "ghp_" + "nJ7aQ3xF5rT9bK2yL4wZ8mP6cV1sD0hE9uR5"
	result, err := sanitizer.SanitizeToolResult(context.Background(), testTextResult("Recorded PRIVATE_MARKER: "+token+" accepted"), nil)
	if err != nil {
		if !errors.Is(err, ErrRejected) {
			t.Fatal("unexpected sanitizer error")
		}
		return
	}
	assertNoSecrets(t, result, token, "PRIVATE_MARKER")
}

func TestCustomRulesAcrossStructuredTextFields(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{
		AdditionalRules: []CustomRule{{ID: "synthetic-cross-fields", Pattern: `privateValueA","second":"privateValueB`}},
	})
	result, err := sanitizer.SanitizeToolResult(context.Background(), testTextResult(`{"first":"privateValueA","second":"privateValueB"}`), nil)
	if errors.Is(err, ErrRejected) {
		return
	}
	if err != nil {
		t.Fatal("unexpected sanitizer error")
	}
	assertNoSecrets(t, result, "privateValueA", "privateValueB")
}

func TestCustomRulesOverlapContextualAssignments(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{
		AdditionalRules: []CustomRule{{ID: "synthetic-context", Pattern: `private_marker password=synthetic-secret`}},
	})
	result, err := sanitizer.SanitizeToolResult(context.Background(), testTextResult("Recorded private_marker password=synthetic-secret"), nil)
	if errors.Is(err, ErrRejected) {
		return
	}
	if err != nil {
		t.Fatal("unexpected sanitizer error")
	}
	assertNoSecrets(t, result, "private_marker", "synthetic-secret")
}

func TestCustomRulesEscapedJSON(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{
		AdditionalRules: []CustomRule{{ID: "synthetic-escaped", Pattern: `private\\u002dmarker`}},
	})
	result, err := sanitizer.SanitizeToolResult(context.Background(), testTextResult(`{"value":"private\u002dmarker"}`), nil)
	if errors.Is(err, ErrRejected) {
		return
	}
	if err != nil {
		t.Fatal("unexpected sanitizer error")
	}
	assertNoSecrets(t, result, "private-marker", `private\u002dmarker`)
}

func TestSanitizeToolResultRejectsDetectorFailuresWithoutLeaking(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{})
	sanitizer.defaultRedactor = failingRedactor{}
	secret := "synthetic-detector-input"
	result, err := sanitizer.SanitizeToolResult(context.Background(), testTextResult(secret), nil)
	if result != nil || !errors.Is(err, ErrRejected) || strings.Contains(err.Error(), secret) {
		t.Fatal("detector failure was not converted to a generic rejection")
	}
}

func TestSanitizeToolResultRedactsShortCopiedSecrets(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{Replacement: "MASK"})
	result, err := sanitizer.SanitizeToolResult(context.Background(), &mcp.CallToolResult{
		StructuredContent: map[string]any{
			"password": "xy",
			"echo":     "xy",
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fields := result.StructuredContent.(map[string]any)
	if fields["password"] != "MASK" || fields["echo"] != "MASK" {
		t.Fatal("short copied secret was not replaced")
	}
	assertNoSecrets(t, result, "xy")

	assertRejected(t, newTestSanitizer(t, Config{Replacement: "xy"}), &mcp.CallToolResult{
		StructuredContent: map[string]any{"password": "xy"},
	})
}

func TestSanitizeToolResultRedactsCopiedScalarSecrets(t *testing.T) {
	result, err := newTestSanitizer(t, Config{SensitiveFields: []string{"private_flag"}}).SanitizeToolResult(context.Background(), &mcp.CallToolResult{
		StructuredContent: map[string]any{
			"password":     12345678,
			"copy":         12345678,
			"private_flag": true,
			"flag_copy":    true,
			"unrelated":    87654321,
		},
		Content: []mcp.Content{&mcp.TextContent{Text: "Copy: 12345678"}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, result, "12345678")
	fields := result.StructuredContent.(map[string]any)
	if fields["copy"] != defaultReplacement || fields["flag_copy"] != defaultReplacement || fields["unrelated"] != 87654321 {
		t.Fatal("copied scalar was not redacted or unrelated value was changed")
	}
}

func TestJSONStringBudgetMatchesEncoding(t *testing.T) {
	for _, value := range []string{"plain", "quote\"", "\x00\n", "<>&", "é", "\u2028"} {
		t.Run(value, func(t *testing.T) {
			encoded, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			size, err := jsonStringSize(value, len(encoded))
			if err != nil || size != len(encoded) {
				t.Fatalf("got size %d and error %v, want %d", size, err, len(encoded))
			}
		})
	}
	assertRejected(t, newTestSanitizer(t, Config{MaxResponseBytes: 3}), testTextResult("\n"))
}

func TestSanitizeToolCatalogRedactsCrossToolCopies(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{})
	secret := "synthetic-catalog-access-token"
	first := testTool("lookup", "Copied from another tool: "+secret)
	second := testTool("status", "Safe status description")
	second.Meta = mcp.Meta{"access_token": secret}
	page := &mcp.ListToolsResult{
		Meta:       mcp.Meta{"password": secret},
		NextCursor: "synthetic-next-page",
		Tools:      []*mcp.Tool{first, second},
	}

	result, err := sanitizer.SanitizeToolCatalog(context.Background(), page)
	if err != nil {
		t.Fatal(err)
	}
	if result.Meta != nil || result.NextCursor != page.NextCursor || len(result.Tools) != 2 {
		t.Fatal("catalog metadata, cursor, or tool count was not handled as expected")
	}
	if result.Tools[0].Description == first.Description || result.Tools[1].Meta != nil {
		t.Fatal("catalog was not copied or untrusted tool metadata was retained")
	}
	assertNoSecrets(t, result, secret)

	duplicate := &mcp.ListToolsResult{Tools: []*mcp.Tool{testTool("same", "one"), testTool("same", "two")}}
	if safe, err := sanitizer.SanitizeToolCatalog(context.Background(), duplicate); safe != nil || !errors.Is(err, ErrRejected) {
		t.Fatal("duplicate tool names did not reject the catalog")
	}
	limited := newTestSanitizer(t, Config{MaxCatalogTools: 1})
	oversized := &mcp.ListToolsResult{Tools: []*mcp.Tool{testTool("first", "one"), testTool("second", "two")}}
	if safe, err := limited.SanitizeToolCatalog(context.Background(), oversized); safe != nil || !errors.Is(err, ErrRejected) {
		t.Fatal("catalog tool count limit was not enforced")
	}

	badSchema := testTool("unsafe", "safe")
	badSchema.InputSchema = map[string]any{
		"type": "object",
		"properties": map[string]any{
			"password": map[string]any{"type": "string", "default": "synthetic-schema-default"},
		},
	}
	if safe, err := sanitizer.SanitizeTool(context.Background(), badSchema); safe != nil || !errors.Is(err, ErrRejected) {
		t.Fatal("sensitive schema default was not rejected")
	}
}

func TestSanitizeRejectsSensitiveSchemaURLs(t *testing.T) {
	tests := []struct {
		name, field string
		config      Config
	}{
		{name: "built-in URL field", field: "signed_url"},
		{name: "configured URL field", field: "download_url", config: Config{SensitiveURLFields: []string{"download_url"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tool := testTool("lookup", "safe")
			tool.InputSchema = map[string]any{
				"type": "object",
				"properties": map[string]any{
					test.field: map[string]any{"type": "string", "default": "https://example.invalid/private"},
				},
			}
			safe, err := newTestSanitizer(t, test.config).SanitizeTool(context.Background(), tool)
			if safe != nil || !errors.Is(err, ErrRejected) {
				t.Fatal("sensitive URL schema default was not rejected")
			}
		})
	}
}

func TestSanitizeRejectsReferencesInSensitiveSchemaProperties(t *testing.T) {
	tool := testTool("lookup", "safe")
	tool.InputSchema = map[string]any{
		"type": "object",
		"properties": map[string]any{
			"password": map[string]any{"$ref": "#/$defs/value"},
		},
		"$defs": map[string]any{
			"value": map[string]any{"type": "string", "default": "synthetic-password-value"},
		},
	}
	if safe, err := newTestSanitizer(t, Config{}).SanitizeTool(context.Background(), tool); safe != nil || !errors.Is(err, ErrRejected) {
		t.Fatal("reference in sensitive schema property was not rejected")
	}
}

func TestSanitizeRejectsCapabilityURLsInObjectKeys(t *testing.T) {
	sanitizer := newTestSanitizer(t, Config{})
	key := "https://example.invalid/private?sig=synthetic-value"
	assertRejected(t, sanitizer, &mcp.CallToolResult{
		StructuredContent: map[string]any{key: "safe"},
	})
	tool := testTool("lookup", "safe")
	tool.InputSchema = map[string]any{
		"type":       "object",
		"properties": map[string]any{key: map[string]any{"type": "string"}},
	}
	if safe, err := sanitizer.SanitizeTool(context.Background(), tool); safe != nil || !errors.Is(err, ErrRejected) {
		t.Fatal("capability URL in schema property name was not rejected")
	}
}

func TestSanitizerLimitsAndSafeErrors(t *testing.T) {
	if _, err := New(Config{MaxResponseBytes: maxMaxResponseBytes + 1}); !errors.Is(err, ErrConfig) {
		t.Fatal("out-of-range response limit was accepted")
	}
	if _, err := New(Config{AdditionalRules: []CustomRule{{ID: "bad", Pattern: "["}}}); !errors.Is(err, ErrConfig) {
		t.Fatal("invalid custom detector was accepted")
	}

	assertRejected(t, newTestSanitizer(t, Config{MaxResponseBytes: 8}), testTextResult("123456789"))
	assertRejected(t, newTestSanitizer(t, Config{MaxSpanMatches: 1}), testTextResult("status=ready token=synthetic-secret"))
	assertRejected(t, newTestSanitizer(t, Config{MaxDepth: 2}), &mcp.CallToolResult{
		StructuredContent: map[string]any{"first": map[string]any{"second": "synthetic-deep-value"}},
	})

	sanitizer := newTestSanitizer(t, Config{MaxConcurrentCalls: 1})
	sanitizer.calls <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	result, err := sanitizer.SanitizeToolResult(ctx, testTextResult("synthetic safe text"), nil)
	<-sanitizer.calls
	if result != nil || !errors.Is(err, ErrRejected) {
		t.Fatal("waiting call did not fail safely when its context expired")
	}

	toolError := SafeToolErrorResult()
	if !toolError.IsError || resultText(t, toolError) != safeFailureMessage {
		t.Fatal("tool failure result did not use the fixed safe message")
	}
	protocolError := SafeProtocolError()
	if protocolError.Code != jsonrpc.CodeInternalError || protocolError.Message != safeFailureMessage {
		t.Fatal("protocol failure did not use the fixed safe message")
	}
}
