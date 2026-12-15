package spike

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/betterleaks/betterleaks/v2/redact"
	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.yaml.in/yaml/v3"

	"github.com/soulbah/douve/internal/testserver"
)

// This seam tests failure handling without defining a product sanitizer.
type textRedactor interface {
	String(string) (string, error)
}

type failedRedactor struct{}

func (failedRedactor) String(input string) (string, error) {
	return "", errors.New("synthetic scanner failure: " + input)
}

func safeRedact(r textRedactor, input string) (string, error) {
	output, err := r.String(input)
	if err != nil {
		return "", errors.New("redaction failed")
	}
	return output, nil
}

func TestRedactorSpike(t *testing.T) {
	r, err := redact.New(redact.WithPrecompile(), redact.WithReplacement("[REDACTED]"))
	if err != nil {
		t.Fatal(err)
	}
	// A constructed GitHub-format token, never a real credential.
	token := "ghp_" + "nJ7aQ3xF5rT9bK2yL4wZ8mP6cV1sD0hE9uR5"
	input := "status=ok GITHUB_TOKEN=" + token + " request=42"
	got, err := safeRedact(r, input)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, token) || !strings.Contains(got, "[REDACTED]") || !strings.Contains(got, "status=ok") || !strings.Contains(got, "request=42") {
		t.Fatal("redaction did not preserve the expected safe context")
	}
	got, err = safeRedact(failedRedactor{}, input)
	if err == nil || got != "" || strings.Contains(err.Error(), token) {
		t.Fatal("scanner failure did not produce a safe error")
	}
}

func TestYAMLAndSchemaSpike(t *testing.T) {
	type config struct {
		Version int `yaml:"version"`
	}
	for _, input := range []string{"version: 1\nunknown: true\n", "version: 1\nversion: 2\n"} {
		decoder := yaml.NewDecoder(strings.NewReader(input))
		decoder.KnownFields(true)
		var result config
		if err := decoder.Decode(&result); err == nil {
			t.Fatal("invalid configuration was accepted")
		}
	}
	var schema jsonschema.Schema
	if err := json.Unmarshal([]byte(`{"type":"object","properties":{"nested":{"type":"object","properties":{"method":{"const":"read"}},"required":["method"],"additionalProperties":false}},"required":["nested"],"additionalProperties":false}`), &schema); err != nil {
		t.Fatal(err)
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		value any
		valid bool
	}{
		{map[string]any{"nested": map[string]any{"method": "read"}}, true},
		{map[string]any{"nested": map[string]any{"method": "write"}}, false},
		{map[string]any{"nested": map[string]any{"method": "read", "extra": true}}, false},
	} {
		if valid := resolved.Validate(tc.value) == nil; valid != tc.valid {
			t.Fatalf("unexpected schema validation result: got %v, want %v", valid, tc.valid)
		}
	}
}

func TestMCPStdioSpike(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "synthetic-mcp-server")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-o", binary, "./testdata/mcp-server")
	build.Dir = "../.."
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build synthetic server: %v\n%s", err, output)
	}
	connect := func(t *testing.T) (context.Context, *mcp.ClientSession, *bytes.Buffer) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		t.Cleanup(cancel)
		cmd := exec.Command(binary)
		stderr := new(bytes.Buffer)
		cmd.Stderr = stderr
		client := mcp.NewClient(&mcp.Implementation{Name: "spike-client", Version: "0.0.0"}, &mcp.ClientOptions{
			Capabilities:   &mcp.ClientCapabilities{},
			MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
		})
		session, err := client.Connect(ctx, &mcp.CommandTransport{
			Command: cmd, MaxLineLength: testserver.MaxLineLength, TerminateDuration: time.Second,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = session.Close() })
		return ctx, session, stderr
	}

	t.Run("capabilities, result and errors", func(t *testing.T) {
		ctx, session, stderr := connect(t)
		caps := session.InitializeResult().Capabilities
		if caps.Tools == nil || caps.Tools.ListChanged || caps.Resources != nil || caps.Prompts != nil || caps.Logging != nil {
			t.Fatalf("unexpected advertised capabilities: %+v", caps)
		}
		_, err := session.ListResources(ctx, nil)
		var wireErr *jsonrpc.Error
		if !errors.As(err, &wireErr) || wireErr.Code != jsonrpc.CodeMethodNotFound {
			t.Fatal("expected resources/list to be unavailable")
		}
		_, err = session.ListPrompts(ctx, nil)
		if !errors.As(err, &wireErr) || wireErr.Code != jsonrpc.CodeMethodNotFound {
			t.Fatal("expected prompts/list to be unavailable")
		}
		tools, err := session.ListTools(ctx, nil)
		if err != nil || len(tools.Tools) != 4 {
			t.Fatalf("list tools: %v", err)
		}
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"message": "synthetic"}})
		if err != nil || result.IsError {
			t.Fatalf("echo failed: %v", err)
		}
		if len(result.Content) != 1 {
			t.Fatal("expected one text content item")
		}
		text, ok := result.Content[0].(*mcp.TextContent)
		if !ok || !strings.Contains(text.Text, "synthetic") || result.StructuredContent == nil {
			t.Fatal("expected text and structured output")
		}
		var outputSchema any
		for _, tool := range tools.Tools {
			if tool.Name == "echo" {
				outputSchema = tool.OutputSchema
			}
		}
		rawSchema, err := json.Marshal(outputSchema)
		if err != nil {
			t.Fatal(err)
		}
		var schema jsonschema.Schema
		if err := json.Unmarshal(rawSchema, &schema); err != nil {
			t.Fatal(err)
		}
		resolved, err := schema.Resolve(nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := resolved.Validate(result.StructuredContent); err != nil {
			t.Fatal("structured output does not satisfy its advertised schema")
		}
		if err := resolved.Validate(map[string]any{"message": 42}); err == nil {
			t.Fatal("incompatible replacement unexpectedly satisfied the output schema")
		}
		result, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "fail", Arguments: map[string]any{}})
		if err != nil || !result.IsError {
			t.Fatal("expected an MCP tool error")
		}
		if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "missing", Arguments: map[string]any{}}); err == nil {
			t.Fatal("expected an MCP protocol error")
		}
		callCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		if _, err := session.CallTool(callCtx, &mcp.CallToolParams{Name: "wait", Arguments: map[string]any{}}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected deadline exceeded, got %v", err)
		}
		if err := session.Close(); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(stderr.String(), "synthetic upstream stderr") {
			t.Fatal("expected separate upstream stderr")
		}
	})
	t.Run("oversized response is rejected", func(t *testing.T) {
		ctx, session, _ := connect(t)
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "large", Arguments: map[string]any{}})
		if err == nil || result != nil {
			t.Fatal("oversized response was not rejected")
		}
	})
	t.Run("oversized request is rejected", func(t *testing.T) {
		ctx, session, _ := connect(t)
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"message": strings.Repeat("x", 32*1024)}})
		if err == nil || result != nil {
			t.Fatal("oversized request was not rejected")
		}
	})
}
