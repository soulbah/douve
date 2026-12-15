package sanitize

import (
	"context"
	"errors"
	"testing"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func FuzzSanitizeToolResultText(f *testing.F) {
	seeds := []string{
		`{"password":"synthetic-seed-password","status":"ready"}`,
		"apiVersion: v1\nkind: Secret\ndata:\n  token: synthetic-seed-token\n",
		`ts=2026-12-15T10:21:05Z code=HTTP_503 message="upstream timeout"`,
		`{"download_url":"https://files.example.test/archive?X-Amz-Signature=synthetic-seed-signature"}`,
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	sanitizer, err := New(Config{MaxResponseBytes: 2 << 20, MaxDepth: 128})
	if err != nil {
		f.Fatal("create sanitizer")
	}
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 2<<20 {
			text = text[:2<<20]
		}
		input := &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: text}},
		}
		result, err := sanitizer.SanitizeToolResult(context.Background(), input, nil)
		if err != nil {
			if !errors.Is(err, ErrRejected) {
				t.Fatalf("unexpected error: %v", err)
			}
			return
		}
		if result == nil || len(result.Content) != 1 {
			t.Fatal("sanitizer returned an invalid success result")
		}
		output, ok := result.Content[0].(*mcp.TextContent)
		if !ok {
			t.Fatalf("unexpected content type %T", result.Content[0])
		}
		if !utf8.ValidString(output.Text) || len(output.Text) > 2<<20 {
			t.Fatal("sanitizer returned invalid or oversized UTF-8 output")
		}
	})
}
