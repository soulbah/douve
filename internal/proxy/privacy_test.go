package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/soulbah/douve/internal/transport"
)

func TestPrivacyUpstream(t *testing.T) {
	if !slices.Contains(os.Args, "privacy-child") {
		return
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "synthetic-privacy", Version: "test"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	for _, name := range []string{"record", "required"} {
		tool := &mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object"}}
		if name == "required" {
			tool.OutputSchema = map[string]any{
				"type": "object", "required": []string{"hidden"},
				"properties": map[string]any{"hidden": map[string]any{"type": "string"}},
			}
		}
		server.AddTool(tool, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			_, keySeen := os.LookupEnv("DOUVE_PSEUDONYM_KEY")
			data := map[string]any{
				"customer_id": "customer-789",
				"email":       "person@example.test",
				"password":    "synthetic-private-password",
				"hidden":      "synthetic-hidden-value",
				"status":      "ready",
				"key_seen":    keySeen,
			}
			encoded, err := json.Marshal(data)
			if err != nil {
				return nil, err
			}
			return &mcp.CallToolResult{
				Content:           []mcp.Content{&mcp.TextContent{Text: string(encoded)}},
				StructuredContent: data,
			}, nil
		})
	}
	server.AddTool(&mcp.Tool{Name: "plain", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: "email=person@example.test customer_id=customer-789"}},
		}, nil
	})
	_ = server.Run(context.Background(), &mcp.StdioTransport{})
	os.Exit(0)
}

func TestPrivacyCLIAndStdio(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "douve")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-o", binary, "../../cmd/douve")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build synthetic CLI: %v: %s", err, output)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	env := []string{"PATH=/usr/bin:/bin", "DOUVE_PSEUDONYM_KEY=" + base64.StdEncoding.EncodeToString(key)}
	policyPath := filepath.Join(dir, "privacy.yaml")
	policy := `version: 1
tools:
  allow: [record, required]
privacy:
  allow_fields: [customer_id, email, password, status, key_seen]
  mask_fields: [email]
  pseudonym_fields: [customer_id]
`
	if err := os.WriteFile(policyPath, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	check := exec.Command(binary, "check", policyPath)
	check.Env = env
	if output, err := check.CombinedOutput(); err != nil || string(output) != "configuration valid\n" {
		t.Fatalf("valid privacy policy failed check: %v, %s", err, output)
	}
	check = exec.Command(binary, "check", policyPath)
	check.Env = []string{"PATH=/usr/bin:/bin"}
	if output, err := check.CombinedOutput(); err == nil || strings.Contains(string(output), policyPath) {
		t.Fatal("missing key was accepted or a local path was disclosed")
	}

	session, stderr, closeSession := startPrivacyCLI(t, binary, policyPath, env)
	defer closeSession()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "record", Arguments: map[string]any{}})
	if err != nil || result.IsError {
		t.Fatalf("projected result rejected: %v", err)
	}
	structured := result.StructuredContent.(map[string]any)
	token, ok := structured["customer_id"].(string)
	if !ok || !strings.HasPrefix(token, "pseudonym:") || structured["email"] != "[REDACTED]" ||
		structured["password"] != "[REDACTED]" || structured["status"] != "ready" || structured["key_seen"] != false {
		t.Fatal("privacy result or upstream key isolation is incorrect")
	}
	if _, exists := structured["hidden"]; exists {
		t.Fatal("projection retained an excluded field")
	}
	var text map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &text); err != nil || text["customer_id"] != token {
		t.Fatal("text copy did not receive the same pseudonym")
	}
	body, _ := json.Marshal(result)
	for _, marker := range []string{"customer-789", "person@example.test", "synthetic-private-password", "synthetic-hidden-value", strings.TrimPrefix(env[1], "DOUVE_PSEUDONYM_KEY=")} {
		if bytes.Contains(body, []byte(marker)) || strings.Contains(stderr.String(), marker) {
			t.Fatal("a protected synthetic value escaped")
		}
	}
	rejected, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "required", Arguments: map[string]any{}})
	if err != nil || !rejected.IsError || strings.Contains(fmt.Sprint(rejected), "synthetic-hidden-value") {
		t.Fatal("schema-incompatible projection was not rejected safely")
	}

	plainPolicy := filepath.Join(dir, "plain.yaml")
	if err := os.WriteFile(plainPolicy, []byte(`version: 1
tools: {allow: [plain]}
privacy:
  mask_fields: [email]
  pseudonym_fields: [customer_id]
`), 0600); err != nil {
		t.Fatal(err)
	}
	plainSession, plainStderr, closePlain := startPrivacyCLI(t, binary, plainPolicy, env)
	defer closePlain()
	plainResult, err := plainSession.CallTool(ctx, &mcp.CallToolParams{Name: "plain", Arguments: map[string]any{}})
	if err != nil || plainResult.IsError {
		t.Fatalf("plain privacy result rejected: %v", err)
	}
	plain := plainResult.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(plain, token) || !strings.Contains(plain, "[REDACTED]") ||
		strings.Contains(plain, "person@example.test") || strings.Contains(plain, "customer-789") ||
		strings.Contains(plainStderr.String(), strings.TrimPrefix(env[1], "DOUVE_PSEUDONYM_KEY=")) {
		t.Fatal("plain result was not protected consistently")
	}
}

func startPrivacyCLI(t *testing.T, binary, policyPath string, env []string) (*mcp.ClientSession, *lockedBuffer, func()) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return startPrivacyCLIWithArgs(t, binary, env,
		"--config", policyPath, "--", executable, "-test.run=^TestPrivacyUpstream$", "--", "privacy-child")
}

func startPrivacyCLIWithArgs(t *testing.T, binary string, env []string, args ...string) (*mcp.ClientSession, *lockedBuffer, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = env
	stderr := &lockedBuffer{}
	cmd.Stderr = stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "synthetic-client", Version: "test"}, &mcp.ClientOptions{
		Capabilities:   &mcp.ClientCapabilities{},
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	session, err := client.Connect(ctx, &transport.IO{
		Reader: output, Writer: input,
		Limits: transport.Limits{ReadBytes: 2 << 20, WriteBytes: 2 << 20, ReadDepth: 256, WriteDepth: 256},
	}, nil)
	if err != nil {
		cancel()
		_ = cmd.Wait()
		t.Fatalf("connect synthetic CLI: %v, stderr=%s", err, stderr.String())
	}
	return session, stderr, func() {
		_ = session.Close()
		_ = input.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("synthetic proxy exited: %v", err)
		}
		cancel()
	}
}
