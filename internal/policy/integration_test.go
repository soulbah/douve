package policy

import (
	"context"
	"encoding/json"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestSyntheticSDKSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.Command("go", "run", "./testdata/mcp-server")
	cmd.Dir = "../.."
	cmd.Stderr = io.Discard
	client := mcp.NewClient(&mcp.Implementation{Name: "policy-test", Version: "0"}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{},
	})
	session, err := client.Connect(ctx, &mcp.CommandTransport{
		Command: cmd, MaxLineLength: 16 << 10, TerminateDuration: time.Second,
	}, nil)
	if err != nil {
		t.Fatal("synthetic session failed to start")
	}
	defer func() { _ = session.Close() }()

	list, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal("synthetic tool discovery failed")
	}
	tools, err := SDKCatalog(list.Tools)
	if err != nil {
		t.Fatal("synthetic SDK catalog invalid")
	}
	config := loadTestPolicy(t, `
version: 1
tools:
  allow: [echo]
  constraints:
    echo:
      type: object
      additionalProperties: false
      required: [message]
      properties:
        message: {type: string, const: synthetic}
`)
	engine, err := New(config, tools)
	if err != nil {
		t.Fatalf("synthetic catalog could not be compiled: %v", err)
	}
	if engine.Allowed("fail") || len(engine.Names()) != 1 {
		t.Fatal("synthetic catalog was not filtered")
	}
	raw := json.RawMessage(`{"message":"synthetic"}`)
	if err := engine.ValidateCall("echo", raw); err != nil {
		t.Fatal("synthetic input rejected")
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: raw})
	if err != nil || result.IsError || result.StructuredContent == nil {
		t.Fatal("synthetic tool call failed")
	}
	if err := engine.ValidateSDKOutput("echo", result.StructuredContent); err != nil {
		t.Fatal("synthetic structured output rejected")
	}
	if err := engine.ValidateCall("echo", []byte(strings.Replace(string(raw), "synthetic", "outside", 1))); err == nil {
		t.Fatal("out-of-policy input accepted")
	}
}
