package proxy

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/soulbah/douve/internal/policy"
)

func TestQualificationUpstream(t *testing.T) {
	if !slices.Contains(os.Args, "qualification-child") {
		return
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "synthetic", Version: "test"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	var calls atomic.Int32
	var cancellations atomic.Int32
	for _, name := range []string{"actions_run_trigger", "get_job_logs"} {
		data, err := os.ReadFile(filepath.Join("..", "policy", "testdata", "github-actions-v2.3.0", nameForSnapshot(name)))
		if err != nil {
			os.Exit(2)
		}
		var tool mcp.Tool
		if json.Unmarshal(data, &tool) != nil {
			os.Exit(2)
		}
		server.AddTool(&tool, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			calls.Add(1)
			var data map[string]any
			if req.Params.Name == "get_job_logs" {
				data = map[string]any{"job_id": 654321, "logs_url": "https://example.test/synthetic-download", "message": "ok", "note": "synthetic"}
			} else {
				data = map[string]any{"method": "run_workflow", "dispatch": map[string]any{
					"inputs": map[string]any{}, "message": "ok", "ref": "main",
					"status": "accepted", "status_code": 204, "workflow_id": "validation.yml", "workflow_type": "workflow_file",
				}}
			}
			text, err := json.Marshal(data)
			if err != nil {
				return nil, err
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(text)}}, StructuredContent: data}, nil
		})
	}
	server.AddTool(&mcp.Tool{Name: "counter", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{StructuredContent: map[string]any{"calls": calls.Load(), "cancelled": cancellations.Load()}}, nil
	})
	server.AddTool(&mcp.Tool{Name: "wait", InputSchema: map[string]any{"type": "object"}}, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		<-ctx.Done()
		cancellations.Add(1)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "synthetic-late-private"}}}, nil
	})
	server.AddTool(&mcp.Tool{Name: "binary", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.ImageContent{Data: []byte("synthetic-private-binary"), MIMEType: "image/png"}}}, nil
	})
	server.AddTool(&mcp.Tool{Name: "large", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: strings.Repeat("x", 2<<20)}}}, nil
	})
	server.AddTool(&mcp.Tool{Name: "crash", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		os.Exit(42)
		return nil, nil
	})
	if server.Run(context.Background(), &mcp.StdioTransport{}) != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

func TestQualificationStdioCancellationAndOpaqueContent(t *testing.T) {
	session, stderr, closeProxy := startQualificationLifecycle(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "wait", Arguments: map[string]any{}})
	cancel()
	if err == nil || result != nil {
		t.Fatal("cancelled call returned an upstream result")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		count := callProxyTool(t, session, "counter", map[string]any{})
		if structuredString(t, count, "cancelled") == "1" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("cancellation did not reach synthetic upstream")
		}
		time.Sleep(10 * time.Millisecond)
	}
	result = callProxyTool(t, session, "binary", map[string]any{})
	body := encodedResult(t, result)
	closeProxy()
	if !result.IsError || strings.Contains(body, "synthetic-private-binary") ||
		strings.Contains(body, "synthetic-late-private") || strings.Contains(stderr.String(), "synthetic-late-private") {
		t.Fatal("opaque or late upstream data escaped")
	}
}

func TestQualificationStdioOversizedAndCrash(t *testing.T) {
	for _, tool := range []string{"large", "crash"} {
		t.Run(tool, func(t *testing.T) {
			session, stderr, closeProxy := startQualificationLifecycle(t, ErrUpstream)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: map[string]any{}})
			cancel()
			closed := make(chan struct{})
			go func() { _ = session.Wait(); close(closed) }()
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				t.Fatal("proxy did not close after upstream failure")
			}
			closeProxy()
			if err == nil && (result == nil || !result.IsError) {
				t.Fatal("upstream failure did not fail closed")
			}
			if result != nil && strings.Contains(encodedResult(t, result), strings.Repeat("x", 1024)) ||
				strings.Contains(stderr.String(), strings.Repeat("x", 1024)) {
				t.Fatal("upstream failure exposed raw output")
			}
		})
	}
}

func startQualificationLifecycle(t *testing.T, expected error) (*mcp.ClientSession, *lockedBuffer, func()) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.Load(strings.NewReader("version: 1\ntools: {allow: [wait, binary, large, crash, counter]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	return startProxyWithExpectedError(t, Options{
		Config: config, Command: []string{executable, "-test.run=^TestQualificationUpstream$", "--", "qualification-child"},
		HostEnv: []string{"PATH=/usr/bin:/bin"},
	}, expected)
}

func nameForSnapshot(name string) string {
	if name == "get_job_logs" {
		return "get_job_logs_actions.json"
	}
	return name + ".json"
}

func TestQualificationGitHubPolicyEndToEnd(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, file, allow, allowed string
		denied                     []string
	}{
		{
			name: "dispatch", file: "github-actions-dispatch.yaml",
			allow:   "allow: [actions_list, actions_get, actions_run_trigger]",
			allowed: `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`,
			denied: []string{
				`{"owner":"example-org","repo":"example-repo","method":"cancel_workflow_run","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`,
				`{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"production","target":"example-chart","commit":"0123","extra":"x"}}`,
			},
		},
		{
			name: "logs", file: "testdata/github-job-logs-opt-in.yaml", allow: "allow: [get_job_logs]",
			allowed: `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":true,"tail_lines":200}`,
			denied:  []string{`{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":false,"tail_lines":200}`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "..", "examples", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			extended := strings.Replace(string(data), tc.allow, strings.TrimSuffix(tc.allow, "]")+", counter]", 1)
			if extended == string(data) {
				t.Fatal("fixture allowlist not found")
			}
			config, err := policy.Load(strings.NewReader(extended))
			if err != nil {
				t.Fatal(err)
			}
			session, _, closeProxy := startProxyWithOptions(t, Options{
				Config: config, Command: []string{executable, "-test.run=^TestQualificationUpstream$", "--", "qualification-child"},
				HostEnv: []string{"PATH=/usr/bin:/bin"},
			})
			defer closeProxy()
			tool := "actions_run_trigger"
			if tc.name == "logs" {
				tool = "get_job_logs"
			}
			denied := slices.Clone(tc.denied)
			if tc.name == "dispatch" {
				for _, change := range [][2]string{
					{`"run_workflow"`, `"rerun_workflow_run"`},
					{`"run_workflow"`, `"delete_workflow_run_logs"`},
					{`"example-repo"`, `"other"`},
					{`"validation.yml"`, `"other.yml"`},
					{`"ref":"main"`, `"ref":"other"`},
					{`"staging"`, `"production"`},
					{`"example-chart"`, `42`},
					{`"0123456789abcdef0123456789abcdef01234567"`, `"0123"`},
					{`"environment":"staging"`, `"unknown":"x","environment":"staging"`},
				} {
					denied = append(denied, strings.Replace(tc.allowed, change[0], change[1], 1))
				}
			}
			for _, args := range denied {
				result := callProxyTool(t, session, tool, json.RawMessage(args))
				if !result.IsError {
					t.Fatal("invalid call accepted")
				}
			}
			if tc.name == "logs" {
				result := callProxyTool(t, session, "actions_get", json.RawMessage(`{"method":"download_workflow_run_artifact"}`))
				if !result.IsError {
					t.Fatal("raw download tool was permitted")
				}
			}
			if got := structuredString(t, callProxyTool(t, session, "counter", map[string]any{}), "calls"); got != "0" {
				t.Fatal("invalid call reached upstream")
			}
			result := callProxyTool(t, session, tool, json.RawMessage(tc.allowed))
			if result.IsError {
				t.Fatal("valid call rejected")
			}
			if got := structuredString(t, callProxyTool(t, session, "counter", map[string]any{}), "calls"); got != "1" {
				t.Fatal("valid call did not reach upstream once")
			}
			if tc.name == "logs" && (strings.Contains(encodedResult(t, result), "https://example.test/synthetic-download") ||
				structuredString(t, result, "logs_url") != "[REDACTED]") {
				t.Fatal("configured log URL was exposed")
			}
		})
	}
}
