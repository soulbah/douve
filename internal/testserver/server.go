// Package testserver implements an intentionally unprotected synthetic MCP server.
package testserver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const MaxLineLength = 16 * 1024

type EchoInput struct {
	Message string `json:"message" jsonschema:"Synthetic message to echo"`
}

type EchoOutput struct {
	Message string `json:"message"`
}

type EmptyInput struct{}

// Run serves synthetic data only. It must not be used as a security boundary.
func Run(ctx context.Context) error {
	server := mcp.NewServer(&mcp.Implementation{Name: "douve-test-server", Version: "0.0.0"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if strings.HasPrefix(method, "resources/") || strings.HasPrefix(method, "prompts/") {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "unsupported method"}
			}
			return next(ctx, method, req)
		}
	})
	mcp.AddTool(server, &mcp.Tool{Name: "echo", Description: "Echo synthetic input."},
		func(_ context.Context, _ *mcp.CallToolRequest, input EchoInput) (*mcp.CallToolResult, EchoOutput, error) {
			return nil, EchoOutput{Message: input.Message}, nil
		})
	mcp.AddTool(server, &mcp.Tool{Name: "fail", Description: "Return a synthetic tool error."},
		func(_ context.Context, _ *mcp.CallToolRequest, _ EmptyInput) (*mcp.CallToolResult, any, error) {
			return nil, nil, errors.New("synthetic tool error")
		})
	mcp.AddTool(server, &mcp.Tool{Name: "large", Description: "Return an oversized synthetic response."},
		func(_ context.Context, _ *mcp.CallToolRequest, _ EmptyInput) (*mcp.CallToolResult, EchoOutput, error) {
			return nil, EchoOutput{Message: strings.Repeat("x", 128*1024)}, nil
		})
	mcp.AddTool(server, &mcp.Tool{Name: "wait", Description: "Wait until the call is cancelled."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ EmptyInput) (*mcp.CallToolResult, any, error) {
			<-ctx.Done()
			return nil, nil, ctx.Err()
		})
	fmt.Fprintln(os.Stderr, "synthetic upstream stderr")
	return server.Run(ctx, &mcp.StdioTransport{MaxLineLength: MaxLineLength})
}
