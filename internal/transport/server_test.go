package transport

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fixedTransport struct{ conn mcp.Connection }

func (t fixedTransport) Connect(context.Context) (mcp.Connection, error) { return t.conn, nil }

type echoInput struct {
	Value string `json:"value"`
}

type echoOutput struct {
	Value string `json:"value"`
}

func TestSDKServerAndClientIO(t *testing.T) {
	serverRead, clientWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	clientRead, serverWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "synthetic-server", Version: "0"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if strings.HasPrefix(method, "resources/") {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "unsupported"}
			}
			return next(ctx, method, req)
		}
	})
	mcp.AddTool(server, &mcp.Tool{Name: "echo"}, func(_ context.Context, _ *mcp.CallToolRequest, input echoInput) (*mcp.CallToolResult, echoOutput, error) {
		return nil, echoOutput{Value: input.Value}, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	serverSession, err := server.Connect(ctx, &IO{Reader: serverRead, Writer: serverWrite, Limits: testLimits}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer serverSession.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "synthetic-client", Version: "0"}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{}, MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	clientSession, err := client.Connect(ctx, &IO{Reader: clientRead, Writer: clientWrite, Limits: testLimits}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clientSession.Close()
	result, err := clientSession.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: echoInput{Value: "synthetic"}})
	if err != nil || result == nil || result.StructuredContent == nil {
		t.Fatalf("synthetic call failed: %v", err)
	}
	if _, err := clientSession.ListResources(ctx, nil); err == nil {
		t.Fatal("resources must not be exposed by this server")
	}
}

func TestSDKCancellationDropsLateResponse(t *testing.T) {
	serverRead, clientWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	clientRead, serverWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer clientWrite.Close()
	defer clientRead.Close()
	conn, err := (&IO{Reader: serverRead, Writer: serverWrite, Limits: testLimits}).Connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "synthetic-server", Version: "0"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	started := make(chan struct{})
	cancelled := make(chan struct{})
	release := make(chan struct{})
	mcp.AddTool(server, &mcp.Tool{Name: "slow"}, func(ctx context.Context, _ *mcp.CallToolRequest, _ echoInput) (*mcp.CallToolResult, echoOutput, error) {
		close(started)
		<-ctx.Done()
		close(cancelled)
		<-release
		return nil, echoOutput{Value: "synthetic-late"}, nil
	})
	session, err := server.Connect(context.Background(), fixedTransport{conn}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
		_ = clientWrite.Close()
	}()
	_ = clientRead.SetReadDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(clientRead)
	send := func(frame string) {
		t.Helper()
		if _, err := fmt.Fprintln(clientWrite, frame); err != nil {
			t.Fatal(err)
		}
	}
	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"synthetic","version":"0"}}}`)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slow","arguments":{"value":"synthetic"}}}`)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not start")
	}
	send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}`)
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation was not propagated")
	}
	id, _ := jsonrpc.MakeID(json.Number("2"))
	c := conn.(*connection)
	c.dropMu.Lock()
	_, tracked := c.dropped[id]
	c.dropMu.Unlock()
	if !tracked {
		t.Fatal("SDK cancellation was not tracked by the transport")
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for {
		c.dropMu.Lock()
		_, tracked = c.dropped[id]
		c.dropMu.Unlock()
		if !tracked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("cancelled handler did not finish")
		}
		time.Sleep(time.Millisecond)
	}
	send(`{"jsonrpc":"2.0","id":3,"method":"ping"}`)
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	var response struct {
		ID int `json:"id"`
	}
	if json.Unmarshal([]byte(line), &response) != nil || response.ID != 3 || strings.Contains(line, "synthetic-late") {
		t.Fatal("cancelled result was emitted")
	}
}
