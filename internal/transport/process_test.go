package transport

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/soulbah/douve/internal/testserver"
)

func TestTransportChild(t *testing.T) {
	mode := os.Getenv("DOUVE_TEST_CHILD")
	if mode == "" {
		return
	}
	switch mode {
	case "serve":
		if testserver.Run(context.Background()) != nil {
			os.Exit(1)
		}
	case "env":
		data, _ := json.Marshal(map[string]string{
			"passed": os.Getenv("DOUVE_TEST_PASSED"), "hidden": os.Getenv("DOUVE_TEST_HIDDEN"),
			"path": os.Getenv("PATH"), "lang": os.Getenv("LANG"), "arg": os.Args[len(os.Args)-1],
		})
		fmt.Printf("{\"jsonrpc\":\"2.0\",\"method\":\"ready\",\"params\":%s}\n", data)
		_, _ = io.Copy(io.Discard, os.Stdin)
	case "ignore":
		ignoreTermination()
		fmt.Printf("{\"jsonrpc\":\"2.0\",\"method\":\"ready\",\"params\":{\"pid\":%d}}\n", os.Getpid())
		_, _ = io.Copy(io.Discard, os.Stdin)
		for {
			time.Sleep(time.Second)
		}
	case "descendant":
		ignoreTermination()
		fmt.Println("ready")
		for {
			time.Sleep(time.Second)
		}
	case "spawn":
		child := exec.Command(os.Args[0], "-test.run=^TestTransportChild$")
		child.Env = append(os.Environ(), "DOUVE_TEST_CHILD=descendant")
		child.Stderr = io.Discard
		stdout, err := child.StdoutPipe()
		if err != nil || child.Start() != nil {
			os.Exit(3)
		}
		if _, err := bufio.NewReader(stdout).ReadString('\n'); err != nil {
			os.Exit(3)
		}
		fmt.Printf("{\"jsonrpc\":\"2.0\",\"method\":\"ready\",\"params\":{\"pid\":%d,\"child\":%d}}\n", os.Getpid(), child.Process.Pid)
		_, _ = io.Copy(io.Discard, os.Stdin)
	case "crash":
		fmt.Fprintln(os.Stderr, "synthetic-private-stderr")
		os.Exit(42)
	default:
		os.Exit(2)
	}
	os.Exit(0)
}

func childCommand(t *testing.T, mode string) *Command {
	t.Helper()
	t.Setenv("DOUVE_TEST_CHILD", mode)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tr := &Command{
		Lifetime: context.Background(), Path: executable,
		Args: []string{"-test.run=^TestTransportChild$"}, Env: []string{"DOUVE_TEST_CHILD=" + mode},
		Limits: testLimits, Grace: 200 * time.Millisecond,
	}
	if runtime.GOOS == "windows" {
		tr.Env = append(tr.Env, "SystemRoot="+os.Getenv("SystemRoot"))
	}
	return tr
}

func TestProcessEnvironmentAndSingleUse(t *testing.T) {
	tr := childCommand(t, "env")
	t.Setenv("DOUVE_TEST_PASSED", "synthetic-value")
	t.Setenv("DOUVE_TEST_HIDDEN", "synthetic-hidden")
	tr.Env = append(tr.Env, "DOUVE_TEST_PASSED=synthetic-value")
	tr.Args = append(tr.Args, "--", "synthetic;$(not-a-command)")
	conn, err := tr.Connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg, err := conn.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]string
	if err := json.Unmarshal(msg.(*jsonrpc.Request).Params, &values); err != nil {
		t.Fatal(err)
	}
	expectedPath := "/usr/bin:/bin"
	if runtime.GOOS == "windows" {
		expectedPath = ""
	}
	if values["passed"] != "synthetic-value" || values["hidden"] != "" || values["path"] != expectedPath || values["lang"] != "C" || values["arg"] != "synthetic;$(not-a-command)" {
		t.Fatalf("unexpected child environment: %#v", values)
	}
	if _, err := tr.Connect(context.Background()); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("command transport was reused")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestProcessCloseAndCancellation(t *testing.T) {
	for _, cancelLifetime := range []bool{false, true} {
		t.Run(fmt.Sprint("cancel=", cancelLifetime), func(t *testing.T) {
			tr := childCommand(t, "ignore")
			lifetime, cancel := context.WithCancel(context.Background())
			defer cancel()
			tr.Lifetime = lifetime
			conn, err := tr.Connect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			msg, err := conn.Read(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var ready struct {
				PID int `json:"pid"`
			}
			if json.Unmarshal(msg.(*jsonrpc.Request).Params, &ready) != nil || ready.PID <= 0 {
				t.Fatal("invalid fixture ready message")
			}
			if cancelLifetime {
				cancel()
				select {
				case <-conn.(*connection).closed:
				case <-time.After(time.Second):
					t.Fatal("lifetime cancellation did not close the connection")
				}
			}
			done := make(chan error, 1)
			go func() { done <- conn.Close() }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("process shutdown exceeded bound")
			}
			if err := processGone(ready.PID); err != nil {
				t.Fatalf("child remains after close: %v", err)
			}
		})
	}
}

func TestProcessGroupCleanup(t *testing.T) {
	tr := childCommand(t, "spawn")
	conn, err := tr.Connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	msg, err := conn.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var ready struct {
		PID   int `json:"pid"`
		Child int `json:"child"`
	}
	if json.Unmarshal(msg.(*jsonrpc.Request).Params, &ready) != nil || ready.PID <= 0 || ready.Child <= 0 {
		t.Fatal("invalid fixture ready message")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		err := processGone(ready.Child)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("descendant remains after close: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestProcessCrashIsSafe(t *testing.T) {
	tr := childCommand(t, "crash")
	conn, err := tr.Connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.Read(context.Background())
	if err != io.EOF && !errors.Is(err, ErrTransport) {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := conn.Close(); !errors.Is(err, ErrProcess) || strings.Contains(err.Error(), "synthetic-private-stderr") {
		t.Fatalf("crash not reported safely: %v", err)
	}
}

func TestCommandRejectsInvalidEnvironment(t *testing.T) {
	for _, values := range [][]string{
		{"BAD NAME=value"},
		{"DOUVE_TEST_CHILD=env", "DOUVE_TEST_CHILD=other"},
		{"=value"},
		{"DOUVE_TEST_CHILD=bad\x00value"},
	} {
		tr := childCommand(t, "env")
		tr.Env = values
		if _, err := tr.Connect(context.Background()); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("invalid environment accepted: %v", err)
		}
	}
}

func TestSDKClientAndProcess(t *testing.T) {
	tr := childCommand(t, "serve")
	client := mcp.NewClient(&mcp.Implementation{Name: "synthetic-client", Version: "0"}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{}, MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 4 {
		t.Fatalf("list tools failed: %v", err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			value := fmt.Sprintf("synthetic-%d", i)
			result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"message": value}})
			if err != nil || result == nil || len(result.Content) != 1 {
				errs <- errors.New("call failed")
				return
			}
			text, ok := result.Content[0].(*mcp.TextContent)
			if !ok || !strings.Contains(text.Text, value) {
				errs <- errors.New("incorrect concurrent result")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	_, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "synthetic-private-error", Arguments: map[string]any{}})
	if err == nil || strings.Contains(err.Error(), "synthetic-private-error") {
		t.Fatal("upstream JSON-RPC error was not replaced")
	}
	callCtx, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	if _, err := session.CallTool(callCtx, &mcp.CallToolParams{Name: "wait", Arguments: map[string]any{}}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline, got %v", err)
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"message": "after-timeout"}})
	if err != nil || result == nil || len(result.Content) != 1 || !strings.Contains(result.Content[0].(*mcp.TextContent).Text, "after-timeout") {
		t.Fatal("late result interfered with the next call")
	}
	if result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "large", Arguments: map[string]any{}}); err == nil || result != nil {
		t.Fatal("oversized response accepted")
	}
}
