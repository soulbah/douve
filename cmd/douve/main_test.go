package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/soulbah/douve/internal/transport"
)

func TestVersionAndHelpOutput(t *testing.T) {
	stdout := &writeBuffer{Buffer: &bytes.Buffer{}}
	stderr := &bytes.Buffer{}
	if code := runWithIO([]string{"--version"}, io.NopCloser(strings.NewReader("")), stdout, stderr, nil, "1.2.3", context.Background()); code != 0 {
		t.Fatalf("version command failed: %d", code)
	}
	if stdout.String() != "douve 1.2.3\n" || stderr.Len() != 0 {
		t.Fatal("version output included non-product information")
	}

	stdout = &writeBuffer{Buffer: &bytes.Buffer{}}
	if code := runWithIO([]string{"--help"}, io.NopCloser(strings.NewReader("")), stdout, stderr, nil, "test", context.Background()); code != 0 {
		t.Fatalf("help command failed: %d", code)
	}
	if !strings.Contains(stdout.String(), "douve check FILE") ||
		!strings.Contains(stdout.String(), "empty list denies every tool") ||
		strings.Contains(stdout.String(), "Docker") {
		t.Fatal("help omitted key usage or included an unsupported product concept")
	}

	stdout = &writeBuffer{Buffer: &bytes.Buffer{}}
	if code := runWithIO([]string{"check", "--help"}, io.NopCloser(strings.NewReader("")), stdout, stderr, nil, "test", context.Background()); code != 0 {
		t.Fatalf("check help command failed: %d", code)
	}
	if !strings.Contains(stdout.String(), "douve check FILE") || !strings.Contains(stdout.String(), "without starting an upstream server") || stderr.Len() != 0 {
		t.Fatal("check help omitted its standalone usage")
	}
}

func TestCheckConfigIsStandaloneAndDoesNotRevealPath(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(configPath, []byte("version: 1\ntools: {allow: []}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stdout := &writeBuffer{Buffer: &bytes.Buffer{}}
	stderr := &bytes.Buffer{}
	code := runWithIO(
		[]string{"check", configPath},
		failOnRead{t},
		stdout,
		stderr,
		[]string{"PATH=/usr/bin:/bin"},
		"test",
		context.Background(),
	)
	if code != 0 || stdout.String() != "configuration valid\n" || stderr.Len() != 0 {
		t.Fatal("standalone config check failed")
	}

	stdout = &writeBuffer{Buffer: &bytes.Buffer{}}
	stderr.Reset()
	secretPath := "/synthetic/private/policy.yaml"
	code = runWithIO(
		[]string{"check", secretPath},
		failOnRead{t},
		stdout,
		stderr,
		nil,
		"test",
		context.Background(),
	)
	if code != 2 || stdout.Len() != 0 || strings.Contains(stderr.String(), secretPath) {
		t.Fatal("configuration diagnostics disclosed the local path")
	}
}

func TestCheckRejectsInvalidAndUnsupportedPolicies(t *testing.T) {
	for _, tt := range []struct {
		name, data, diagnostic string
	}{
		{"invalid", "version: 2\n", "configuration is invalid or unreadable"},
		{"unsupported", "version: 1\nlimits:\n  max_depth: 129\n", "configuration is not supported by this build"},
		{"missing rules", "version: 1\nredaction:\n  rules_file: private-rules.toml\n", "custom redaction rules are invalid"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "private-policy.yaml")
			if err := os.WriteFile(configPath, []byte(tt.data), 0600); err != nil {
				t.Fatal(err)
			}
			stdout := &writeBuffer{Buffer: &bytes.Buffer{}}
			stderr := &bytes.Buffer{}
			code := runWithIO([]string{"check", configPath}, failOnRead{t}, stdout, stderr, nil, "test", context.Background())
			if code != 2 || stdout.Len() != 0 || strings.TrimSpace(stderr.String()) != tt.diagnostic {
				t.Fatalf("unexpected check result: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestInvalidCommandLinesFailWithoutExposingArguments(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"check"},
		{"check", ""},
		{"check", "--version"},
		{"check", "--help", "SYNTHETIC_PRIVATE_PATH"},
		{"check", "SYNTHETIC_PRIVATE_PATH", "extra"},
		{"check", "SYNTHETIC_PRIVATE_PATH", "--", "server"},
		{"--check-config", "SYNTHETIC_PRIVATE_PATH"},
		{"--config"},
		{"--config", "--help"},
		{"--config", "--version", "--", "server"},
		{"--config="},
		{"--config", "first", "--config=second", "--", "server"},
		{"--help", "--help"},
		{"--version", "--version"},
		{"--help", "--version"},
		{"--help", "--", "server"},
		{"--version", "--config", "SYNTHETIC_PRIVATE_PATH"},
		{"--help", "--url", "SYNTHETIC_PRIVATE_PATH"},
		{"--url"},
		{"--url="},
		{"--url", "first", "--url", "second"},
		{"--auth-env"},
		{"--auth-env", "FIRST", "--auth-env", "SECOND", "--url", "http://127.0.0.1"},
		{"--auth-env", "TOKEN", "--", "server"},
		{"--listen", "127.0.0.1:8080", "--", "server"},
		{"--listen-auth-env", "TOKEN", "--", "server"},
		{"--listen"},
		{"--listen-auth-env"},
		{"--listen", "one", "--listen", "two", "--listen-auth-env", "TOKEN", "--", "server"},
		{"--listen", "one", "--listen-auth-env", "TOKEN", "--listen-auth-env", "OTHER", "--", "server"},
		{"--help", "--listen", "SYNTHETIC_PRIVATE_PATH"},
		{"--url", "SYNTHETIC_PRIVATE_PATH", "--", "server"},
		{"--config", "SYNTHETIC_PRIVATE_PATH", "--", "server"},
		{"SYNTHETIC_PRIVATE_PATH"},
		{"--"},
		{"--", ""},
	} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			stdout := &writeBuffer{Buffer: &bytes.Buffer{}}
			stderr := &bytes.Buffer{}
			code := runWithIO(args, failOnRead{t}, stdout, stderr, nil, "test", context.Background())
			if code != 2 || stdout.Len() != 0 || stderr.Len() == 0 || strings.Contains(stderr.String(), "SYNTHETIC_PRIVATE_PATH") {
				t.Fatalf("unexpected invalid-command result: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestHTTPCLIConnectsWithHostBearer(t *testing.T) {
	server := mcp.NewServer(&mcp.Implementation{Name: "synthetic", Version: "test"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	server.AddTool(&mcp.Tool{Name: "echo", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "synthetic result"}}}, nil
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{JSONResponse: true})
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer synthetic-token-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer httpServer.Close()

	proxyIn, clientOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	clientIn, proxyOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &bytes.Buffer{}
	done := make(chan int, 1)
	go func() {
		done <- runWithIO([]string{"--auth-env", "SYNTHETIC_TOKEN", "--url", httpServer.URL},
			proxyIn, proxyOut, stderr, []string{"SYNTHETIC_TOKEN=synthetic-token-123"}, "test", ctx)
	}()
	client := mcp.NewClient(&mcp.Implementation{Name: "synthetic-client", Version: "test"}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{}, MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	connectCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	session, err := client.Connect(connectCtx, &transport.IO{
		Reader: clientIn, Writer: clientOut,
		Limits: transport.Limits{ReadBytes: 2 << 20, WriteBytes: 2 << 20, ReadDepth: 256, WriteDepth: 256},
	}, nil)
	if err != nil {
		cancel()
		_ = clientOut.Close()
		_ = clientIn.Close()
		t.Fatalf("connect to CLI: %v", err)
	}
	result, err := session.CallTool(connectCtx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{}})
	if err != nil || result.IsError {
		t.Fatal("HTTP CLI tool call failed")
	}
	encoded, err := json.Marshal(result)
	if err != nil || !strings.Contains(string(encoded), "synthetic result") {
		t.Fatal("HTTP CLI did not return the useful result")
	}
	_ = session.Close()
	select {
	case code := <-done:
		if code != 0 || strings.Contains(stderr.String(), "synthetic-token-123") || strings.Contains(stderr.String(), httpServer.URL) {
			t.Fatal("HTTP CLI did not terminate safely")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("HTTP CLI did not stop after downstream closure")
	}
}

func TestLocalHTTPCLIConnects(t *testing.T) {
	server := mcp.NewServer(&mcp.Implementation{Name: "synthetic", Version: "test"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	server.AddTool(&mcp.Tool{Name: "echo", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "synthetic result"}}}, nil
	})
	upstream := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{JSONResponse: true}))
	defer upstream.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	token := "synthetic-local-token-0123456789abcdef"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stdout := &writeBuffer{Buffer: &bytes.Buffer{}}
	stderr := &bytes.Buffer{}
	done := make(chan int, 1)
	go func() {
		done <- runWithIO([]string{"--listen", address, "--listen-auth-env", "LOCAL_TOKEN", "--url", upstream.URL},
			failOnRead{t}, stdout, stderr, []string{"LOCAL_TOKEN=" + token}, "test", ctx)
	}()
	endpoint := "http://" + address + "/mcp"
	deadline := time.Now().Add(5 * time.Second)
	for {
		response, err := (&http.Client{Timeout: 200 * time.Millisecond}).Get(endpoint)
		if err == nil {
			_ = response.Body.Close()
			break
		}
		select {
		case <-done:
			t.Fatal("local HTTP CLI stopped before listening")
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("local HTTP CLI did not listen")
		}
		time.Sleep(10 * time.Millisecond)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "synthetic-client", Version: "test"}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{}, MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	connectCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	session, err := client.Connect(connectCtx, &mcp.StreamableClientTransport{
		Endpoint: endpoint, HTTPClient: &http.Client{Transport: localCLIBearer{token: token}},
		MaxRetries: -1,
	}, nil)
	if err != nil {
		t.Fatalf("connect local CLI: %v", err)
	}
	result, err := session.CallTool(connectCtx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{}})
	if err != nil || result == nil || result.IsError {
		t.Fatal("local HTTP CLI tool call failed")
	}
	_ = session.Close()
	select {
	case code := <-done:
		if code != 0 || stdout.Len() != 0 || strings.Contains(stderr.String(), token) || strings.Contains(stderr.String(), address) {
			t.Fatal("local HTTP CLI did not terminate safely")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("local HTTP CLI did not stop after session deletion")
	}
}

type localCLIBearer struct{ token string }

func (t localCLIBearer) RoundTrip(req *http.Request) (*http.Response, error) {
	copy := req.Clone(req.Context())
	copy.Header.Set("Authorization", "Bearer "+t.token)
	return http.DefaultTransport.RoundTrip(copy)
}

func TestHTTPCLIRejectsUntrustedTLS(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	emptyRoots := filepath.Join(t.TempDir(), "empty-roots.pem")
	if err := os.WriteFile(emptyRoots, nil, 0600); err != nil {
		t.Fatal("could not create synthetic trust file")
	}
	t.Setenv("SSL_CERT_FILE", emptyRoots)
	t.Setenv("SSL_CERT_DIR", t.TempDir())
	stdout := &writeBuffer{Buffer: &bytes.Buffer{}}
	stderr := &bytes.Buffer{}
	code := runWithIO([]string{"--auth-env", "TOKEN", "--url", server.URL},
		failOnRead{t}, stdout, stderr, []string{"TOKEN=synthetic-token-123"}, "test", context.Background())
	if code != 1 || requests.Load() != 0 || stdout.Len() != 0 ||
		strings.Contains(stderr.String(), "synthetic-token-123") || strings.Contains(stderr.String(), server.URL) {
		t.Fatal("untrusted TLS connection was not rejected safely")
	}
}

func TestHTTPCLIRejectsPseudonymKeyAsBearer(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	configPath := filepath.Join(t.TempDir(), "privacy.yaml")
	if err := os.WriteFile(configPath, []byte("version: 1\nprivacy: {pseudonym_fields: [value]}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	for _, name := range []string{"DOUVE_PSEUDONYM_KEY", "TOKEN"} {
		t.Run(name, func(t *testing.T) {
			stdout := &writeBuffer{Buffer: &bytes.Buffer{}}
			stderr := &bytes.Buffer{}
			hostEnv := []string{"DOUVE_PSEUDONYM_KEY=" + key}
			if name == "TOKEN" {
				hostEnv = append(hostEnv, "TOKEN="+key)
			}
			code := runWithIO([]string{"--config", configPath, "--auth-env", name, "--url", server.URL},
				failOnRead{t}, stdout, stderr, hostEnv, "test", context.Background())
			if code != 1 || stdout.Len() != 0 || stderr.String() != "invalid or unsupported configuration\n" ||
				strings.Contains(stderr.String(), key) || strings.Contains(stderr.String(), server.URL) {
				t.Fatal("CLI accepted or exposed the pseudonym key as HTTP authentication")
			}
		})
	}
	if requests.Load() != 0 {
		t.Fatal("CLI transmitted the pseudonym key to an HTTP server")
	}
}

func TestParseSeparatesCommandWithoutShellInterpretation(t *testing.T) {
	options, command, separator, err := parseArgs([]string{
		"--config=policy.yaml", "--", "./mcp-server", "argument;$(not-a-command)", "", "--help", "--",
	})
	if err != nil || !separator || options.configPath != "policy.yaml" ||
		!reflect.DeepEqual(command, []string{"./mcp-server", "argument;$(not-a-command)", "", "--help", "--"}) {
		t.Fatal("CLI did not preserve the command argv")
	}
}

type failOnRead struct{ t *testing.T }

func (r failOnRead) Read([]byte) (int, error) {
	r.t.Fatal("standalone command read from stdin")
	return 0, io.EOF
}

func (failOnRead) Close() error { return nil }

type writeBuffer struct {
	*bytes.Buffer
}

func (*writeBuffer) Close() error { return nil }
