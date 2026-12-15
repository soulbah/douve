package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

var testLimits = Limits{ReadBytes: 4096, WriteBytes: 4096, ReadDepth: 20, WriteDepth: 20}

type bufferCloser struct{ bytes.Buffer }

func (*bufferCloser) Close() error { return nil }

func TestStrictFrames(t *testing.T) {
	tests := []struct {
		name  string
		frame string
		valid bool
	}{
		{"request", `{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}`, true},
		{"notification", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, true},
		{"response", `{"jsonrpc":"2.0","id":"a","result":{"x":[1,2]}}`, true},
		{"surrogate pair", `{"jsonrpc":"2.0","id":1,"result":"\ud83d\ude00"}`, true},
		{"duplicate", `{"jsonrpc":"2.0","id":1,"result":{"x":1,"x":2}}`, false},
		{"escaped duplicate", `{"jsonrpc":"2.0","id":1,"result":{"x":1,"\u0078":2}}`, false},
		{"case collision", `{"jsonrpc":"2.0","id":1,"result":{"name":1,"NAME":2}}`, false},
		{"unicode fold collision", `{"jsonrpc":"2.0","id":1,"result":{"k":1,"\u212a":2}}`, false},
		{"invalid utf8", "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"\xff\"}", false},
		{"unpaired surrogate", `{"jsonrpc":"2.0","id":1,"result":"\ud800"}`, false},
		{"invalid low surrogate", `{"jsonrpc":"2.0","id":1,"result":"\udc00"}`, false},
		{"fractional id", `{"jsonrpc":"2.0","id":1.5,"method":"ping"}`, false},
		{"exponent id", `{"jsonrpc":"2.0","id":1e2,"method":"ping"}`, false},
		{"oversized id", `{"jsonrpc":"2.0","id":999999999999999999999,"method":"ping"}`, false},
		{"null id", `{"jsonrpc":"2.0","id":null,"method":"ping"}`, false},
		{"mixed request response", `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`, false},
		{"mixed result error", `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"x"}}`, false},
		{"missing result", `{"jsonrpc":"2.0","id":1}`, false},
		{"unknown envelope", `{"jsonrpc":"2.0","id":1,"result":{},"extension":1}`, false},
		{"batch", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, false},
		{"trailing data", `{"jsonrpc":"2.0","id":1,"result":{}} {}`, false},
		{"malformed", `{"jsonrpc":"2.0","id":1,"result":[}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := decodeFrame([]byte(tt.frame), 20)
			if (err == nil) != tt.valid {
				t.Fatalf("valid=%v, error=%v", tt.valid, err)
			}
		})
	}
	for _, tt := range []struct {
		depth int
		valid bool
	}{{2, false}, {3, true}} {
		_, err := decodeFrame([]byte(`{"jsonrpc":"2.0","id":1,"result":{"nested":[]}}`), tt.depth)
		if (err == nil) != tt.valid {
			t.Fatalf("depth %d: unexpected error %v", tt.depth, err)
		}
	}
}

func TestReadFrameLimitsAndEOF(t *testing.T) {
	frame := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	for _, tt := range []struct {
		name  string
		input string
		limit int
		want  error
	}{
		{"exact", frame + "\n", len(frame), nil},
		{"too large", frame + "\n", len(frame) - 1, ErrFrameTooLarge},
		{"unterminated", frame, len(frame), ErrInvalidFrame},
		{"eof", "", len(frame), io.EOF},
		{"invalid", frame + "{}\n", len(frame) + 2, ErrInvalidFrame},
	} {
		t.Run(tt.name, func(t *testing.T) {
			limits := testLimits
			limits.ReadBytes = tt.limit
			conn := newConnection(strings.NewReader(tt.input), io.Discard, limits, func() error { return nil })
			defer conn.Close()
			_, err := conn.Read(context.Background())
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}
}

func TestSafeErrorsAndWriteLimits(t *testing.T) {
	secret := "synthetic-sensitive-error"
	msg, err := decodeFrame([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"`+secret+`","data":"`+secret+`"}}`), 8)
	if err != nil {
		t.Fatal(err)
	}
	response := msg.(*jsonrpc.Response)
	if strings.Contains(response.Error.Error(), secret) {
		t.Fatal("wire error exposed peer content")
	}
	output := new(bufferCloser)
	conn := newConnection(strings.NewReader(""), output, testLimits, func() error { return nil })
	defer conn.Close()
	response.Error = &jsonrpc.Error{Code: -32602, Message: secret, Data: json.RawMessage(`"` + secret + `"`)}
	if err := conn.Write(context.Background(), response); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), secret) || !strings.Contains(output.String(), `"code":-32602`) {
		t.Fatal("output did not replace the error safely")
	}
	output.Reset()
	response.Error = nil
	response.Result = json.RawMessage(`"` + strings.Repeat("x", testLimits.WriteBytes) + `"`)
	if err := conn.Write(context.Background(), response); !errors.Is(err, ErrFrameTooLarge) || output.Len() != 0 {
		t.Fatalf("oversized write was not rejected: %v", err)
	}
	response.Result = json.RawMessage(`{"name":1,"NAME":2}`)
	if err := conn.Write(context.Background(), response); !errors.Is(err, ErrInvalidFrame) || output.Len() != 0 {
		t.Fatalf("ambiguous write was not rejected: %v", err)
	}
	response.Result = json.RawMessage(`{"nested":[{}]}`)
	conn.limits.WriteDepth = 3
	if err := conn.Write(context.Background(), response); !errors.Is(err, ErrInvalidFrame) || output.Len() != 0 {
		t.Fatalf("excessive outgoing depth was not rejected: %v", err)
	}
}

type brokenWriter struct{ closed bool }

func (w *brokenWriter) Write(data []byte) (int, error) {
	return 1, errors.New("synthetic private error")
}
func (w *brokenWriter) Close() error { w.closed = true; return nil }

func TestFailedWriteClosesConnection(t *testing.T) {
	writer := new(brokenWriter)
	conn := newConnection(strings.NewReader(""), writer, testLimits, writer.Close)
	msg, err := jsonrpc.DecodeMessage([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Write(context.Background(), msg); !errors.Is(err, ErrTransport) || !writer.closed {
		t.Fatalf("write failure did not close safely: %v", err)
	}
	if _, err := conn.Read(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("read after close: %v", err)
	}
}

func TestCancelledResponsesAreDroppedAndBounded(t *testing.T) {
	output := new(bufferCloser)
	conn := newConnection(strings.NewReader(""), output, testLimits, func() error { return nil })
	defer conn.Close()
	msg, err := jsonrpc.DecodeMessage([]byte(`{"jsonrpc":"2.0","id":1,"result":"synthetic-late"}`))
	if err != nil {
		t.Fatal(err)
	}
	conn.DropResponse(msg.(*jsonrpc.Response).ID)
	if err := conn.Write(context.Background(), msg); err != nil || output.Len() != 0 {
		t.Fatalf("cancelled response was emitted: %v", err)
	}
	for i := range maxCancelled + 1 {
		id, err := jsonrpc.MakeID(json.Number(strconv.Itoa(i + 10)))
		if err != nil {
			t.Fatal(err)
		}
		conn.DropResponse(id)
	}
	select {
	case <-conn.closed:
	case <-time.After(time.Second):
		t.Fatal("cancellation overflow did not close the connection")
	}
}

func TestWriteCancellationUnblocks(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	limits := testLimits
	limits.WriteBytes = 1 << 20
	conn := newConnection(strings.NewReader(""), writer, limits, writer.Close)
	defer conn.Close()
	msg, err := jsonrpc.DecodeMessage([]byte(`{"jsonrpc":"2.0","id":1,"result":"` + strings.Repeat("x", 512*1024) + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- conn.Write(ctx, msg) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blocked write did not stop")
	}
}

func TestOversizedUnterminatedFrameFailsImmediately(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	limits := testLimits
	limits.ReadBytes = 32
	conn := newConnection(reader, io.Discard, limits, reader.Close)
	defer conn.Close()
	if _, err := writer.Write([]byte(strings.Repeat("x", 33))); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := conn.Read(context.Background())
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("oversized unterminated frame blocked")
	}
}

func TestInvalidLimits(t *testing.T) {
	for _, limits := range []Limits{
		{}, {ReadBytes: MaxFrameBytes + 1, WriteBytes: 1, ReadDepth: 1, WriteDepth: 1},
		{ReadBytes: 1, WriteBytes: 1, ReadDepth: MaxJSONDepth + 1, WriteDepth: 1},
	} {
		tr := &IO{Reader: io.NopCloser(strings.NewReader("")), Writer: new(bufferCloser), Limits: limits}
		if _, err := tr.Connect(context.Background()); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("invalid limits accepted: %v", err)
		}
	}
}
