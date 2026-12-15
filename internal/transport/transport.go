// Package transport provides bounded MCP stdio transports, not a guard or proxy.
package transport

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var (
	ErrInvalidConfig = errors.New("invalid transport configuration")
	ErrInvalidFrame  = errors.New("invalid JSON-RPC frame")
	ErrFrameTooLarge = errors.New("JSON-RPC frame exceeds limit")
	ErrTransport     = errors.New("transport failed")
	ErrProcess       = errors.New("upstream process failed")
)

const (
	MaxFrameBytes = 64 * 1024 * 1024
	MaxJSONDepth  = 256
	maxCancelled  = 1024
)

// Limits apply independently to the bytes before each newline and to nesting.
// Both directions and both dimensions must be strictly positive.
type Limits struct {
	ReadBytes  int
	WriteBytes int
	ReadDepth  int
	WriteDepth int
}

func (l Limits) valid() bool {
	return l.ReadBytes > 0 && l.ReadBytes <= MaxFrameBytes &&
		l.WriteBytes > 0 && l.WriteBytes <= MaxFrameBytes &&
		l.ReadDepth > 0 && l.ReadDepth <= MaxJSONDepth &&
		l.WriteDepth > 0 && l.WriteDepth <= MaxJSONDepth
}

// IO is a single-use SDK transport. Closing its streams must unblock their I/O.
type IO struct {
	Reader io.ReadCloser
	Writer io.WriteCloser
	Limits Limits
	mu     sync.Mutex
	used   bool
}

func (t *IO) Connect(ctx context.Context) (mcp.Connection, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.used || t.Reader == nil || t.Writer == nil || !t.Limits.valid() {
		return nil, ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t.used = true
	reader, writer := t.Reader, t.Writer
	return newConnection(reader, writer, t.Limits, func() error {
		rerr := reader.Close()
		werr := writer.Close()
		if rerr != nil || werr != nil {
			return ErrTransport
		}
		return nil
	}), nil
}

type readResult struct {
	msg jsonrpc.Message
	err error
}

type connection struct {
	reader    io.Reader
	writer    io.Writer
	limits    Limits
	closeFn   func() error
	closeOnce sync.Once
	closeErr  error
	closed    chan struct{}
	incoming  chan readResult
	writeLock chan struct{}
	dropMu    sync.Mutex
	dropped   map[jsonrpc.ID]struct{}
	overflow  bool
}

func newConnection(r io.Reader, w io.Writer, limits Limits, closeFn func() error) *connection {
	c := &connection{
		reader: r, writer: w, limits: limits, closeFn: closeFn,
		closed: make(chan struct{}), incoming: make(chan readResult),
		writeLock: make(chan struct{}, 1),
	}
	go c.readLoop()
	return c
}

func (c *connection) readLoop() {
	defer close(c.incoming)
	reader := bufio.NewReaderSize(c.reader, min(c.limits.ReadBytes+1, 4096))
	for {
		var frame []byte
		for {
			part, err := reader.ReadSlice('\n')
			if len(frame)+len(part) > c.limits.ReadBytes+1 {
				c.deliver(readResult{err: ErrFrameTooLarge})
				return
			}
			frame = append(frame, part...)
			if len(frame) > c.limits.ReadBytes && frame[len(frame)-1] != '\n' {
				c.deliver(readResult{err: ErrFrameTooLarge})
				return
			}
			if err == bufio.ErrBufferFull {
				continue
			}
			if err != nil {
				if err == io.EOF && len(frame) == 0 {
					c.deliver(readResult{err: io.EOF})
				} else if err == io.EOF {
					c.deliver(readResult{err: ErrInvalidFrame})
				} else {
					c.deliver(readResult{err: ErrTransport})
				}
				return
			}
			break
		}
		frame = frame[:len(frame)-1]
		if len(frame) > c.limits.ReadBytes {
			c.deliver(readResult{err: ErrFrameTooLarge})
			return
		}
		frame = bytes.TrimSuffix(frame, []byte{'\r'})
		msg, err := decodeFrame(frame, c.limits.ReadDepth)
		if !c.deliver(readResult{msg: msg, err: err}) || err != nil {
			return
		}
	}
}

func (c *connection) deliver(result readResult) bool {
	select {
	case c.incoming <- result:
		return true
	case <-c.closed:
		return false
	}
}

func (c *connection) Read(ctx context.Context) (jsonrpc.Message, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-c.closed:
		return nil, io.EOF
	default:
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closed:
		return nil, io.EOF
	case result, ok := <-c.incoming:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		select {
		case <-c.closed:
			return nil, io.EOF
		default:
		}
		if !ok {
			return nil, io.EOF
		}
		return result.msg, result.err
	}
}

func (c *connection) Write(ctx context.Context, msg jsonrpc.Message) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.closed:
		return mcp.ErrConnectionClosed
	case c.writeLock <- struct{}{}:
	}
	defer func() { <-c.writeLock }()
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-c.closed:
		return mcp.ErrConnectionClosed
	default:
	}
	c.dropMu.Lock()
	if c.overflow {
		c.dropMu.Unlock()
		return ErrTransport
	}
	if response, ok := msg.(*jsonrpc.Response); ok && response != nil {
		if _, dropped := c.dropped[response.ID]; dropped {
			delete(c.dropped, response.ID)
			c.dropMu.Unlock()
			return nil
		}
	}
	c.dropMu.Unlock()
	// The SDK has already constructed RawMessages; reject them before encoding.
	switch value := msg.(type) {
	case *jsonrpc.Request:
		if value == nil || len(value.Method) > c.limits.WriteBytes || len(value.Params) > c.limits.WriteBytes || idTooLong(value.ID, c.limits.WriteBytes) {
			return ErrFrameTooLarge
		}
		if len(value.Params) > 0 && validateJSON(value.Params, c.limits.WriteDepth-1) != nil {
			return ErrInvalidFrame
		}
	case *jsonrpc.Response:
		if value == nil || len(value.Result) > c.limits.WriteBytes || idTooLong(value.ID, c.limits.WriteBytes) {
			return ErrFrameTooLarge
		}
		copy := *value
		copy.Error = safeWireError(value.Error)
		if copy.Error != nil {
			copy.Result = nil
		}
		if len(copy.Result) > 0 && validateJSON(copy.Result, c.limits.WriteDepth-1) != nil {
			return ErrInvalidFrame
		}
		msg = &copy
	default:
		return ErrInvalidFrame
	}
	data, err := jsonrpc.EncodeMessage(msg)
	if err != nil {
		return ErrInvalidFrame
	}
	if len(data) > c.limits.WriteBytes {
		return ErrFrameTooLarge
	}
	if _, err := decodeFrame(data, c.limits.WriteDepth); err != nil {
		return err
	}
	data = append(data, '\n')
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	for len(data) > 0 {
		n, err := c.writer.Write(data)
		if err != nil || n <= 0 || n > len(data) {
			_ = c.Close()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return ErrTransport
		}
		data = data[n:]
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func idTooLong(id jsonrpc.ID, max int) bool {
	value, ok := id.Raw().(string)
	return ok && len(value) > max
}

func (c *connection) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.closeErr = c.closeFn()
	})
	return c.closeErr
}

// DropResponse is called by the SDK when a peer cancels an in-flight call.
func (c *connection) DropResponse(id jsonrpc.ID) {
	c.dropMu.Lock()
	defer c.dropMu.Unlock()
	if c.overflow {
		return
	}
	if _, exists := c.dropped[id]; exists {
		return
	}
	if len(c.dropped) >= maxCancelled {
		c.overflow = true
		go c.Close()
		return
	}
	if c.dropped == nil {
		c.dropped = make(map[jsonrpc.ID]struct{})
	}
	c.dropped[id] = struct{}{}
}

func (*connection) SessionID() string { return "" }
