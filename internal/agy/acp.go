// Package agy serves Antigravity through Google's own agy CLI, run as an
// Agent Client Protocol (ACP) server. agy holds and refreshes its own Google
// login and makes every call to Google itself; skid only speaks ACP to it over
// stdio and lends it the client's tools through a loopback MCP server.
//
// The design follows missuo/agy2api (MIT): one long-lived `agy acp` process per
// account, sessions matched to stateless requests by a digest of the turns, and
// client tool calls parked until the next request carries their results. The
// client's system prompt is always passed through unchanged.
package agy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"
)

// rpcError is a JSON-RPC error object.
type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *rpcError) Error() string {
	if len(e.Data) > 0 && string(e.Data) != "null" {
		return fmt.Sprintf("%s: %s", e.Message, string(e.Data))
	}
	return e.Message
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcResult struct {
	result json.RawMessage
	err    error
}

// requestHandler answers a request agy sends to the client.
type requestHandler func(method string, params json.RawMessage) (any, *rpcError)

// notificationHandler receives notifications from agy.
type notificationHandler func(method string, params json.RawMessage)

// acpClient is a JSON-RPC 2.0 connection to one `agy acp` process, framed as
// one JSON message per line on stdin and stdout.
type acpClient struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	writeM sync.Mutex
	nextID atomic.Int64

	pendingM sync.Mutex
	pending  map[int64]chan rpcResult

	onRequest requestHandler
	onNotify  notificationHandler

	stderr *tailBuffer

	done     chan struct{}
	closeErr error
}

// startACP spawns argv and performs the ACP initialize handshake.
func startACP(ctx context.Context, cmd *exec.Cmd, onRequest requestHandler, onNotify notificationHandler) (*acpClient, error) {
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	c := &acpClient{
		cmd:       cmd,
		stdin:     stdin,
		pending:   make(map[int64]chan rpcResult),
		onRequest: onRequest,
		onNotify:  onNotify,
		stderr:    newTailBuffer(4096),
		done:      make(chan struct{}),
	}
	cmd.Stderr = c.stderr
	if err = cmd.Start(); err != nil {
		return nil, fmt.Errorf("agy: start %s: %w", cmd.Path, err)
	}
	go c.readLoop(stdout)

	initCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	_, err = c.call(initCtx, "initialize", map[string]any{
		"protocolVersion": 1,
		"clientCapabilities": map[string]any{
			"fs":       map[string]any{"readTextFile": false, "writeTextFile": false},
			"terminal": false,
		},
		"clientInfo": map[string]any{"name": "skid", "version": "1"},
	})
	if err != nil {
		c.kill()
		return nil, fmt.Errorf("agy: initialize: %w", err)
	}
	return c, nil
}

func (c *acpClient) readLoop(stdout io.Reader) {
	reader := bufio.NewReaderSize(stdout, 1<<20)
	var readErr error
	for {
		line, err := reader.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			c.dispatch(line)
		}
		if err != nil {
			readErr = err
			break
		}
	}
	waitErr := c.cmd.Wait()
	reason := "agy exited"
	if waitErr != nil {
		reason = fmt.Sprintf("agy exited: %v", waitErr)
	} else if readErr != nil && !errors.Is(readErr, io.EOF) {
		reason = fmt.Sprintf("agy stdout: %v", readErr)
	}
	if tail := c.stderr.String(); tail != "" {
		reason += ": " + tail
	}
	c.closeErr = errors.New(reason)
	close(c.done)
	c.pendingM.Lock()
	for id, ch := range c.pending {
		ch <- rpcResult{err: c.closeErr}
		delete(c.pending, id)
	}
	c.pendingM.Unlock()
}

func (c *acpClient) dispatch(line []byte) {
	var msg rpcMessage
	if err := json.Unmarshal(line, &msg); err != nil {
		return
	}
	hasID := len(msg.ID) > 0 && string(msg.ID) != "null"
	switch {
	case msg.Method != "" && hasID:
		go c.answer(msg)
	case msg.Method != "":
		if c.onNotify != nil {
			c.onNotify(msg.Method, msg.Params)
		}
	case hasID:
		var id int64
		if err := json.Unmarshal(msg.ID, &id); err != nil {
			return
		}
		c.pendingM.Lock()
		ch, ok := c.pending[id]
		delete(c.pending, id)
		c.pendingM.Unlock()
		if !ok {
			return
		}
		if msg.Error != nil {
			ch <- rpcResult{err: msg.Error}
			return
		}
		ch <- rpcResult{result: msg.Result}
	}
}

func (c *acpClient) answer(msg rpcMessage) {
	var result any
	var rerr *rpcError
	if c.onRequest != nil {
		result, rerr = c.onRequest(msg.Method, msg.Params)
	} else {
		rerr = &rpcError{Code: -32601, Message: "method not found: " + msg.Method}
	}
	reply := map[string]any{"jsonrpc": "2.0", "id": msg.ID}
	if rerr != nil {
		reply["error"] = rerr
	} else {
		reply["result"] = result
	}
	_ = c.write(reply)
}

func (c *acpClient) write(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	c.writeM.Lock()
	defer c.writeM.Unlock()
	_, err = c.stdin.Write(data)
	return err
}

// call sends a request and waits for its response, ctx's deadline, or the
// process exiting.
func (c *acpClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := c.nextID.Add(1)
	ch := make(chan rpcResult, 1)
	c.pendingM.Lock()
	if c.closed() {
		c.pendingM.Unlock()
		return nil, c.closeErr
	}
	c.pending[id] = ch
	c.pendingM.Unlock()
	if err := c.write(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}); err != nil {
		c.pendingM.Lock()
		delete(c.pending, id)
		c.pendingM.Unlock()
		return nil, err
	}
	select {
	case res := <-ch:
		return res.result, res.err
	case <-ctx.Done():
		c.pendingM.Lock()
		delete(c.pending, id)
		c.pendingM.Unlock()
		return nil, fmt.Errorf("agy: %s: %w", method, ctx.Err())
	}
}

func (c *acpClient) notify(method string, params any) error {
	return c.write(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
}

func (c *acpClient) closed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func (c *acpClient) kill() {
	_ = c.stdin.Close()
	if c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
}

// tailBuffer keeps the last n bytes written to it.
type tailBuffer struct {
	mu  sync.Mutex
	n   int
	buf []byte
}

func newTailBuffer(n int) *tailBuffer { return &tailBuffer{n: n} }

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.n {
		t.buf = append([]byte(nil), t.buf[len(t.buf)-t.n:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(bytes.TrimSpace(t.buf))
}
