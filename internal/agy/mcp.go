package agy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// toolCaller runs one client tool call and returns MCP content, or an error
// that becomes an isError result.
type toolCaller func(ctx context.Context, name string, args json.RawMessage) (content []map[string]any, isError bool)

type mcpRoute struct {
	tools []Tool
	call  toolCaller
}

// mcpBridge is a loopback MCP server (streamable HTTP) that lends each agy
// session the client's tools. Each session gets its own route token; every
// request must carry the bridge's bearer secret.
type mcpBridge struct {
	secret string
	port   int
	srv    *http.Server

	mu     sync.Mutex
	routes map[string]*mcpRoute
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func startMCPBridge() (*mcpBridge, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("agy: mcp bridge listen: %w", err)
	}
	b := &mcpBridge{
		secret: randomHex(32),
		port:   ln.Addr().(*net.TCPAddr).Port,
		routes: make(map[string]*mcpRoute),
	}
	b.srv = &http.Server{Handler: http.HandlerFunc(b.serve), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = b.srv.Serve(ln) }()
	return b, nil
}

// add registers a route and returns the ACP mcpServers entry for it.
func (b *mcpBridge) add(tools []Tool, call toolCaller) (token string, entry map[string]any) {
	token = randomHex(32)
	b.mu.Lock()
	b.routes[token] = &mcpRoute{tools: tools, call: call}
	b.mu.Unlock()
	return token, map[string]any{
		"type":    "http",
		"name":    "client",
		"url":     fmt.Sprintf("http://127.0.0.1:%d/mcp/%s", b.port, token),
		"headers": []map[string]any{{"name": "authorization", "value": "Bearer " + b.secret}},
	}
}

func (b *mcpBridge) remove(token string) {
	b.mu.Lock()
	delete(b.routes, token)
	b.mu.Unlock()
}

func (b *mcpBridge) close() {
	if b != nil && b.srv != nil {
		_ = b.srv.Close()
	}
}

func (b *mcpBridge) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Connection", "close")
	want := "Bearer " + b.secret
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(want)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	token, ok := strings.CutPrefix(r.URL.Path, "/mcp/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodPost:
	case http.MethodDelete:
		w.WriteHeader(http.StatusOK)
		return
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var msg rpcMessage
	if err = json.Unmarshal(body, &msg); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if len(msg.ID) == 0 || string(msg.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	b.mu.Lock()
	route := b.routes[token]
	b.mu.Unlock()
	if route == nil {
		writeJSONRPC(w, msg.ID, nil, &rpcError{Code: -32001, Message: "session closed"})
		return
	}
	switch msg.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		if p.ProtocolVersion == "" {
			p.ProtocolVersion = "2025-06-18"
		}
		writeJSONRPC(w, msg.ID, map[string]any{
			"protocolVersion": p.ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "client", "version": "1"},
		}, nil)
	case "ping":
		writeJSONRPC(w, msg.ID, map[string]any{}, nil)
	case "tools/list":
		list := make([]map[string]any, 0, len(route.tools))
		for _, t := range route.tools {
			list = append(list, map[string]any{"name": t.Name, "description": t.Description, "inputSchema": t.Schema})
		}
		writeJSONRPC(w, msg.ID, map[string]any{"tools": list}, nil)
	case "tools/call":
		b.serveCall(w, r, msg, route)
	default:
		writeJSONRPC(w, msg.ID, nil, &rpcError{Code: -32601, Message: "method not found: " + msg.Method})
	}
}

// serveCall answers tools/call as an SSE stream: progress notifications every
// 15 seconds while the client decides, then the result.
func (b *mcpBridge) serveCall(w http.ResponseWriter, r *http.Request, msg rpcMessage, route *mcpRoute) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Meta      struct {
			ProgressToken json.RawMessage `json:"progressToken"`
		} `json:"_meta"`
	}
	_ = json.Unmarshal(msg.Params, &p)
	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if flusher != nil {
		flusher.Flush()
	}

	type outcome struct {
		content []map[string]any
		isError bool
	}
	done := make(chan outcome, 1)
	go func() {
		content, isError := route.call(r.Context(), p.Name, p.Arguments)
		done <- outcome{content, isError}
	}()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	progress := 0
	for {
		select {
		case res := <-done:
			payload, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{"content": res.content, "isError": res.isError},
			})
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
			if flusher != nil {
				flusher.Flush()
			}
			return
		case <-ticker.C:
			progress++
			if len(p.Meta.ProgressToken) > 0 {
				note, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0", "method": "notifications/progress",
					"params": map[string]any{"progressToken": p.Meta.ProgressToken, "progress": progress, "message": "waiting for the client"},
				})
				_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", note)
			} else {
				_, _ = io.WriteString(w, ": keepalive\n\n")
			}
			if flusher != nil {
				flusher.Flush()
			}
		case <-r.Context().Done():
			return
		}
	}
}

func writeJSONRPC(w http.ResponseWriter, id json.RawMessage, result any, rerr *rpcError) {
	reply := map[string]any{"jsonrpc": "2.0", "id": id}
	if rerr != nil {
		reply["error"] = rerr
	} else {
		reply["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}
