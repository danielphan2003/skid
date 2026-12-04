// Package agyfake is a stand-in for Google's agy CLI in tests: `acp` speaks
// enough ACP (and calls the MCP bridge) to drive skid's agy backend, and
// `acp --login` prints a sign-in link and saves a token for the pasted code.
//
// Prompts steer it: text containing QUOTA gets agy's warning-sign quota
// reply, TOOL makes it call the first client tool, anything else is echoed.
// Every method call is appended to $HOME/calls.log.
package agyfake

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Main runs the fake with args (without the program name).
func Main(args []string) {
	if len(args) >= 2 && args[0] == "acp" && args[1] == "--login" {
		login()
		return
	}
	serve()
}

func logCall(method string) {
	f, err := os.OpenFile(filepath.Join(os.Getenv("HOME"), "calls.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintln(f, method)
}

func login() {
	fmt.Println("Open this link in a browser to log in with Google:")
	fmt.Println()
	fmt.Println("  https://accounts.google.com/o/oauth2/auth?client_id=fake&state=fakestate123&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback")
	fmt.Println()
	fmt.Println("Then paste the authorization code, or the full URL of the page you land on, and press Enter:")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if strings.TrimSpace(line) != "goodcode" {
		fmt.Fprintln(os.Stderr, "invalid code")
		os.Exit(1)
	}
	dir := filepath.Join(os.Getenv("HOME"), ".gemini", "antigravity-cli")
	_ = os.MkdirAll(dir, 0o700)
	_ = os.WriteFile(filepath.Join(dir, "antigravity-oauth-token"), []byte(`{"id_token_email":"fake@example.com"}`), 0o600)
}

type msg struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

type fake struct {
	outM     sync.Mutex
	out      io.Writer
	mu       sync.Mutex
	sessions map[string]*fakeSession
	next     int
	// replies to requests the fake sent (permission prompts)
	pending map[string]chan json.RawMessage
	reqID   int
}

type fakeSession struct {
	mcpURL    string
	mcpHeader string
	model     string
}

func serve() {
	f := &fake{out: os.Stdout, sessions: map[string]*fakeSession{}, pending: map[string]chan json.RawMessage{}}
	r := bufio.NewReaderSize(os.Stdin, 1<<20)
	for {
		line, err := r.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var m msg
			if json.Unmarshal(line, &m) == nil {
				if m.Method == "" {
					f.mu.Lock()
					ch := f.pending[string(m.ID)]
					delete(f.pending, string(m.ID))
					f.mu.Unlock()
					if ch != nil {
						ch <- m.Result
					}
				} else {
					go f.handle(m)
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (f *fake) send(v any) {
	data, _ := json.Marshal(v)
	f.outM.Lock()
	defer f.outM.Unlock()
	_, _ = f.out.Write(append(data, '\n'))
}

func (f *fake) reply(id json.RawMessage, result any) {
	f.send(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (f *fake) update(sessionID, kind, text string) {
	f.send(map[string]any{"jsonrpc": "2.0", "method": "session/update", "params": map[string]any{
		"sessionId": sessionID, "update": map[string]any{"sessionUpdate": kind, "content": map[string]any{"type": "text", "text": text}},
	}})
}

func (f *fake) ask(method string, params any) json.RawMessage {
	f.mu.Lock()
	f.reqID++
	id := fmt.Sprintf("%d", 1000+f.reqID)
	ch := make(chan json.RawMessage, 1)
	f.pending[id] = ch
	f.mu.Unlock()
	f.send(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(id), "method": method, "params": params})
	return <-ch
}

func (f *fake) handle(m msg) {
	logCall(m.Method)
	if len(m.ID) == 0 {
		return // notification (session/cancel)
	}
	switch m.Method {
	case "initialize":
		f.reply(m.ID, map[string]any{"protocolVersion": 1})
	case "session/new":
		var p struct {
			MCPServers []struct {
				URL     string `json:"url"`
				Headers []struct {
					Name, Value string
				} `json:"headers"`
			} `json:"mcpServers"`
			Meta json.RawMessage `json:"_meta"`
		}
		_ = json.Unmarshal(m.Params, &p)
		logCall("meta " + string(p.Meta))
		f.mu.Lock()
		f.next++
		id := fmt.Sprintf("s%d", f.next)
		s := &fakeSession{model: "gemini-4-neon-high"}
		if len(p.MCPServers) > 0 {
			s.mcpURL = p.MCPServers[0].URL
			if len(p.MCPServers[0].Headers) > 0 {
				s.mcpHeader = p.MCPServers[0].Headers[0].Value
			}
		}
		f.sessions[id] = s
		f.mu.Unlock()
		f.reply(m.ID, map[string]any{"sessionId": id, "models": map[string]any{
			"availableModels": []map[string]any{
				{"modelId": "gemini-4-neon-high", "name": "Gemini 4 Neon (High)"},
				{"modelId": "gemini-4-neon-xhigh", "name": "Gemini 4 Neon (XHigh)"},
				{"modelId": "gemini-3.8-flash-low", "name": "Gemini 3.8 Flash (Low)"},
			},
			"currentModelId": "gemini-4-neon-high",
		}})
	case "session/set_model":
		var p struct{ SessionID, ModelID string }
		_ = json.Unmarshal(m.Params, &p)
		logCall("model " + p.ModelID)
		f.reply(m.ID, map[string]any{})
	case "session/close":
		f.reply(m.ID, map[string]any{})
	case "session/prompt":
		f.prompt(m)
	default:
		f.send(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32601, "message": "nope"}})
	}
}

func (f *fake) prompt(m msg) {
	var p struct {
		SessionID string `json:"sessionId"`
		Prompt    []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"prompt"`
	}
	_ = json.Unmarshal(m.Params, &p)
	var all []string
	for _, b := range p.Prompt {
		all = append(all, b.Text)
	}
	text := strings.Join(all, "\n")
	logCall("prompt " + strings.ReplaceAll(text, "\n", "\\n"))
	f.mu.Lock()
	s := f.sessions[p.SessionID]
	f.mu.Unlock()
	usage := map[string]any{"inputTokens": 10, "outputTokens": 5, "thoughtTokens": 2, "cachedReadTokens": 3}
	switch {
	case strings.Contains(text, "QUOTA"):
		f.update(p.SessionID, "agent_message_chunk", "⚠ RESOURCE_EXHAUSTED: You have exhausted your quota.")
		f.reply(m.ID, map[string]any{"stopReason": "end_turn"})
	case strings.Contains(text, "TOOL") && s != nil && s.mcpURL != "":
		f.update(p.SessionID, "agent_message_chunk", "calling")
		perm := f.ask("session/request_permission", map[string]any{
			"sessionId": p.SessionID,
			"toolCall":  map[string]any{"name": "mcp_client_lookup"},
			"options":   []map[string]any{{"optionId": "yes", "kind": "allow_once"}, {"optionId": "no", "kind": "reject_once"}},
		})
		logCall("permission " + string(perm))
		denied := f.ask("session/request_permission", map[string]any{
			"sessionId": p.SessionID,
			"toolCall":  map[string]any{"name": "run_command"},
			"options":   []map[string]any{{"optionId": "yes", "kind": "allow_once"}, {"optionId": "no", "kind": "reject_once"}},
		})
		logCall("permission " + string(denied))
		result := callTool(s, "lookup", `{"x":1}`)
		f.update(p.SessionID, "agent_message_chunk", "got: "+result)
		f.reply(m.ID, map[string]any{"stopReason": "end_turn", "usage": usage})
	default:
		f.update(p.SessionID, "agent_thought_chunk", "thinking")
		last := all[len(all)-1]
		if len(last) > 40 {
			last = last[:40]
		}
		f.update(p.SessionID, "agent_message_chunk", "echo: "+last)
		f.reply(m.ID, map[string]any{"stopReason": "end_turn", "usage": usage})
	}
}

func post(s *fakeSession, body string) (*http.Response, error) {
	req, _ := http.NewRequest(http.MethodPost, s.mcpURL, strings.NewReader(body))
	req.Header.Set("Authorization", s.mcpHeader)
	req.Header.Set("Content-Type", "application/json")
	return http.DefaultClient.Do(req)
}

// callTool runs MCP initialize, tools/list and tools/call, and returns the
// text of the result.
func callTool(s *fakeSession, name, args string) string {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	} {
		resp, err := post(s, body)
		if err != nil {
			return "error: " + err.Error()
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.Contains(body, "tools/list") {
			logCall("tools " + string(bytes.TrimSpace(data)))
		}
	}
	resp, err := post(s, fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, name, args))
	if err != nil {
		return "error: " + err.Error()
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		line, ok := strings.CutPrefix(sc.Text(), "data: ")
		if !ok {
			continue
		}
		var r struct {
			Result struct {
				Content []struct{ Text string } `json:"content"`
				IsError bool                    `json:"isError"`
			} `json:"result"`
		}
		if json.Unmarshal([]byte(line), &r) == nil && r.Result.Content != nil {
			var texts []string
			for _, c := range r.Result.Content {
				texts = append(texts, c.Text)
			}
			out := strings.Join(texts, "|")
			if r.Result.IsError {
				out = "ERR " + out
			}
			return out
		}
	}
	return "no result"
}
