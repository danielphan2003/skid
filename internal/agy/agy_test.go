package agy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/agy/agyfake"
)

func TestMain(m *testing.M) {
	if os.Getenv("SKID_AGY_FAKE") == "1" {
		args := os.Args[1:]
		for i, a := range args {
			if a == "--" {
				args = args[i+1:]
				break
			}
		}
		agyfake.Main(args)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// fakeManager returns a manager whose agy is this test binary running
// agyfake, and a signed-in account named "acct".
func fakeManager(t *testing.T) *Manager {
	t.Helper()
	root := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "agy")
	body := fmt.Sprintf("#!/bin/sh\nSKID_AGY_FAKE=1 exec %q -test.run=^$ -- \"$@\"\n", exe)
	if err = os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	m := New(root, script)
	tokenDir := filepath.Join(root, "accounts", "acct", "home", ".gemini", "antigravity-cli")
	if err = os.MkdirAll(tokenDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(tokenDir, "antigravity-oauth-token"), []byte(`{"id_token_email":"me@example.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

func calls(t *testing.T, m *Manager) []string {
	t.Helper()
	data, _ := os.ReadFile(filepath.Join(m.Root, "accounts", "acct", "home", "calls.log"))
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func countCalls(t *testing.T, m *Manager, prefix string) int {
	n := 0
	for _, c := range calls(t, m) {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func collect(t *testing.T, ch <-chan Event) []Event {
	t.Helper()
	var out []Event
	timeout := time.After(20 * time.Second)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				return out
			}
			out = append(out, ev)
		case <-timeout:
			t.Fatalf("timed out; got %+v", out)
		}
	}
}

func text(events []Event, kind EventKind) string {
	var b strings.Builder
	for _, ev := range events {
		if ev.Kind == kind {
			b.WriteString(ev.Text)
		}
	}
	return b.String()
}

func user(s string) Turn { return Turn{Parts: []Part{{Kind: PartText, Text: s}}} }
func assistant(s string) Turn {
	return Turn{Assistant: true, Parts: []Part{{Kind: PartText, Text: s}}}
}

func TestEchoAndSessionReuse(t *testing.T) {
	m := fakeManager(t)
	ctx := context.Background()
	req := &Request{System: "Be brief.", Model: "gemini-4-neon", Owner: "k1", Turns: []Turn{user("hi")}}
	events, err := m.Run(ctx, "acct", req)
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, events)
	if text(got, EventText) != "echo: hi" || text(got, EventThought) != "thinking" {
		t.Fatalf("unexpected reply %+v", got)
	}
	last := got[len(got)-1]
	if last.Kind != EventDone || last.Stop != "end_turn" || last.Usage.Input != 10 || last.Usage.CachedRead != 3 {
		t.Fatalf("unexpected done %+v", last)
	}
	if last.Model != "gemini-4-neon-high" {
		t.Fatalf("bare name should resolve to the -high variant, got %q", last.Model)
	}

	// The same conversation continues in the same agy session.
	req2 := &Request{System: "Be brief.", Model: "gemini-4-neon", Owner: "k1",
		Turns: []Turn{user("hi"), assistant("echo: hi"), user("again")}}
	got = collect(t, mustRun(t, m, req2))
	if text(got, EventText) != "echo: again" {
		t.Fatalf("unexpected reply %+v", got)
	}
	if n := countCalls(t, m, "session/new"); n != 2 { // one model probe, one conversation
		t.Fatalf("want 2 session/new (probe + conversation), got %d: %v", n, calls(t, m))
	}

	// Another client key never shares the session.
	req3 := &Request{System: "Be brief.", Model: "gemini-4-neon", Owner: "k2",
		Turns: []Turn{user("hi"), assistant("echo: hi"), user("again")}}
	got = collect(t, mustRun(t, m, req3))
	if n := countCalls(t, m, "session/new"); n != 3 {
		t.Fatalf("a second owner must open its own session, got %d", n)
	}
	if !strings.Contains(callLine(t, m, "prompt ", -1), "<conversation_history>") {
		t.Fatalf("a fresh session must replay the history: %q", callLine(t, m, "prompt ", -1))
	}
	_ = got
}

func callLine(t *testing.T, m *Manager, prefix string, idx int) string {
	var lines []string
	for _, c := range calls(t, m) {
		if strings.HasPrefix(c, prefix) {
			lines = append(lines, c)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	if idx < 0 {
		idx = len(lines) + idx
	}
	return lines[idx]
}

func mustRun(t *testing.T, m *Manager, req *Request) <-chan Event {
	t.Helper()
	ch, err := m.Run(context.Background(), "acct", req)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

func TestSystemPromptPassesThroughUnchanged(t *testing.T) {
	m := fakeManager(t)
	system := "You are Claude Code, Anthropic's official CLI for Claude.\nKeep this line."
	collect(t, mustRun(t, m, &Request{System: system, Model: "gemini-4-neon-high", Owner: "k", Turns: []Turn{user("x")}}))
	meta := callLine(t, m, "meta {", -1)
	var parsed struct {
		Antigravity struct {
			SystemPrompt struct {
				Append string `json:"append"`
			} `json:"systemPrompt"`
		} `json:"antigravity"`
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(meta, "meta ")), &parsed); err != nil {
		t.Fatalf("meta %q: %v", meta, err)
	}
	if !strings.HasPrefix(parsed.Antigravity.SystemPrompt.Append, system+"\n\n# Tool environment") {
		t.Fatalf("system prompt was changed: %q", parsed.Antigravity.SystemPrompt.Append)
	}
}

func TestToolRoundTrip(t *testing.T) {
	m := fakeManager(t)
	tools := []Tool{{Name: "lookup", Description: "Look it up", Schema: json.RawMessage(`{"type":"object","properties":{"x":{"type":"integer"}}}`)}}
	req := &Request{Model: "gemini-4-neon-high", Owner: "k", Tools: tools, Turns: []Turn{user("TOOL please")}}
	got := collect(t, mustRun(t, m, req))
	var call *Event
	for i := range got {
		if got[i].Kind == EventToolCall {
			call = &got[i]
		}
	}
	if call == nil || call.ToolName != "lookup" || string(call.Input) != `{"x":1}` {
		t.Fatalf("want a lookup call, got %+v", got)
	}
	if last := got[len(got)-1]; last.Kind != EventDone || last.Stop != "tool_use" {
		t.Fatalf("round must end on tool_use, got %+v", last)
	}
	if text(got, EventText) != "calling" {
		t.Fatalf("text before the call must stream first: %+v", got)
	}

	// The client returns the result (with its own call ID, as a translator
	// might); the same agy turn finishes with it.
	req2 := &Request{Model: "gemini-4-neon-high", Owner: "k", Tools: tools, Turns: []Turn{
		user("TOOL please"),
		{Assistant: true, Parts: []Part{{Kind: PartText, Text: "calling"}, {Kind: PartToolUse, ToolID: "toolu_other", ToolName: "lookup", Input: call.Input}}},
		{Parts: []Part{{Kind: PartToolResult, ToolID: "toolu_other", ToolName: "lookup", Result: []Part{{Kind: PartText, Text: "42"}}}}},
	}}
	got = collect(t, mustRun(t, m, req2))
	if text(got, EventText) != "got: 42" {
		t.Fatalf("want the tool result in the reply, got %+v", got)
	}
	if n := countCalls(t, m, "session/prompt"); n != 1 {
		t.Fatalf("the result must resume the same prompt, got %d prompts", n)
	}
	perms := strings.Join(calls(t, m), "\n")
	if !strings.Contains(perms, `permission {"outcome":{"optionId":"yes","outcome":"selected"}}`) ||
		!strings.Contains(perms, `permission {"outcome":{"optionId":"no","outcome":"selected"}}`) {
		t.Fatalf("client tools must be allowed and agy's own refused:\n%s", perms)
	}
	if !strings.Contains(perms, `"name":"lookup"`) {
		t.Fatalf("tools/list must carry the client tool:\n%s", perms)
	}
}

func TestQuotaWarningIsA429(t *testing.T) {
	m := fakeManager(t)
	got := collect(t, mustRun(t, m, &Request{Model: "gemini-4-neon-high", Owner: "k", Turns: []Turn{user("QUOTA")}}))
	if len(got) != 1 || got[0].Kind != EventError {
		t.Fatalf("want one error, got %+v", got)
	}
	var ae *Error
	if !errors.As(got[0].Err, &ae) || ae.Status != http.StatusTooManyRequests || ae.RetryAfter != m.QuotaCooldown {
		t.Fatalf("want a 429 with the cooldown, got %v", got[0].Err)
	}
}

func TestEffortPicksVariant(t *testing.T) {
	m := fakeManager(t)
	got := collect(t, mustRun(t, m, &Request{Model: "gemini-4-neon-high", Effort: "xhigh", Owner: "k", Turns: []Turn{user("x")}}))
	if got[len(got)-1].Model != "gemini-4-neon-xhigh" {
		t.Fatalf("want the xhigh variant, got %+v", got[len(got)-1])
	}
	if callLine(t, m, "model ", -1) != "model gemini-4-neon-xhigh" {
		t.Fatalf("want set_model to the variant: %v", calls(t, m))
	}
}

func TestNotSignedIn(t *testing.T) {
	m := fakeManager(t)
	_, err := m.Run(context.Background(), "nobody", &Request{Model: "gemini-4-neon-high", Turns: []Turn{user("x")}})
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != http.StatusServiceUnavailable {
		t.Fatalf("want 503 for an account with no login, got %v", err)
	}
}

func TestLogin(t *testing.T) {
	m := fakeManager(t)
	l, err := m.StartLogin(context.Background(), "newacct")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(l.URL, "https://accounts.google.com/") || l.State != "fakestate123" {
		t.Fatalf("unexpected link %q state %q", l.URL, l.State)
	}
	if err = l.Submit("goodcode"); err != nil {
		t.Fatal(err)
	}
	if err = l.Wait(context.Background(), m, 20*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := m.Email("newacct"); got != "fake@example.com" {
		t.Fatalf("email %q", got)
	}
}

func TestResolveSlug(t *testing.T) {
	models := []Model{{ID: "gemini-4-neon-high"}, {ID: "gemini-4-neon-xhigh"}, {ID: "gemini-4-neon-low"}, {ID: "gemini-3.8-flash-low"}}
	cases := []struct{ model, effort, want string }{
		{"gemini-4-neon-high", "", "gemini-4-neon-high"},
		{"gemini-4-neon", "", "gemini-4-neon-high"},
		{"gemini-4-neon-high", "xhigh", "gemini-4-neon-xhigh"},
		{"gemini-4-neon-xhigh", "minimal", "gemini-4-neon-low"},
		{"gemini-4-neon", "medium", "gemini-4-neon-high"},
		{"gemini-3.8-flash", "", "gemini-3.8-flash-low"},
		{"agy/gemini-4-neon-low", "", "gemini-4-neon-low"},
		{"unknown-model", "", "unknown-model"},
	}
	for _, c := range cases {
		if got := resolveSlug(c.model, c.effort, models); got != c.want {
			t.Errorf("resolveSlug(%q, %q) = %q, want %q", c.model, c.effort, got, c.want)
		}
	}
}

func TestParseGemini(t *testing.T) {
	body := `{
	  "systemInstruction": {"parts": [{"text": "sys one"}, {"text": "sys two"}]},
	  "contents": [
	    {"role": "user", "parts": [{"text": "hello"}, {"inlineData": {"mimeType": "image/png", "data": "aGk="}}]},
	    {"role": "model", "parts": [{"text": "hmm", "thought": true}, {"text": "calling"}, {"functionCall": {"id": "c1", "name": "lookup", "args": {"q": "x"}}}]},
	    {"role": "user", "parts": [{"functionResponse": {"id": "c1", "name": "lookup", "response": {"output": "42"}}}]},
	    {"role": "user", "parts": [{"text": "thanks"}]}
	  ],
	  "tools": [{"functionDeclarations": [{"name": "lookup", "description": "d", "parameters": {"type": "OBJECT", "properties": {"q": {"type": "STRING"}}}}]}],
	  "generationConfig": {"thinkingConfig": {"thinkingBudget": 20000}}
	}`
	req, err := ParseGemini([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if req.System != "sys one\n\nsys two" || req.Effort != "high" {
		t.Fatalf("system %q effort %q", req.System, req.Effort)
	}
	if len(req.Turns) != 3 {
		t.Fatalf("consecutive user turns must merge, got %d", len(req.Turns))
	}
	if a := req.Turns[1]; !a.Assistant || len(a.Parts) != 2 || a.Parts[1].ToolName != "lookup" {
		t.Fatalf("thought parts must be dropped: %+v", a)
	}
	r := req.Turns[2].Parts[0]
	if r.Kind != PartToolResult || r.ToolID != "c1" || r.Result[0].Text != "42" {
		t.Fatalf("tool result %+v", r)
	}
	if string(req.Tools[0].Schema) != `{"properties":{"q":{"type":"string"}},"type":"object"}` {
		t.Fatalf("schema %s", req.Tools[0].Schema)
	}
}

func TestGeminiChunks(t *testing.T) {
	g := GeminiChunks{Model: "gemini-4-neon-high", ResponseID: "r"}
	done := g.Chunk(Event{Kind: EventDone, Stop: "max_tokens", Usage: Usage{Input: 10, Output: 5, Thought: 2, CachedRead: 3}})
	var resp struct {
		Candidates []struct {
			FinishReason string `json:"finishReason"`
		} `json:"candidates"`
		UsageMetadata map[string]int64 `json:"usageMetadata"`
	}
	if err := json.Unmarshal(done, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Candidates[0].FinishReason != "MAX_TOKENS" || resp.UsageMetadata["promptTokenCount"] != 13 ||
		resp.UsageMetadata["totalTokenCount"] != 20 || resp.UsageMetadata["cachedContentTokenCount"] != 3 {
		t.Fatalf("done chunk %s", done)
	}
	call := g.Chunk(Event{Kind: EventToolCall, ToolID: "c", ToolName: "lookup", Input: json.RawMessage(`{"x":1}`)})
	if !strings.Contains(string(call), `"functionCall":{"args":{"x":1},"id":"c","name":"lookup"}`) {
		t.Fatalf("call chunk %s", call)
	}
}
