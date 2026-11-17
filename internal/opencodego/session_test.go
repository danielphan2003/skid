package opencodego

import (
	"net/http"
	"strings"
	"testing"

	"github.com/MoeForge/moego/regexp"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	cliproxysession "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/session"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

var (
	openAIFormat = sdktranslator.FromString("openai")
	uuidPattern  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

const (
	claudeSession = "5A0F6C1E-9B7D-4E2A-8C3F-1D2E3F4A5B6C"
	codexSession  = "0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"
	codexChild    = "0199a1b2-c3d4-7e5f-8a9b-ffffffffffff"
	firstTurn     = `{"model":"glm-5.3","messages":[{"role":"system","content":"You are terse."},{"role":"user","content":"Fix the build"}]}`
	secondTurn    = `{"model":"glm-5.3","messages":[{"role":"system","content":"You are terse."},{"role":"user","content":"Fix the build"},{"role":"assistant","content":"Done."},{"role":"user","content":"Now the tests"}]}`
	otherChat     = `{"model":"glm-5.3","messages":[{"role":"system","content":"You are terse."},{"role":"user","content":"Write docs"}]}`
)

func header(pairs ...string) http.Header {
	headers := http.Header{}
	for i := 0; i+1 < len(pairs); i += 2 {
		headers.Set(pairs[i], pairs[i+1])
	}
	return headers
}

// Rung 1: a value the client already sends for Go reaches Go unchanged, even
// when other session signals are present.
func TestSessionIDForwardsClientValue(t *testing.T) {
	headers := header("x-opencode-session", "ses_01JC3PARENT", "X-Claude-Code-Session-Id", claudeSession)
	if got := SessionID(headers, []byte(firstTurn), nil, openAIFormat); got != "ses_01JC3PARENT" {
		t.Fatalf("SessionID = %q, want the client's own value", got)
	}
}

// Rung 1 keeps long opaque values intact and refuses ones that could not be
// sent as a header.
func TestSessionIDForwardsOpaqueClientValue(t *testing.T) {
	long := "ses_" + strings.Repeat("x", 300)
	if got := SessionID(header("x-opencode-session", long), nil, nil, openAIFormat); got != long {
		t.Fatalf("a %d-byte client value was not forwarded as is", len(long))
	}
	headers := http.Header{"X-Opencode-Session": {"bad\x01value"}, "X-Claude-Code-Session-Id": {claudeSession}}
	if got := SessionID(headers, nil, nil, openAIFormat); got != "5a0f6c1e-9b7d-4e2a-8c3f-1d2e3f4a5b6c" {
		t.Fatalf("a control character was forwarded: %q", got)
	}
}

// Rung 2, Claude Code: a subagent shares its session's ID, which is Claude
// Code's own session UUID.
func TestSessionIDClaudeCodeSubagentSharesParent(t *testing.T) {
	main := SessionID(header("X-Claude-Code-Session-Id", claudeSession), nil, nil, openAIFormat)
	subagent := SessionID(header("X-Claude-Code-Session-Id", claudeSession, "X-Claude-Code-Agent-Id", "agent-explore-1"), nil, nil, openAIFormat)
	nested := SessionID(header("X-Claude-Code-Session-Id", claudeSession, "X-Claude-Code-Agent-Id", "agent-b", "X-Claude-Code-Parent-Agent-Id", "agent-a"), nil, nil, openAIFormat)
	want := "5a0f6c1e-9b7d-4e2a-8c3f-1d2e3f4a5b6c"
	if main != want || subagent != want || nested != want {
		t.Fatalf("main=%q subagent=%q nested=%q, want all %q", main, subagent, nested, want)
	}
}

// Rung 2, Claude Code without its header: the session in metadata.user_id.
func TestSessionIDClaudeCodeMetadata(t *testing.T) {
	userID := `{\"device_id\":\"d1\",\"account_uuid\":\"\",\"session_id\":\"` + claudeSession + `\"}`
	payload := []byte(`{"model":"glm-5.3","metadata":{"user_id":"` + userID + `"},"messages":[{"role":"user","content":"hi"}]}`)
	if got := SessionID(nil, payload, nil, sdktranslator.FromString("claude")); got != "5a0f6c1e-9b7d-4e2a-8c3f-1d2e3f4a5b6c" {
		t.Fatalf("SessionID = %q, want Claude Code's session", got)
	}
}

// Rung 2, Codex: a multi-agent child thread shares its parent session's ID,
// whether it names the parent by Session-Id or by X-Codex-Parent-Thread-Id.
func TestSessionIDCodexSubagentSharesParent(t *testing.T) {
	main := SessionID(header("Session-Id", codexSession), nil, nil, openAIFormat)
	child := SessionID(header("Session-Id", codexSession, "Thread-Id", codexChild), nil, nil, openAIFormat)
	spawned := SessionID(header("Session-Id", codexChild, "X-Codex-Parent-Thread-Id", codexSession), nil, nil, openAIFormat)
	if main != codexSession || child != codexSession || spawned != codexSession {
		t.Fatalf("main=%q child=%q spawned=%q, want all %q", main, child, spawned, codexSession)
	}
}

// Rung 2, OpenCode headers without x-opencode-session, and Pi's slot header.
func TestSessionIDOtherClientHeaders(t *testing.T) {
	parent := SessionID(header("X-Session-Affinity", "ses_parent"), nil, nil, openAIFormat)
	child := SessionID(header("X-Session-Affinity", "ses_child", "X-Parent-Session-Affinity", "ses_parent"), nil, nil, openAIFormat)
	if parent == "" || parent != child {
		t.Fatalf("OpenCode parent=%q child=%q, want one shared ID", parent, child)
	}
	slot := SessionID(header("X-Slot-Session-Id", "pi-slot-7"), nil, nil, openAIFormat)
	if !uuidPattern.MatchString(slot) || slot != SessionID(header("X-Slot-Session-Id", "pi-slot-7"), []byte(otherChat), nil, openAIFormat) {
		t.Fatalf("Pi slot = %q, want a stable UUID", slot)
	}
	if slot == parent {
		t.Fatal("different conversations share an ID")
	}
}

// Rung 2, request-body signals: prompt_cache_key and session_id.
func TestSessionIDBodySignals(t *testing.T) {
	pck := SessionID(nil, []byte(`{"model":"gpt-6-luna","prompt_cache_key":"`+codexSession+`","input":"hi"}`), nil, sdktranslator.FromString("openai-response"))
	if pck != codexSession {
		t.Fatalf("prompt_cache_key gave %q, want %q", pck, codexSession)
	}
	body := SessionID(nil, []byte(`{"model":"glm-5.3","session_id":"conv-42","messages":[{"role":"user","content":"hi"}]}`), nil, openAIFormat)
	if body == "" || body != SessionID(nil, []byte(`{"model":"glm-5.3","session_id":"conv-42","messages":[{"role":"user","content":"other"}]}`), nil, openAIFormat) {
		t.Fatalf("session_id gave %q, want one stable ID", body)
	}
}

// Rung 2, no explicit signal: the hash of the conversation's opening, the
// identity skid's session affinity uses. It stays put as the conversation
// grows and differs between conversations.
func TestSessionIDDerivedFromConversation(t *testing.T) {
	first := SessionID(nil, []byte(firstTurn), nil, openAIFormat)
	second := SessionID(nil, []byte(secondTurn), nil, openAIFormat)
	other := SessionID(nil, []byte(otherChat), nil, openAIFormat)
	if !uuidPattern.MatchString(first) || first != second {
		t.Fatalf("turns of one conversation got %q and %q, want one UUID", first, second)
	}
	if other == first {
		t.Fatal("two conversations share an ID")
	}
	// The conductor stores the same identity in metadata (session.Enrich).
	derived := cliproxysession.DeriveID(openAIFormat, []byte(firstTurn), "")
	metadata := map[string]any{cliproxyexecutor.DerivedSessionIDMetadataKey: derived}
	if got := SessionID(nil, []byte(otherChat), metadata, openAIFormat); got != first {
		t.Fatalf("metadata identity gave %q, want %q", got, first)
	}
}

// Signals that do not identify a conversation are not used: a per-request
// X-Client-Request-Id and a per-user metadata.user_id.
func TestSessionIDIgnoresRequestAndUserIDs(t *testing.T) {
	a := SessionID(header("X-Client-Request-Id", "req-1"), []byte(firstTurn), nil, openAIFormat)
	b := SessionID(header("X-Client-Request-Id", "req-2"), []byte(secondTurn), nil, openAIFormat)
	if a == "" || a != b {
		t.Fatalf("request IDs changed the session: %q vs %q", a, b)
	}
	withUser := `{"model":"glm-5.3","metadata":{"user_id":"daniel"},"messages":[{"role":"user","content":"Write docs"}]}`
	otherUser := `{"model":"glm-5.3","metadata":{"user_id":"daniel"},"messages":[{"role":"user","content":"Fix the build"}]}`
	if x, y := SessionID(nil, []byte(withUser), nil, openAIFormat), SessionID(nil, []byte(otherUser), nil, openAIFormat); x == "" || x == y {
		t.Fatalf("user ID collapsed two conversations: %q and %q", x, y)
	}
}

// Rung 3: nothing identifies the conversation, so no header is sent.
func TestSessionIDNoSignal(t *testing.T) {
	for name, tc := range map[string]struct {
		headers http.Header
		payload string
	}{
		"empty":            {nil, ""},
		"no user message":  {nil, `{"model":"glm-5.3","messages":[]}`},
		"request ID only":  {header("X-Client-Request-Id", "req-1"), `{"model":"glm-5.3"}`},
		"unrelated header": {header("User-Agent", "curl/8"), `{"model":"glm-5.3"}`},
	} {
		if got := SessionID(tc.headers, []byte(tc.payload), nil, openAIFormat); got != "" {
			t.Errorf("%s: SessionID = %q, want none", name, got)
		}
	}
}
