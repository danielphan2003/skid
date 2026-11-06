package opencodego

import (
	"net/http"
	"strings"
	"unicode"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	cliproxysession "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/session"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// SessionID returns the x-opencode-session value for one request, or "" when
// the client sent nothing that identifies its conversation. In order:
//
//  1. A client that already sends x-opencode-session (OpenCode, Hermes, current
//     Pi) keeps its value unchanged. OpenCode sets it to the parent session for
//     subagents and to the fork source for forks, so a conversation and its
//     subagents already share it.
//  2. Otherwise the conversation identity skid derives for session affinity:
//     the client's own headers and body signals (Claude Code, Codex, OpenCode,
//     Pi), or the stable hash of the conversation's opening when the client
//     sends none. The parent's identity wins over the request's own, so a
//     subagent or fork shares its parent's ID the way OpenCode's does, and a
//     Claude Code subagent resolves to its session's root. The value is
//     skid's canonical UUID for that identity: a client's own UUID (Claude
//     Code's session, Codex's thread) passes through as is.
//  3. Without any such signal no header is sent. A per-request value would
//     defeat Go's prompt cache, and a constant would put every conversation on
//     one route.
//
// Two signals are ignored in rung 2 because they do not identify a
// conversation: X-Client-Request-Id (often one per request) and
// metadata.user_id without a Claude Code session in it (one per user).
func SessionID(headers http.Header, payload []byte, metadata map[string]any, format sdktranslator.Format) string {
	if value := headers.Get(SessionHeader); value != "" && !strings.ContainsFunc(value, unicode.IsControl) {
		return value
	}
	if headers.Get("X-Client-Request-Id") != "" {
		headers = headers.Clone()
		headers.Del("X-Client-Request-Id")
	}
	if info, ok := cliproxysession.ExtractSessionInfo(headers, payload, metadata); ok {
		if root := conversationRoot(info); root != "" {
			return cliproxysession.NormalizeToCanonicalUUID(root)
		}
	}
	derived := cliproxysession.DerivedID(metadata)
	if derived == "" {
		scope, _ := metadata[cliproxyexecutor.CallerScopeMetadataKey].(string)
		derived = cliproxysession.DeriveID(format, payload, scope)
	}
	if derived == "" {
		return ""
	}
	return cliproxysession.NormalizeToCanonicalUUID(derived)
}

// conversationRoot lifts a request's session identity to the conversation it
// belongs to: its parent when it is a subagent or fork, and the session itself
// rather than one agent inside it.
func conversationRoot(info cliproxysession.SessionInfo) string {
	id := info.ParentSessionID
	if id == "" {
		id = info.SessionID
	}
	if before, _, found := strings.Cut(id, ":agent:"); found {
		id = before
	}
	if strings.HasPrefix(id, "user:") {
		return ""
	}
	return id
}
