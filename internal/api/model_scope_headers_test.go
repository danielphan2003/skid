package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	gin "github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	claudemodels "github.com/router-for-me/CLIProxyAPI/v8/internal/client/claude/models"
	proxyconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// Headers captured from the real CLIs on 2026-11-07 (Codex's model list on
// 2026-11-08), sent with one shared key.
var scopeClients = map[string]map[string]string{
	// Claude Code 2.1.318: requests, and its model list.
	"claude code":      {"User-Agent": "claude-cli/2.1.318 (external, sdk-cli)", "X-App": "cli", "Anthropic-Version": "2023-06-01"},
	"claude code list": {"User-Agent": "claude-code/2.1.318", "Anthropic-Version": "2023-06-01"},
	// Codex 0.167.0 as codex exec, and as T3 Code's app-server, which names
	// the originator and user agent after itself.
	"codex exec":  {"Originator": "codex_exec", "User-Agent": "codex_exec/0.167.0 (CachyOS Linux Rolling Release; x86_64) unknown (codex_exec; 0.167.0)", "X-Codex-Window-Id": "w"},
	"codex in t3": {"Originator": "T3 Code", "User-Agent": "T3 Code/0.167.0 (CachyOS Linux Rolling Release; x86_64) unknown (T3 Code; 0.0.0)", "X-Codex-Window-Id": "w"},
	// Codex's model list (/v1/models?client_version=...) carries no window ID.
	"codex exec list":  {"Originator": "codex_exec", "User-Agent": "codex_exec/0.167.0 (CachyOS Linux Rolling Release; x86_64) unknown (codex_exec; 0.167.0)"},
	"codex in t3 list": {"Originator": "T3 Code", "User-Agent": "T3 Code/0.167.0 (CachyOS Linux Rolling Release; x86_64) unknown (T3 Code; 0.0.0)"},
	// A client that sends OpenCode's user agent and an originator is OpenCode.
	"opencode with originator": {"User-Agent": "opencode/latest/2.2.5/cli", "Originator": "opencode"},
	// OpenCode 2.2.5, also on the opencode-cliproxy plugin's model list.
	"opencode": {"User-Agent": "opencode/latest/2.2.5/cli"},
	// T3's Antigravity ACP server 1.3.0 on its genai gateway.
	"antigravity": {"User-Agent": "google-antigravity-sdk/0.0.0-dev python/3.14.5 client-os/linux client-os-ver/7.3.1-1-cachyos agy_acp acp_version/1.3.0 unknown/unknown os_type/linux arch/x86_64", "X-Goog-Api-Client": "google-genai-sdk/1.71.0 gl-go/go1.28"},
	"other":       {"User-Agent": "curl/8.17.0"},
}

// scopeClientRules are the rules factory's skid-routing.sh sets.
var scopeClientRules = []proxyconfig.APIKeyModelScope{
	{Headers: map[string][]string{"user-agent": {"claude-cli/*", "claude-code/*"}}, Providers: []string{"anthropic"}},
	{Headers: map[string][]string{"user-agent": {"opencode/*"}}, Providers: []string{"opencode-go"}, Models: []string{"opencode-go/*"}},
	{Headers: map[string][]string{"user-agent": {"*agy_acp*"}}, Providers: []string{"antigravity"}, Models: []string{"gemini-*"}},
	// Codex's rule matches any originator, so it comes after the user-agent rules.
	{Headers: map[string][]string{"originator": {"*"}, "x-codex-window-id": {"*"}}, Providers: []string{"openai"}},
	{ExcludedProviders: []string{"anthropic", "claude"}},
}

func TestModelScopeByClientHeaders(t *testing.T) {
	server, calls := newModelScopeServerWithRules(t, scopeClientRules)
	cases := []struct {
		client, model, wantProvider string // empty provider means refused
	}{
		{"claude code", "claude-sonnet-5", "claude"},
		{"claude code", "claude-opus-4-6-thinking", "claude"},
		{"claude code", "gpt-6-luna", ""},
		{"claude code", "opencode-go/claude-haiku-5-5", ""},
		{"codex exec", "gpt-6-luna", "codex"},
		{"codex exec", "claude-sonnet-5", ""},
		{"codex in t3", "gpt-6-luna", "codex"},
		{"codex in t3", "claude-sonnet-5", ""},
		// The catch-all would allow this; only the Codex rule refuses it.
		{"codex in t3", "gemini-3-flash", ""},
		{"opencode", "opencode-go/glm-5.2", "opencode-go"},
		{"opencode", "claude-sonnet-5", ""},
		{"opencode", "gpt-6-luna", ""},
		{"opencode with originator", "opencode-go/glm-5.2", "opencode-go"},
		{"opencode with originator", "gpt-6-luna", ""},
		{"antigravity", "gemini-3-flash", "antigravity"},
		{"antigravity", "claude-opus-4-6-thinking", ""},
		// Any other client may use everything but the Claude logins.
		{"other", "claude-sonnet-5", ""},
		{"other", "claude-unowned", ""},
		{"other", "claude-opus-4-6-thinking", "antigravity"},
		{"other", "gpt-6-luna", "codex"},
		{"other", "opencode-go/claude-haiku-5-5", "opencode-go"},
	}
	for _, endpoint := range scopeEndpoints {
		for _, tc := range cases {
			t.Run(endpoint.name+"/"+tc.client+"/"+tc.model, func(t *testing.T) {
				calls.take()
				for attempt := 0; attempt < 4; attempt++ {
					rr := serveScoped(server, http.MethodPost, endpoint.path(tc.model), scopeUnscopedKey, endpoint.body(tc.model), scopeClients[tc.client])
					if tc.wantProvider == "" {
						assertScopeRefusal(t, endpoint.api, strings.HasPrefix(tc.client, "opencode"), tc.model, rr)
						continue
					}
					if rr.Code == http.StatusNotFound || rr.Code == http.StatusUnauthorized || strings.Contains(rr.Body.String(), "Model is unavailable") {
						t.Fatalf("in-scope request refused: status=%d body=%s", rr.Code, rr.Body.String())
					}
				}
				got := calls.take()
				if tc.wantProvider == "" {
					if len(got) != 0 {
						t.Fatalf("refused request reached providers %v", got)
					}
					return
				}
				if len(got) == 0 {
					t.Fatal("in-scope request reached no provider")
				}
				for _, provider := range got {
					if provider != tc.wantProvider {
						t.Fatalf("request reached %s, want only %s (all: %v)", provider, tc.wantProvider, got)
					}
				}
			})
		}
	}

	t.Run("listings", func(t *testing.T) {
		all := []string{"claude-sonnet-5", "claude-opus-4-6-thinking", "gpt-6-luna", "gemini-3-flash", "opencode-go/glm-5.2", "opencode-go/claude-haiku-5-5"}
		listings := []struct {
			client, path string
			want         []string
		}{
			{"claude code list", "/v1/models?limit=1000", []string{"claude-sonnet-5", "claude-opus-4-6-thinking"}},
			{"codex in t3 list", "/v1/models?client_version=0.167.0", []string{"gpt-6-luna"}},
			{"codex exec list", "/v1/models?client_version=0.167.0", []string{"gpt-6-luna"}},
			{"opencode", "/v1/models", []string{"opencode-go/glm-5.2", "opencode-go/claude-haiku-5-5"}},
			{"antigravity", "/v1beta/models", []string{"gemini-3-flash"}},
			{"other", "/v1/models", []string{"claude-opus-4-6-thinking", "gpt-6-luna", "gemini-3-flash", "opencode-go/glm-5.2", "opencode-go/claude-haiku-5-5"}},
		}
		for _, tc := range listings {
			rr := serveScoped(server, http.MethodGet, tc.path, scopeUnscopedKey, "", scopeClients[tc.client])
			if rr.Code != http.StatusOK {
				t.Fatalf("%s: status=%d body=%s", tc.client, rr.Code, rr.Body.String())
			}
			ids := listedIDs(t, rr.Body.Bytes())
			allowed := map[string]bool{}
			for _, id := range tc.want {
				allowed[id] = true
			}
			for _, id := range all {
				// The Anthropic format lists Claude models under cloaked IDs.
				listed := ids[id] || ids[claudemodels.EnsureClaudeModelIDPrefix(id)]
				if listed != allowed[id] {
					t.Errorf("%s: %s listed=%v, want %v (got %v)", tc.client, id, listed, allowed[id], ids)
				}
			}
		}
	})

	t.Run("websocket", func(t *testing.T) {
		gin.SetMode(gin.TestMode)
		httpServer := httptest.NewServer(server.engine)
		defer httpServer.Close()
		wsURL := "ws" + strings.TrimPrefix(httpServer.URL, "http") + "/v1/responses"
		for model, wantProvider := range map[string]string{"gpt-6-luna": "codex", "claude-sonnet-5": "", "gemini-3-flash": ""} {
			calls.take()
			header := http.Header{"Authorization": []string{"Bearer " + scopeUnscopedKey}}
			// Codex's websocket handshake may carry only its originator.
			for k, v := range scopeClients["codex in t3 list"] {
				header.Set(k, v)
			}
			conn, _, err := websocket.DefaultDialer.Dial(wsURL, header)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			if err = conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"`+model+`","input":[]}`)); err != nil {
				t.Fatalf("write: %v", err)
			}
			_, payload, err := conn.ReadMessage()
			if errClose := conn.Close(); errClose != nil {
				t.Logf("close websocket: %v", errClose)
			}
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			got := calls.take()
			if wantProvider == "" {
				if ojson.GetBytes(payload, "error.code").String() != "model_not_found" || len(got) != 0 {
					t.Fatalf("%s: payload=%s providers=%v, want model_not_found and no upstream call", model, payload, got)
				}
				continue
			}
			if len(got) != 1 || got[0] != wantProvider {
				t.Fatalf("%s: providers=%v payload=%s, want one call to %s", model, got, payload, wantProvider)
			}
		}
	})

	t.Run("client headers do not replace the key", func(t *testing.T) {
		rr := serveScoped(server, http.MethodPost, "/v1/messages", "", `{"model":"claude-sonnet-5","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`, scopeClients["claude code"])
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status=%d, want 401", rr.Code)
		}
		if got := calls.take(); len(got) != 0 {
			t.Fatalf("unauthenticated request reached providers %v", got)
		}
	})
}
