package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	gin "github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	claudemodels "github.com/router-for-me/CLIProxyAPI/v8/internal/client/claude/models"
	proxyconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

// Client keys named the way skid mints them: sk-skid-<machine>-<cli>-<hex>.
const (
	scopeUnscopedKey    = "scope-test-unscoped-key"
	scopeClaudeKey      = "sk-skid-bridge-claude-0a1b"
	scopeCodexKey       = "sk-skid-bridge-codex-0a1b"
	scopeOpenCodeKey    = "sk-skid-bridge-opencode-0a1b"
	scopeAntigravityKey = "sk-skid-bridge-antigravity-0a1b"
	scopeAnyAGKey       = "sk-skid-bridge-agany-0a1b"
	scopeOtherKey       = "sk-skid-bridge-other-0a1b"
)

// scopeRecordingExecutor records which provider served each request.
type scopeRecordingExecutor struct {
	provider string
	calls    *scopeCalls
}

type scopeCalls struct {
	mu        sync.Mutex
	providers []string
}

func (c *scopeCalls) add(provider string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.providers = append(c.providers, provider)
}

func (c *scopeCalls) take() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.providers
	c.providers = nil
	return out
}

func (e *scopeRecordingExecutor) Identifier() string { return e.provider }

func (e *scopeRecordingExecutor) Execute(_ context.Context, _ *auth.Auth, req coreexecutor.Request, _ coreexecutor.Options) (coreexecutor.Response, error) {
	e.calls.add(e.provider)
	return coreexecutor.Response{Payload: []byte(`{"id":"resp","model":"` + req.Model + `"}`)}, nil
}

func (e *scopeRecordingExecutor) ExecuteStream(_ context.Context, _ *auth.Auth, _ coreexecutor.Request, _ coreexecutor.Options) (*coreexecutor.StreamResult, error) {
	e.calls.add(e.provider)
	chunks := make(chan coreexecutor.StreamChunk, 1)
	chunks <- coreexecutor.StreamChunk{Payload: []byte(`{"type":"response.completed","response":{"id":"resp","output":[]}}`)}
	close(chunks)
	return &coreexecutor.StreamResult{Chunks: chunks}, nil
}

func (e *scopeRecordingExecutor) Refresh(_ context.Context, a *auth.Auth) (*auth.Auth, error) {
	return a, nil
}

func (e *scopeRecordingExecutor) CountTokens(_ context.Context, _ *auth.Auth, _ coreexecutor.Request, _ coreexecutor.Options) (coreexecutor.Response, error) {
	e.calls.add(e.provider)
	return coreexecutor.Response{Payload: []byte(`{"input_tokens":1}`)}, nil
}

func (e *scopeRecordingExecutor) HttpRequest(context.Context, *auth.Auth, *http.Request) (*http.Response, error) {
	return nil, &auth.Error{Code: "not_implemented", Message: "not implemented", HTTPStatus: http.StatusNotImplemented}
}

// newModelScopeServer mirrors skid's catalog: Claude OAuth (owned_by anthropic),
// a Codex API key (openai), Antigravity, and OpenCode Go with prefixed models.
// claude-opus-4-6-thinking is served by both Claude and Antigravity.
func newModelScopeServer(t *testing.T) (*Server, *scopeCalls) {
	t.Helper()
	return newModelScopeServerWithRules(t, []proxyconfig.APIKeyModelScope{
		{Keys: []string{"sk-skid-*-claude-*"}, Providers: []string{"anthropic"}},
		{Keys: []string{"sk-skid-*-codex-*"}, Providers: []string{"openai"}, Models: []string{"gpt-*"}},
		{Keys: []string{"sk-skid-*-opencode-*"}, Providers: []string{"opencode-go"}, Models: []string{"opencode-go/*"}},
		{Keys: []string{"sk-skid-*-antigravity-*"}, Providers: []string{"antigravity"}, Models: []string{"gemini-*"}},
		{Keys: []string{"sk-skid-*-agany-*"}, Providers: []string{"antigravity"}},
		// Stands in for a catch-all "*" rule: anything but Anthropic's subscription.
		{Keys: []string{"sk-skid-*-other-*"}, ExcludedProviders: []string{"anthropic", "claude"}},
	})
}

func newModelScopeServerWithRules(t *testing.T, rules []proxyconfig.APIKeyModelScope) (*Server, *scopeCalls) {
	t.Helper()
	cfg := &proxyconfig.Config{SDKConfig: sdkconfig.SDKConfig{
		APIKeys:           []string{scopeUnscopedKey, scopeClaudeKey, scopeCodexKey, scopeOpenCodeKey, scopeAntigravityKey, scopeAnyAGKey, scopeOtherKey},
		APIKeyModelScopes: rules,
	}}
	server := newTestServerWithConfig(t, cfg, WithRequestLoggerFactory(nil))
	calls := &scopeCalls{}
	catalog := map[string][]*registry.ModelInfo{
		"claude": {
			{ID: "claude-sonnet-5", Object: "model", OwnedBy: "anthropic", Type: "claude", DisplayName: "Claude Sonnet 5"},
			{ID: "claude-opus-4-6-thinking", Object: "model", OwnedBy: "anthropic", Type: "claude"},
			// A Claude-provider model whose owner skid does not know.
			{ID: "claude-unowned", Object: "model", Type: "claude"},
		},
		"codex": {
			{ID: "gpt-6-luna", Object: "model", OwnedBy: "openai", Type: "openai", DisplayName: "GPT 6 Luna"},
		},
		"antigravity": {
			{ID: "gemini-3-flash", Object: "model", OwnedBy: "antigravity", Type: "gemini", DisplayName: "Gemini 3 Flash"},
			{ID: "claude-opus-4-6-thinking", Object: "model", OwnedBy: "antigravity", Type: "claude"},
		},
		"opencode-go": {
			{ID: "opencode-go/glm-5.2", Object: "model", OwnedBy: "opencode-go", Type: "openai"},
			{ID: "opencode-go/claude-haiku-5-5", Object: "model", OwnedBy: "opencode-go", Type: "openai"},
		},
	}
	for provider, models := range catalog {
		server.handlers.AuthManager.RegisterExecutor(&scopeRecordingExecutor{provider: provider, calls: calls})
		a := &auth.Auth{ID: "model-scope-" + provider, Provider: provider, Status: auth.StatusActive, Metadata: map[string]any{"email": provider + "@example.com"}}
		if _, err := server.handlers.AuthManager.Register(context.Background(), a); err != nil {
			t.Fatalf("register %s auth: %v", provider, err)
		}
		registry.GetGlobalRegistry().RegisterClient(a.ID, provider, models)
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(a.ID) })
	}
	return server, calls
}

func serveScoped(server *Server, method, path, key, body string, headers map[string]string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	recorder := httptest.NewRecorder()
	server.engine.ServeHTTP(recorder, req)
	return recorder
}

// listedIDs extracts model IDs from any served listing format.
func listedIDs(t *testing.T, body []byte) map[string]bool {
	t.Helper()
	ids := map[string]bool{}
	for _, field := range []string{"data", "models"} {
		for _, entry := range ojson.GetBytes(body, field).Array() {
			for _, key := range []string{"id", "slug", "name"} {
				if id := entry.Get(key).String(); id != "" {
					ids[strings.TrimPrefix(id, "models/")] = true
					break
				}
			}
		}
	}
	if len(ids) == 0 && !json.Valid(body) {
		t.Fatalf("listing is not JSON: %s", body)
	}
	return ids
}

func TestModelScopeListings(t *testing.T) {
	server, _ := newModelScopeServer(t)
	all := []string{"claude-sonnet-5", "claude-opus-4-6-thinking", "gpt-6-luna", "gemini-3-flash", "opencode-go/glm-5.2", "opencode-go/claude-haiku-5-5"}
	visible := map[string][]string{
		scopeUnscopedKey:    all,
		scopeClaudeKey:      {"claude-sonnet-5", "claude-opus-4-6-thinking"},
		scopeCodexKey:       {"gpt-6-luna"},
		scopeOpenCodeKey:    {"opencode-go/glm-5.2", "opencode-go/claude-haiku-5-5"},
		scopeAntigravityKey: {"gemini-3-flash"},
		scopeAnyAGKey:       {"gemini-3-flash", "claude-opus-4-6-thinking"},
		scopeOtherKey:       {"gemini-3-flash", "claude-opus-4-6-thinking", "gpt-6-luna", "opencode-go/glm-5.2", "opencode-go/claude-haiku-5-5"},
	}
	formats := []struct {
		name    string
		path    string
		headers map[string]string
		id      func(string) string
	}{
		{"openai", "/v1/models", nil, func(id string) string { return id }},
		{"anthropic", "/v1/models", map[string]string{"Anthropic-Version": "2023-06-01", "User-Agent": "claude-cli/2.1.0"}, claudemodels.EnsureClaudeModelIDPrefix},
		{"gemini", "/v1beta/models", nil, func(id string) string { return id }},
	}
	for key, want := range visible {
		for _, format := range formats {
			t.Run(format.name+"/"+key, func(t *testing.T) {
				rr := serveScoped(server, http.MethodGet, format.path, key, "", format.headers)
				if rr.Code != http.StatusOK {
					t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
				}
				ids := listedIDs(t, rr.Body.Bytes())
				allowed := map[string]bool{}
				for _, id := range want {
					allowed[id] = true
					if !ids[format.id(id)] {
						t.Errorf("missing in-scope model %s; got %v", id, ids)
					}
				}
				for _, id := range all {
					if !allowed[id] && ids[format.id(id)] {
						t.Errorf("listed out-of-scope model %s", id)
					}
				}
				if format.name == "anthropic" && len(want) > 0 {
					if first := ojson.Get(rr.Body.String(), "first_id").String(); !ids[first] {
						t.Errorf("first_id %q is not in the filtered list", first)
					}
				}
			})
		}
	}

	// Codex's catalog keeps only models it can present; check that the GPT model
	// it lists for the unscoped key follows the key's scope.
	t.Run("codex catalog", func(t *testing.T) {
		for key, want := range map[string]bool{scopeUnscopedKey: true, scopeCodexKey: true, scopeClaudeKey: false, scopeOpenCodeKey: false} {
			rr := serveScoped(server, http.MethodGet, "/v1/models?client_version=0.160.0", key, "", nil)
			if rr.Code != http.StatusOK {
				t.Fatalf("%s: status=%d body=%s", key, rr.Code, rr.Body.String())
			}
			ids := listedIDs(t, rr.Body.Bytes())
			if ids["gpt-6-luna"] != want {
				t.Errorf("%s: gpt-6-luna listed=%v, want %v", key, ids["gpt-6-luna"], want)
			}
			for _, id := range []string{"claude-sonnet-5", "opencode-go/glm-5.2"} {
				if key == scopeCodexKey && ids[id] {
					t.Errorf("codex key's catalog lists %s", id)
				}
			}
		}
	})

	t.Run("detail endpoints", func(t *testing.T) {
		cases := []struct {
			path, key string
			want      int
		}{
			{"/v1/models/claude-sonnet-5", scopeClaudeKey, http.StatusOK},
			{"/v1/models/claude-sonnet-5", scopeCodexKey, http.StatusNotFound},
			{"/v1/models/claude-sonnet-5", scopeUnscopedKey, http.StatusOK},
			{"/v1beta/models/gemini-3-flash", scopeAntigravityKey, http.StatusOK},
			{"/v1beta/models/gemini-3-flash", scopeClaudeKey, http.StatusNotFound},
			{"/v1beta/models/gemini-3-flash", scopeUnscopedKey, http.StatusOK},
		}
		for _, tc := range cases {
			if rr := serveScoped(server, http.MethodGet, tc.path, tc.key, "", nil); rr.Code != tc.want {
				t.Errorf("GET %s as %s: status=%d want %d body=%s", tc.path, tc.key, rr.Code, tc.want, rr.Body.String())
			}
		}
	})

	t.Run("no key", func(t *testing.T) {
		for _, path := range []string{"/v1/models", "/v1/models?client_version=0.160.0", "/v1beta/models"} {
			if rr := serveScoped(server, http.MethodGet, path, "", "", nil); rr.Code != http.StatusUnauthorized {
				t.Errorf("GET %s without a key: status=%d, want 401", path, rr.Code)
			}
		}
	})
}

// scopeEndpoints are the generation endpoints a scope must cover.
var scopeEndpoints = []struct {
	name string
	api  string // the API whose refusal the client should get
	path func(model string) string
	body func(model string) string
}{
	{"chat completions", "openai", func(string) string { return "/v1/chat/completions" }, func(m string) string {
		return `{"model":"` + m + `","messages":[{"role":"user","content":"hi"}]}`
	}},
	{"responses", "openai", func(string) string { return "/v1/responses" }, func(m string) string {
		return `{"model":"` + m + `","input":"hi"}`
	}},
	{"responses compact", "openai", func(string) string { return "/v1/responses/compact" }, func(m string) string {
		return `{"model":"` + m + `","input":"hi"}`
	}},
	{"codex direct responses", "openai", func(string) string { return "/backend-api/codex/responses" }, func(m string) string {
		return `{"model":"` + m + `","input":"hi"}`
	}},
	{"messages", "anthropic", func(string) string { return "/v1/messages" }, func(m string) string {
		return `{"model":"` + m + `","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`
	}},
	{"messages count tokens", "anthropic", func(string) string { return "/v1/messages/count_tokens" }, func(m string) string {
		return `{"model":"` + m + `","messages":[{"role":"user","content":"hi"}]}`
	}},
	{"gemini generateContent", "gemini", func(m string) string { return "/v1beta/models/" + m + ":generateContent" }, func(string) string {
		return `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`
	}},
	{"gemini countTokens", "gemini", func(m string) string { return "/v1beta/models/" + m + ":countTokens" }, func(string) string {
		return `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`
	}},
	// Every CLI streams.
	{"chat completions stream", "openai", func(string) string { return "/v1/chat/completions" }, func(m string) string {
		return `{"model":"` + m + `","stream":true,"messages":[{"role":"user","content":"hi"}]}`
	}},
	{"responses stream", "openai", func(string) string { return "/v1/responses" }, func(m string) string {
		return `{"model":"` + m + `","stream":true,"input":"hi"}`
	}},
	{"messages stream", "anthropic", func(string) string { return "/v1/messages" }, func(m string) string {
		return `{"model":"` + m + `","stream":true,"max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`
	}},
	{"gemini streamGenerateContent", "gemini", func(m string) string { return "/v1beta/models/" + m + ":streamGenerateContent?alt=sse" }, func(string) string {
		return `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`
	}},
}

func TestModelScopeGenerationEndpoints(t *testing.T) {
	server, calls := newModelScopeServer(t)
	endpoints := scopeEndpoints
	cases := []struct {
		key, model   string
		wantProvider string // empty means refused with 403
	}{
		{scopeUnscopedKey, "claude-sonnet-5", "claude"},
		{scopeUnscopedKey, "gpt-6-luna", "codex"},
		{scopeClaudeKey, "claude-sonnet-5", "claude"},
		{scopeClaudeKey, "gpt-6-luna", ""},
		{scopeClaudeKey, "opencode-go/claude-haiku-5-5", ""},
		{scopeCodexKey, "gpt-6-luna", "codex"},
		{scopeCodexKey, "claude-sonnet-5", ""},
		{scopeOpenCodeKey, "opencode-go/glm-5.2", "opencode-go"},
		{scopeOpenCodeKey, "claude-sonnet-5", ""},
		{scopeAntigravityKey, "gemini-3-flash", "antigravity"},
		{scopeAntigravityKey, "claude-opus-4-6-thinking", ""},
		// A model both Claude and Antigravity serve never reaches Claude OAuth for
		// a key scoped to Antigravity, and never reaches Antigravity for Claude Code.
		{scopeAnyAGKey, "claude-opus-4-6-thinking", "antigravity"},
		{scopeClaudeKey, "claude-opus-4-6-thinking", "claude"},
		// Thinking suffixes do not change the decision.
		{scopeCodexKey, "claude-sonnet-5(high)", ""},
		// An exclusion keeps Claude OAuth out even when the ID's case differs from
		// the registry's, and leaves other providers of the same model usable.
		{scopeOtherKey, "claude-sonnet-5", ""},
		{scopeOtherKey, "Claude-Sonnet-5", ""},
		{scopeOtherKey, "claude-opus-4-6-thinking", "antigravity"},
		{scopeOtherKey, "opencode-go/claude-haiku-5-5", "opencode-go"},
		// The catch-all names provider claude too, so a model without an owner
		// still cannot reach the Claude logins.
		{scopeOtherKey, "claude-unowned", ""},
	}
	for _, endpoint := range endpoints {
		for _, tc := range cases {
			t.Run(endpoint.name+"/"+tc.key+"/"+tc.model, func(t *testing.T) {
				calls.take()
				// Repeat so round-robin selection would have reached every
				// provider that remained eligible.
				for attempt := 0; attempt < 4; attempt++ {
					rr := serveScoped(server, http.MethodPost, endpoint.path(tc.model), tc.key, endpoint.body(tc.model), nil)
					if tc.wantProvider == "" {
						assertScopeRefusal(t, endpoint.api, tc.key == scopeOpenCodeKey, tc.model, rr)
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

	t.Run("no key", func(t *testing.T) {
		for _, endpoint := range endpoints {
			rr := serveScoped(server, http.MethodPost, endpoint.path("gpt-6-luna"), "", endpoint.body("gpt-6-luna"), nil)
			if rr.Code != http.StatusUnauthorized {
				t.Errorf("%s without a key: status=%d, want 401", endpoint.name, rr.Code)
			}
		}
		if got := calls.take(); len(got) != 0 {
			t.Fatalf("unauthenticated requests reached providers %v", got)
		}
	})
}

func TestModelScopeResponsesWebsocket(t *testing.T) {
	gin.SetMode(gin.TestMode)
	server, calls := newModelScopeServer(t)
	httpServer := httptest.NewServer(server.engine)
	defer httpServer.Close()
	wsURL := "ws" + strings.TrimPrefix(httpServer.URL, "http") + "/v1/responses"

	cases := []struct {
		key, model, wantProvider string
	}{
		{scopeCodexKey, "gpt-6-luna", "codex"},
		{scopeCodexKey, "claude-sonnet-5", ""},
		{scopeUnscopedKey, "claude-sonnet-5", "claude"},
	}
	for _, tc := range cases {
		t.Run(tc.key+"/"+tc.model, func(t *testing.T) {
			calls.take()
			header := http.Header{"Authorization": []string{"Bearer " + tc.key}}
			conn, _, err := websocket.DefaultDialer.Dial(wsURL, header)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer func() {
				if errClose := conn.Close(); errClose != nil {
					t.Logf("close websocket: %v", errClose)
				}
			}()
			request := `{"type":"response.create","model":"` + tc.model + `","input":[]}`
			if err = conn.WriteMessage(websocket.TextMessage, []byte(request)); err != nil {
				t.Fatalf("write: %v", err)
			}
			_, payload, err := conn.ReadMessage()
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			got := calls.take()
			if tc.wantProvider == "" {
				if ojson.GetBytes(payload, "type").String() != "error" || ojson.GetBytes(payload, "status").Int() != http.StatusNotFound ||
					ojson.GetBytes(payload, "error.code").String() != "model_not_found" || len(got) != 0 {
					t.Fatalf("payload=%s providers=%v, want OpenAI's model_not_found error event and no upstream call", payload, got)
				}
				return
			}
			if len(got) != 1 || got[0] != tc.wantProvider {
				t.Fatalf("providers=%v payload=%s, want one call to %s", got, payload, tc.wantProvider)
			}
		})
	}

	if _, resp, err := websocket.DefaultDialer.Dial(wsURL, nil); err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("websocket without a key: err=%v status=%d, want 401", err, status)
	}
}

// assertScopeRefusal checks that a refused request gets the refusal the called
// API itself gives for a model the caller cannot use.
func assertScopeRefusal(t *testing.T, api string, openCodeGo bool, model string, rr *httptest.ResponseRecorder) {
	t.Helper()
	body := rr.Body.String()
	var wantStatus int
	var checks map[string]string
	switch {
	case api == "anthropic":
		wantStatus, checks = http.StatusNotFound, map[string]string{"type": "error", "error.type": "not_found_error", "error.message": "model: " + model}
	case api == "gemini":
		wantStatus, checks = http.StatusNotFound, map[string]string{"error.status": "NOT_FOUND", "error.code": "404"}
	case openCodeGo:
		wantStatus, checks = http.StatusBadRequest, map[string]string{"error.type": "server_error", "error.message": "Upstream request failed: Model is unavailable."}
	default:
		wantStatus, checks = http.StatusNotFound, map[string]string{"error.type": "invalid_request_error", "error.code": "model_not_found",
			"error.message": "The model `" + model + "` does not exist or you do not have access to it."}
	}
	if rr.Code != wantStatus {
		t.Fatalf("status=%d body=%s, want %d", rr.Code, body, wantStatus)
	}
	for path, want := range checks {
		if got := ojson.Get(body, path).String(); got != want {
			t.Fatalf("%s = %q, want %q; body=%s", path, got, want, body)
		}
	}
}

func registerDecisionsPartnerForScopeTest(t *testing.T, server *Server, calls *scopeCalls) {
	t.Helper()
	const provider = "decisions-partner"
	server.handlers.AuthManager.RegisterExecutor(&scopeRecordingExecutor{provider: provider, calls: calls})
	a := &auth.Auth{ID: "model-scope-" + provider, Provider: provider, Status: auth.StatusActive}
	if _, err := server.handlers.AuthManager.Register(context.Background(), a); err != nil {
		t.Fatalf("register %s auth: %v", provider, err)
	}
	registry.GetGlobalRegistry().RegisterClient(a.ID, provider, []*registry.ModelInfo{
		{ID: "gpt-6-luna", Object: "model", OwnedBy: "partner", Type: "openai", SupportsDecisions: true},
	})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(a.ID) })
}

func TestModelScopeDecisionsCapabilityAndExecution(t *testing.T) {
	server, calls := newModelScopeServer(t)
	registerDecisionsPartnerForScopeTest(t, server, calls)

	decisionsBody := `{"model":"gpt-6-luna","input":"ok?","questions":[{"type":"predicate","name":"ok"}]}`

	// Unscoped key sees supports_decisions and reaches the Decisions provider.
	rr := serveScoped(server, http.MethodGet, "/v1/models?client_version=pi", scopeUnscopedKey, "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("unscoped pi catalog: status=%d body=%s", rr.Code, rr.Body.String())
	}
	entry := ojson.GetBytes(rr.Body.Bytes(), `models.#(slug=="gpt-6-luna")`)
	if !entry.Exists() || entry.Get("supports_decisions").Type != ojson.True {
		t.Fatalf("unscoped pi catalog gpt-6-luna = %s, want supports_decisions=true", entry.Raw)
	}
	calls.take()
	rr = serveScoped(server, http.MethodPost, "/v1/decisions", scopeUnscopedKey, decisionsBody, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("unscoped decisions: status=%d body=%s", rr.Code, rr.Body.String())
	}
	if got := calls.take(); len(got) != 1 || got[0] != "decisions-partner" {
		t.Fatalf("unscoped decisions providers = %v, want [decisions-partner]", got)
	}

	// Codex-scoped key sees gpt-6-luna via codex (non-Decisions) without
	// supports_decisions, and POST /v1/decisions is refused without reaching
	// decisions-partner.
	rr = serveScoped(server, http.MethodGet, "/v1/models?client_version=pi", scopeCodexKey, "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("codex pi catalog: status=%d body=%s", rr.Code, rr.Body.String())
	}
	entry = ojson.GetBytes(rr.Body.Bytes(), `models.#(slug=="gpt-6-luna")`)
	if !entry.Exists() || entry.Get("supports_decisions").Exists() {
		t.Fatalf("codex pi catalog gpt-6-luna = %s, want present without supports_decisions", entry.Raw)
	}
	calls.take()
	rr = serveScoped(server, http.MethodPost, "/v1/decisions", scopeCodexKey, decisionsBody, nil)
	assertScopeRefusal(t, "openai", false, "gpt-6-luna", rr)
	if got := calls.take(); len(got) != 0 {
		t.Fatalf("refused codex decisions reached providers %v", got)
	}

	// Claude-scoped key omits gpt-6-luna and refuses POST /v1/decisions.
	rr = serveScoped(server, http.MethodGet, "/v1/models?client_version=pi", scopeClaudeKey, "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("claude pi catalog: status=%d body=%s", rr.Code, rr.Body.String())
	}
	if entry = ojson.GetBytes(rr.Body.Bytes(), `models.#(slug=="gpt-6-luna")`); entry.Exists() {
		t.Fatalf("claude pi catalog leaked gpt-6-luna: %s", entry.Raw)
	}
	calls.take()
	rr = serveScoped(server, http.MethodPost, "/v1/decisions", scopeClaudeKey, decisionsBody, nil)
	assertScopeRefusal(t, "openai", false, "gpt-6-luna", rr)
	if got := calls.take(); len(got) != 0 {
		t.Fatalf("refused claude decisions reached providers %v", got)
	}
}
