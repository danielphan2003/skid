package management

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/opencodego"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/skidusers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type quotaStubTransport struct {
	mu      sync.Mutex
	calls   map[string]int
	answers map[string]struct {
		status int
		body   string
	}
}

func (s *quotaStubTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	key := req.URL.Hostname() + req.URL.Path
	s.mu.Lock()
	if s.calls == nil {
		s.calls = map[string]int{}
	}
	s.calls[key]++
	ans, ok := s.answers[key]
	s.mu.Unlock()
	if !ok {
		return &http.Response{
			StatusCode: http.StatusNotFound,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"error":"unexpected host"}`)),
			Request:    req,
		}, nil
	}
	return &http.Response{
		StatusCode: ans.status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(ans.body)),
		Request:    req,
	}, nil
}

func TestUserQuotaIncludesScopedSubscriptions(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := coreauth.NewManager(nil, nil, nil)
	registerAuthForLookupTest(t, manager, &coreauth.Auth{
		ID:       "claude-private@example.com.json",
		Provider: "claude",
		Status:   coreauth.StatusActive,
		Attributes: map[string]string{
			"path":                    "/nonexistent/claude.json",
			coreauth.AttributeAuthKind: coreauth.AuthKindOAuth,
		},
		Metadata: map[string]any{"access_token": "sk-ant-oat-test", "email": "private@example.com"},
	})
	registerAuthForLookupTest(t, manager, &coreauth.Auth{
		ID:       "codex-private@example.com.json",
		Provider: "codex",
		Status:   coreauth.StatusActive,
		Attributes: map[string]string{
			"path":                    "/nonexistent/codex.json",
			coreauth.AttributeAuthKind: coreauth.AuthKindOAuth,
		},
		Metadata: map[string]any{"access_token": "codex-token", "email": "private@example.com"},
	})
	registerAuthForLookupTest(t, manager, &coreauth.Auth{
		ID:       "opencode-go-1",
		Provider: opencodego.ProviderKey,
		Status:   coreauth.StatusActive,
		Attributes: map[string]string{
			"api_key":  "go-secret-key",
			"base_url": "https://opencode.ai/zen/go/v1",
		},
	})
	reg := registry.GetGlobalRegistry()
	reg.RegisterClient("quota-sub-claude", "claude", []*registry.ModelInfo{{ID: "claude-sonnet-4", OwnedBy: "anthropic"}})
	reg.RegisterClient("quota-sub-codex", "codex", []*registry.ModelInfo{{ID: "gpt-5-codex", OwnedBy: "openai"}})
	reg.RegisterClient("quota-sub-go", opencodego.ProviderKey, []*registry.ModelInfo{{ID: "opencode-go/glm-5", OwnedBy: opencodego.ProviderKey}})
	t.Cleanup(func() {
		reg.UnregisterClient("quota-sub-claude")
		reg.UnregisterClient("quota-sub-codex")
		reg.UnregisterClient("quota-sub-go")
	})

	store, err := skidusers.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(skidusers.UseForTest(store))

	// User 1 has HideOpenCodeGoWindows=true (must still see OpenCode Go in /quota) and full access.
	email1 := "owner@example.com"
	hideGo := true
	u1, err := store.CreateUser(skidusers.UserPatch{Email: &email1, HideOpenCodeGoWindows: &hideGo})
	if err != nil {
		t.Fatal(err)
	}
	_, secret1, err := store.CreateKey(u1.ID, skidusers.KeyPatch{})
	if err != nil {
		t.Fatal(err)
	}

	// User 2 is scoped to OpenCode Go only (must not see Claude or Codex).
	email2 := "friend@example.com"
	u2, err := store.CreateUser(skidusers.UserPatch{
		Email: &email2,
		Scope: &skidusers.Scope{Providers: []string{opencodego.ProviderKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, secret2, err := store.CreateKey(u2.ID, skidusers.KeyPatch{})
	if err != nil {
		t.Fatal(err)
	}

	stub := &quotaStubTransport{
		answers: map[string]struct {
			status int
			body   string
		}{
			"api.anthropic.com/api/oauth/usage": {
				status: http.StatusOK,
				body:   `{"five_hour":{"utilization":25,"resets_at":"2026-12-20T17:00:00Z"},"seven_day":{"utilization":40,"resets_at":"2026-12-25T00:00:00Z"}}`,
			},
			"chatgpt.com/backend-api/wham/usage": {
				status: http.StatusOK,
				body:   `{"plan_type":"pro","rate_limit":{"primary_window":{"used_percent":12,"reset_at":1797786000,"limit_window_seconds":18000},"secondary_window":{"used_percent":33,"reset_at":1798304400,"limit_window_seconds":604800}}}`,
			},
			"opencode.ai/zen/go/v1/usage": {
				status: http.StatusOK,
				body:   `{"usage":{"rolling":{"status":"ok","percent":15,"resetsAt":"2026-12-20T17:00:00Z"},"weekly":{"status":"ok","percent":50,"resetsAt":"2026-12-25T00:00:00Z"},"monthly":{"status":"ok","percent":70,"resetsAt":"2026-12-31T00:00:00Z"}}}`,
			},
		},
	}
	hubTestTransport = stub
	t.Cleanup(func() { hubTestTransport = nil })
	hubCacheMu.Lock()
	hubCache = map[string]hubCacheEntry{}
	hubCacheMu.Unlock()

	h := &Handler{cfg: &config.Config{}, authManager: manager, tokenStore: &memoryAuthStore{}}
	router := gin.New()
	router.GET("/quota", h.UserQuota)

	rr := hubDo(router, http.MethodGet, "/quota", secret1, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	if strings.Contains(body, "private@example.com") {
		t.Fatalf("quota response leaked private email: %s", body)
	}
	if ojson.GetBytes(rr.Body.Bytes(), "accounts.#").Int() != 4 {
		t.Fatalf("want 4 accounts (skid token limits + Claude + Codex + OpenCode Go), got: %s", body)
	}
	for i, wantLabel := range []string{"skid token limits", "Claude", "Codex", "OpenCode Go"} {
		got := ojson.GetBytes(rr.Body.Bytes(), "accounts."+string(rune('0'+i))+".label").String()
		if got != wantLabel {
			t.Errorf("accounts[%d].label = %q, want %q (body=%s)", i, got, wantLabel, body)
		}
	}

	// Second call for scoped user reuses cache and returns only skid token limits + OpenCode Go.
	rr2 := hubDo(router, http.MethodGet, "/quota", secret2, "")
	if rr2.Code != http.StatusOK {
		t.Fatalf("scoped user status = %d: %s", rr2.Code, rr2.Body.String())
	}
	if ojson.GetBytes(rr2.Body.Bytes(), "accounts.#").Int() != 2 {
		t.Fatalf("scoped user want 2 accounts, got: %s", rr2.Body.String())
	}
	if got := ojson.GetBytes(rr2.Body.Bytes(), "accounts.1.label").String(); got != "OpenCode Go" {
		t.Errorf("scoped user accounts[1].label = %q, want OpenCode Go", got)
	}
	stub.mu.Lock()
	goCalls := stub.calls["opencode.ai/zen/go/v1/usage"]
	stub.mu.Unlock()
	if goCalls != 1 {
		t.Errorf("opencode-go upstream calls = %d, want 1 (cached across callers)", goCalls)
	}
}
