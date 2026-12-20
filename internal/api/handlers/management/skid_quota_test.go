package management

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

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

	// User 1 has full access.
	email1 := "owner@example.com"
	u1, err := store.CreateUser(skidusers.UserPatch{Email: &email1})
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

func TestUserQuotaIncludesAntigravityViaAgyCLI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stub requires POSIX /bin/sh")
	}
	gin.SetMode(gin.TestMode)

	tmpDir := t.TempDir()
	countFile := filepath.Join(tmpDir, "calls")
	stubPath := filepath.Join(tmpDir, "agy-stub")
	script := `#!/bin/sh
set -eu
[ "$1" = "--log-file" ] || exit 11
[ "$3" = "usage" ] || exit 12
[ "$4" = "--json" ] || exit 13
[ "$AGY_CLI_FORCE_FILE_TOKEN_STORAGE" = "1" ] || exit 14
[ "$AGY_CLI_DISABLE_AUTO_UPDATE" = "true" ] || exit 15
tok="$HOME/.gemini/antigravity-cli/antigravity-oauth-token"
[ -f "$tok" ] || exit 16
grep -q '"access_token":"agy-access-token"' "$tok" || exit 17
grep -q '"auth_method":"consumer"' "$tok" || exit 18
if grep -q 'refresh_token\|private@example.com' "$tok"; then exit 19; fi
printf x >> "` + countFile + `"
cat <<'EOF'
{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-weekly","name":"Weekly Limit Remaining","window":"weekly","remaining_fraction":0.85,"reset_time":"2026-12-26T21:50:05Z"},{"id":"gemini-5h","name":"Five Hour Limit Remaining","window":"5h","remaining_fraction":0.5,"reset_time":"2026-12-20T07:31:04Z"}]},{"name":"Claude and GPT models","buckets":[{"id":"3p-weekly","name":"Weekly Limit Remaining","window":"weekly","remaining_fraction":1,"reset_time":"1970-01-01T00:00:00Z"},{"id":"3p-5h","name":"Five Hour Limit Remaining","window":"5h","remaining_fraction":0.75}]}]}}}
EOF
`
	if err := os.WriteFile(stubPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SKID_AGY_BIN", stubPath)

	manager := coreauth.NewManager(nil, nil, nil)
	registerAuthForLookupTest(t, manager, &coreauth.Auth{
		ID:       "antigravity-private@example.com.json",
		Provider: "antigravity",
		Status:   coreauth.StatusActive,
		Attributes: map[string]string{
			"path":                    "/nonexistent/antigravity.json",
			coreauth.AttributeAuthKind: coreauth.AuthKindOAuth,
		},
		Metadata: map[string]any{
			"access_token":  "agy-access-token",
			"refresh_token": "agy-refresh-secret",
			"email":         "private@example.com",
			"expired":       time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		},
	})
	reg := registry.GetGlobalRegistry()
	reg.RegisterClient("quota-sub-agy", "antigravity", []*registry.ModelInfo{{ID: "gemini-3-pro", OwnedBy: "antigravity"}})
	t.Cleanup(func() { reg.UnregisterClient("quota-sub-agy") })

	store, err := skidusers.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(skidusers.UseForTest(store))

	email1 := "owner@example.com"
	u1, err := store.CreateUser(skidusers.UserPatch{Email: &email1})
	if err != nil {
		t.Fatal(err)
	}
	_, secret1, err := store.CreateKey(u1.ID, skidusers.KeyPatch{})
	if err != nil {
		t.Fatal(err)
	}

	email2 := "scoped@example.com"
	u2, err := store.CreateUser(skidusers.UserPatch{
		Email: &email2,
		Scope: &skidusers.Scope{Providers: []string{"codex"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, secret2, err := store.CreateKey(u2.ID, skidusers.KeyPatch{})
	if err != nil {
		t.Fatal(err)
	}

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
		t.Fatalf("quota response leaked email: %s", body)
	}
	if ojson.GetBytes(rr.Body.Bytes(), "accounts.#").Int() != 2 {
		t.Fatalf("want 2 accounts (skid token limits + Antigravity), got: %s", body)
	}
	if got := ojson.GetBytes(rr.Body.Bytes(), "accounts.1.label").String(); got != "Antigravity" {
		t.Errorf("accounts[1].label = %q, want Antigravity", got)
	}
	if got := ojson.GetBytes(rr.Body.Bytes(), "accounts.1.windows.#").Int(); got != 4 {
		t.Fatalf("want 4 Antigravity windows, got %d: %s", got, body)
	}
	wantIDs := []string{"gemini-5h", "gemini-weekly", "3p-5h", "3p-weekly"}
	wantLabels := []string{"Session", "Weekly", "Claude and GPT session", "Claude and GPT weekly"}
	for i := range wantIDs {
		idx := string(rune('0' + i))
		if got := ojson.GetBytes(rr.Body.Bytes(), "accounts.1.windows."+idx+".id").String(); got != wantIDs[i] {
			t.Errorf("window[%d].id = %q, want %q", i, got, wantIDs[i])
		}
		if got := ojson.GetBytes(rr.Body.Bytes(), "accounts.1.windows."+idx+".label").String(); got != wantLabels[i] {
			t.Errorf("window[%d].label = %q, want %q", i, got, wantLabels[i])
		}
	}
	if got := ojson.GetBytes(rr.Body.Bytes(), "accounts.1.windows.0.usedPercent").Float(); got != 50 {
		t.Errorf("gemini-5h usedPercent = %v, want 50", got)
	}
	if got := ojson.GetBytes(rr.Body.Bytes(), "accounts.1.windows.3.resetsAt").String(); got != "" {
		t.Errorf("epoch resetsAt should be omitted, got %q", got)
	}

	// Second call hits cache without re-running agy.
	rrCached := hubDo(router, http.MethodGet, "/quota", secret1, "")
	if rrCached.Code != http.StatusOK {
		t.Fatalf("cached status = %d", rrCached.Code)
	}
	calls, err := os.ReadFile(countFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 {
		t.Errorf("agy invocations = %d, want 1 (cached)", len(calls))
	}

	// Scoped user without antigravity access must not see Antigravity.
	rrScoped := hubDo(router, http.MethodGet, "/quota", secret2, "")
	if rrScoped.Code != http.StatusOK {
		t.Fatalf("scoped status = %d", rrScoped.Code)
	}
	if ojson.GetBytes(rrScoped.Body.Bytes(), "accounts.#").Int() != 1 {
		t.Fatalf("scoped user want 1 account, got: %s", rrScoped.Body.String())
	}
}
