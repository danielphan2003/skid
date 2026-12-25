package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	proxyconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/skidusers"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

func useSkidStore(t *testing.T) *skidusers.Store {
	t.Helper()
	store, err := skidusers.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(skidusers.UseForTest(store))
	return store
}

func skidUserKey(t *testing.T, store *skidusers.Store, email string, user skidusers.UserPatch, key skidusers.KeyPatch) (skidusers.User, skidusers.Key, string) {
	t.Helper()
	user.Email = &email
	u, err := store.CreateUser(user)
	if err != nil {
		t.Fatal(err)
	}
	k, secret, err := store.CreateKey(u.ID, key)
	if err != nil {
		t.Fatal(err)
	}
	return u, k, secret
}

// Moving the last config key into a user must not leave skid open.
func TestSkidUsersNeverLeaveTheProxyOpen(t *testing.T) {
	store := useSkidStore(t)
	server := newTestServerWithConfig(t, &proxyconfig.Config{})
	if rr := serveScoped(server, http.MethodGet, "/v1/models", "", "", nil); rr.Code != http.StatusOK {
		t.Fatalf("no keys anywhere, as upstream: status %d", rr.Code)
	}
	_, _, secret := skidUserKey(t, store, "a@example.com", skidusers.UserPatch{}, skidusers.KeyPatch{})
	if rr := serveScoped(server, http.MethodGet, "/v1/models", "", "", nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("a user exists and the request has no key: status %d", rr.Code)
	}
	if rr := serveScoped(server, http.MethodGet, "/v1/models", "not-a-key-at-all", "", nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong key: status %d", rr.Code)
	}
	if rr := serveScoped(server, http.MethodGet, "/v1/models", secret, "", nil); rr.Code != http.StatusOK {
		t.Fatalf("the user's key: status %d %s", rr.Code, rr.Body.String())
	}
}

func TestSkidUserQuotaIsAvailableAsT3HTTPSource(t *testing.T) {
	store := useSkidStore(t)
	server := newTestServerWithConfig(t, &proxyconfig.Config{})
	now := time.Now()
	user, key, secret := skidUserKey(t, store, "quota@example.com",
		skidusers.UserPatch{Limits: &skidusers.Limits{Daily: 1000, Weekly: 1000, Monthly: 1000}},
		skidusers.KeyPatch{Limits: &skidusers.Limits{Daily: 100, Weekly: 500}})
	_, otherKey, err := store.CreateKey(user.ID, skidusers.KeyPatch{})
	if err != nil {
		t.Fatal(err)
	}
	otherUser, _, _ := skidUserKey(t, store, "unrelated@example.com",
		skidusers.UserPatch{Limits: &skidusers.Limits{Daily: 1}},
		skidusers.KeyPatch{Limits: &skidusers.Limits{Daily: 1}})
	_, unrelatedKey, err := store.CreateKey(otherUser.ID, skidusers.KeyPatch{})
	if err != nil {
		t.Fatal(err)
	}
	record := func(apiKey string, tokens int64) {
		store.HandleUsage(context.Background(), coreusage.Record{
			APIKey: apiKey, Provider: "codex", Model: "gpt-6-luna", RequestedAt: now,
			Detail: coreusage.Detail{InputTokens: tokens, TotalTokens: tokens},
		})
	}
	record(secret, 60)
	record(otherKey, 150)
	record(unrelatedKey, 1)

	if rr := serveScoped(server, http.MethodGet, "/quota", "invalid", "", nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("invalid key status = %d, want 401", rr.Code)
	}
	rr := serveScoped(server, http.MethodGet, "/quota", secret, "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("quota status = %d: %s", rr.Code, rr.Body.String())
	}
	quota := ojson.GetBytes(rr.Body.Bytes(), "accounts.0.windows")
	if ojson.GetBytes(rr.Body.Bytes(), "version").Int() != 1 || ojson.GetBytes(rr.Body.Bytes(), "accounts.#").Int() != 1 ||
		ojson.GetBytes(rr.Body.Bytes(), "accounts.0.label").String() != "Token usage" {
		t.Fatalf("unexpected quota envelope: %s", rr.Body.String())
	}
	for _, window := range []struct {
		id      string
		kind    string
		percent int64
	}{{"daily", "other", 60}, {"weekly", "weekly", 21}, {"monthly", "monthly", 21}} {
		entry := ojson.GetBytes(rr.Body.Bytes(), `accounts.0.windows.#(id=="`+window.id+`")`)
		if !entry.Exists() || entry.Get("kind").String() != window.kind || entry.Get("usedPercent").Int() != window.percent {
			t.Errorf("%s window = %s, want kind=%q and %d%% of the effective key/user limit", window.id, quota.Raw, window.kind, window.percent)
		}
	}
	disabled := true
	if _, err := store.UpdateKey(user.ID, key.ID, skidusers.KeyPatch{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if rr := serveScoped(server, http.MethodGet, "/quota", secret, "", nil); rr.Code != http.StatusUnauthorized {
		t.Errorf("disabled key status = %d, want 401", rr.Code)
	}
	_, _, unlimitedKey := skidUserKey(t, store, "unlimited@example.com", skidusers.UserPatch{}, skidusers.KeyPatch{})
	if rr := serveScoped(server, http.MethodGet, "/quota", unlimitedKey, "", nil); rr.Code != http.StatusOK ||
		ojson.GetBytes(rr.Body.Bytes(), "accounts.#").Int() != 1 ||
		ojson.GetBytes(rr.Body.Bytes(), "accounts.0.windows.#").Int() != 3 {
		t.Errorf("unlimited key quota = %d %s, want one account with all usage windows", rr.Code, rr.Body.String())
	}
	// Raw internal oidc:<userID> principals must not authenticate /quota directly.
	if rr := serveScoped(server, http.MethodGet, "/quota", skidusers.OIDCPrincipalPrefix+user.ID, "", nil); rr.Code != http.StatusUnauthorized {
		t.Errorf("spoofed oidc principal status = %d, want 401", rr.Code)
	}
}

func TestSkidUserQuotaAcceptsOIDCBearer(t *testing.T) {
	store := useSkidStore(t)
	server := newTestServerWithConfig(t, &proxyconfig.Config{})
	email := "oidc-quota@example.com"
	user, _, secret := skidUserKey(t, store, email,
		skidusers.UserPatch{Limits: &skidusers.Limits{Daily: 1000, Weekly: 2000, Monthly: 4000}},
		skidusers.KeyPatch{})
	store.HandleUsage(context.Background(), coreusage.Record{
		APIKey: secret, Provider: "codex", Model: "gpt-6-luna", RequestedAt: time.Now(),
		Detail: coreusage.Detail{InputTokens: 250, TotalTokens: 250},
	})

	var mux http.ServeMux
	var idp *httptest.Server
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"userinfo_endpoint":%q}`,
			idp.URL, idp.URL+"/authorize", idp.URL+"/token", idp.URL+"/userinfo")
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer oidc-valid-quota-token":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"sub":"sub-1","email":%q,"groups":["skid_users"]}`, email)
		case "Bearer oidc-admin-only-token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sub":"sub-2","email":"no-user@example.com","groups":["admins"]}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	idp = httptest.NewServer(&mux)
	t.Cleanup(idp.Close)

	t.Setenv("SKID_OIDC_CLI_ISSUER", idp.URL)
	t.Setenv("SKID_OIDC_CLI_CLIENT_ID", "skid-cli")
	t.Setenv("SKID_OIDC_ADMIN_GROUP", "admins")

	rr := serveScoped(server, http.MethodGet, "/quota", "oidc-valid-quota-token", "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("OIDC quota status = %d: %s", rr.Code, rr.Body.String())
	}
	daily := ojson.GetBytes(rr.Body.Bytes(), `accounts.0.windows.#(id=="daily")`)
	if !daily.Exists() || daily.Get("usedPercent").Int() != 25 || daily.Get("usedTokens").Int() != 250 {
		t.Fatalf("OIDC quota daily window = %s, want 25%% / 250 tokens (body: %s)", daily.Raw, rr.Body.String())
	}
	if rr := serveScoped(server, http.MethodGet, "/quota", "oidc-admin-only-token", "", nil); rr.Code != http.StatusUnauthorized {
		t.Errorf("admin-only OIDC quota status = %d, want 401", rr.Code)
	}
	disabled := true
	if _, err := store.UpdateUser(user.ID, skidusers.UserPatch{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if rr := serveScoped(server, http.MethodGet, "/quota", "oidc-valid-quota-token", "", nil); rr.Code != http.StatusUnauthorized {
		t.Errorf("disabled user OIDC quota status = %d, want 401", rr.Code)
	}
}

func TestSkidUserKeysStayInTheirScopes(t *testing.T) {
	store := useSkidStore(t)
	server, calls := newModelScopeServerWithRules(t, []proxyconfig.APIKeyModelScope{
		// The header rule still applies on top of the user's and the key's scope.
		{Headers: map[string][]string{"user-agent": {"claude-cli/*"}}, Providers: []string{"anthropic"}},
	})
	// The admin lets the user use anything but OpenCode Go; the key narrows it to GPT and Claude.
	_, _, secret := skidUserKey(t, store, "a@example.com",
		skidusers.UserPatch{Scope: &skidusers.Scope{ExcludedProviders: []string{"opencode-go"}}},
		skidusers.KeyPatch{Scope: &skidusers.Scope{Models: []string{"gpt-*", "claude-*", "opencode-go/*"}}})

	rr := serveScoped(server, http.MethodGet, "/v1/models", secret, "", nil)
	ids := listedIDs(t, rr.Body.Bytes())
	for _, id := range []string{"gpt-6-luna", "claude-sonnet-5"} {
		if !ids[id] {
			t.Errorf("in-scope %s not listed: %v", id, ids)
		}
	}
	for _, id := range []string{"gemini-3-flash", "opencode-go/glm-5.2"} {
		if ids[id] {
			t.Errorf("out-of-scope %s listed", id)
		}
	}

	chat := func(model string, headers map[string]string) int {
		return serveScoped(server, http.MethodPost, "/v1/chat/completions", secret,
			`{"model":"`+model+`","messages":[{"role":"user","content":"hi"}]}`, headers).Code
	}
	if code := chat("gpt-6-luna", nil); code != http.StatusOK {
		t.Fatalf("gpt-6-luna: %d", code)
	}
	for _, model := range []string{"gemini-3-flash", "opencode-go/glm-5.2"} {
		if code := chat(model, nil); code != http.StatusNotFound {
			t.Errorf("%s: %d, want the scope refusal", model, code)
		}
	}
	// Claude Code's header rule allows only Anthropic models: GPT is refused.
	if code := chat("gpt-6-luna", map[string]string{"User-Agent": "claude-cli/2.1.0"}); code != http.StatusNotFound {
		t.Errorf("gpt-6-luna under the Claude Code rule: %d", code)
	}
	calls.take()
}

func TestSkidUserQuotaRefusesInEachAPIsShape(t *testing.T) {
	store := useSkidStore(t)
	server, calls := newModelScopeServer(t)
	_, _, secret := skidUserKey(t, store, "a@example.com", skidusers.UserPatch{}, skidusers.KeyPatch{Limits: &skidusers.Limits{Daily: 100}})
	store.HandleUsage(context.Background(), coreusage.Record{APIKey: secret, Provider: "codex", Model: "gpt-6-luna", RequestedAt: time.Now(),
		Detail: coreusage.Detail{InputTokens: 80, OutputTokens: 30, TotalTokens: 110}})

	cases := []struct {
		name, path, body, wantType string
	}{
		{"openai", "/v1/chat/completions", `{"model":"gpt-6-luna","messages":[{"role":"user","content":"hi"}]}`, "insufficient_quota"},
		{"responses", "/v1/responses", `{"model":"gpt-6-luna","input":"hi"}`, "insufficient_quota"},
		{"anthropic", "/v1/messages", `{"model":"claude-sonnet-5","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`, "rate_limit_error"},
		{"gemini", "/v1beta/models/gemini-3-flash:generateContent", `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`, "RESOURCE_EXHAUSTED"},
	}
	for _, tc := range cases {
		rr := serveScoped(server, http.MethodPost, tc.path, secret, tc.body, nil)
		if rr.Code != http.StatusTooManyRequests || !strings.Contains(rr.Body.String(), tc.wantType) || !strings.Contains(rr.Body.String(), "daily token limit") {
			t.Errorf("%s: status %d body %s", tc.name, rr.Code, rr.Body.String())
		}
	}
	if got := calls.take(); len(got) != 0 {
		t.Fatalf("a request over quota reached %v", got)
	}
	// The usage was recorded per model.
	series, err := store.KeySeries(store.Users()[0].ID, "", "24h")
	if err != nil || series.Total.Tokens() != 110 {
		t.Fatalf("series = %+v %v", series.Total, err)
	}
}

func TestSkidUserKeysCannotReachUnscopedRoutes(t *testing.T) {
	store := useSkidStore(t)
	server, _ := newModelScopeServer(t)
	_, _, secret := skidUserKey(t, store, "a@example.com", skidusers.UserPatch{}, skidusers.KeyPatch{})
	for _, path := range []string{"/v1/realtime/client_secrets", "/v1/realtime/sessions", "/v1/alpha/search", "/backend-api/codex/alpha/search", "/v1/live"} {
		rr := serveScoped(server, http.MethodPost, path, secret, `{}`, nil)
		if rr.Code != http.StatusForbidden {
			t.Errorf("%s with a user key: %d %s", path, rr.Code, rr.Body.String())
		}
	}
}

func TestSkidUserDeletedKeyIsRefusedEvenFromConfig(t *testing.T) {
	store := useSkidStore(t)
	server, _ := newModelScopeServer(t)
	// The unscoped config key, imported, then deleted: the copy in config.yaml no longer works.
	email := "a@example.com"
	u, _ := store.CreateUser(skidusers.UserPatch{Email: &email})
	k, err := store.ImportKey(u.ID, scopeUnscopedKey, skidusers.KeyPatch{})
	if err != nil {
		t.Fatal(err)
	}
	if rr := serveScoped(server, http.MethodGet, "/v1/models", scopeUnscopedKey, "", nil); rr.Code != http.StatusOK {
		t.Fatalf("imported key: %d", rr.Code)
	}
	if err = store.DeleteKey(u.ID, k.ID); err != nil {
		t.Fatal(err)
	}
	if rr := serveScoped(server, http.MethodGet, "/v1/models", scopeUnscopedKey, "", nil); rr.Code != http.StatusForbidden {
		t.Fatalf("deleted key still in config.yaml: %d", rr.Code)
	}
	if rr := serveScoped(server, http.MethodGet, "/v1/models", scopeClaudeKey, "", nil); rr.Code != http.StatusOK {
		t.Fatalf("other config keys keep working: %d", rr.Code)
	}
}

// /v1/tunnel checks config.yaml's keys itself, so a user key copied there must
// still be refused, enabled or deleted, while plain config keys get through.
func TestSkidUserKeysCannotOpenTheTunnel(t *testing.T) {
	store := useSkidStore(t)
	server, _ := newModelScopeServer(t)
	email := "a@example.com"
	u, _ := store.CreateUser(skidusers.UserPatch{Email: &email})
	k, err := store.ImportKey(u.ID, scopeUnscopedKey, skidusers.KeyPatch{})
	if err != nil {
		t.Fatal(err)
	}
	rr := serveScoped(server, http.MethodGet, "/v1/tunnel", scopeUnscopedKey, "", nil)
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "not available to user keys") {
		t.Fatalf("user key in config.yaml: %d %s", rr.Code, rr.Body.String())
	}
	// The tunnel trims Unicode space around the header before reading the
	// bearer token, so the user key check must too.
	rr = serveScoped(server, http.MethodGet, "/v1/tunnel", "", "", map[string]string{"Authorization": "\u00a0Bearer " + scopeUnscopedKey})
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "not available to user keys") {
		t.Fatalf("user key behind a non-breaking space: %d %s", rr.Code, rr.Body.String())
	}
	if err = store.DeleteKey(u.ID, k.ID); err != nil {
		t.Fatal(err)
	}
	rr = serveScoped(server, http.MethodGet, "/v1/tunnel", scopeUnscopedKey, "", nil)
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "disabled") {
		t.Fatalf("deleted user key in config.yaml: %d %s", rr.Code, rr.Body.String())
	}
	// A config key passes authentication and fails later, on the missing role.
	rr = serveScoped(server, http.MethodGet, "/v1/tunnel", scopeClaudeKey, "", nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("config key: %d %s", rr.Code, rr.Body.String())
	}
}

// User keys reach only the routes that apply their scope and quota. A route
// an upstream merge adds is refused until it is reviewed and allowed.
func TestSkidUserKeysOnlyReachScopedRoutes(t *testing.T) {
	store := useSkidStore(t)
	server, _ := newModelScopeServer(t)
	server.AttachWebsocketRoute("/v1/ws", http.NotFoundHandler())
	server.wsAuthEnabled.Store(true)
	_, _, secret := skidUserKey(t, store, "a@example.com", skidusers.UserPatch{}, skidusers.KeyPatch{})

	client := func(path string) bool {
		for _, prefix := range []string{"/v1/", "/v1beta/", "/openai/", "/backend-api/", "/api/", "/muse-code/"} {
			if strings.HasPrefix(path, prefix) {
				return !strings.HasPrefix(path, "/v1/skid/")
			}
		}
		return false
	}
	concrete := func(path string) string {
		parts := strings.Split(path, "/")
		for i, part := range parts {
			if strings.HasPrefix(part, ":") || strings.HasPrefix(part, "*") {
				parts[i] = "x"
			}
		}
		return strings.Join(parts, "/")
	}
	seen := map[string]bool{}
	for _, route := range server.engine.Routes() {
		if !client(route.Path) {
			continue
		}
		seen[route.Method+" "+route.Path] = true
		path := concrete(route.Path)
		allowed := skidusers.UserRouteAllowed(route.Method, path)
		rr := serveScoped(server, route.Method, path, secret, `{}`, nil)
		refused := rr.Code == http.StatusForbidden && strings.Contains(rr.Body.String(), "not available to user keys")
		if allowed == refused {
			t.Errorf("%s %s: allowed=%v, status %d %s", route.Method, route.Path, allowed, rr.Code, rr.Body.String())
		}
	}
	for _, want := range []string{"GET /v1/models", "POST /v1/chat/completions", "POST /v1/messages", "POST /v1/responses",
		"GET /v1/responses", "POST /v1beta/models/*action", "POST /backend-api/codex/responses", "GET /v1/ws", "POST /v1/realtime/client_secrets"} {
		if !seen[want] {
			t.Errorf("route %s is gone; review the user key allow-list", want)
		}
	}
}

func TestSkidUserKeysDoNotAdvertiseUnsupportedDecisions(t *testing.T) {
	store := useSkidStore(t)
	server, calls := newModelScopeServer(t)
	registerDecisionsPartnerForScopeTest(t, server, calls)
	_, _, secret := skidUserKey(t, store, "pi@example.com", skidusers.UserPatch{}, skidusers.KeyPatch{})

	rr := serveScoped(server, http.MethodGet, "/v1/models?client_version=pi", secret, "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("user pi catalog: status=%d body=%s", rr.Code, rr.Body.String())
	}
	entry := ojson.GetBytes(rr.Body.Bytes(), `models.#(slug=="gpt-6-luna")`)
	if !entry.Exists() || entry.Get("supports_decisions").Exists() {
		t.Fatalf("user pi catalog gpt-6-luna = %s, want present without supports_decisions", entry.Raw)
	}
}
