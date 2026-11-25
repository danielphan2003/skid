package management

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/opencodego"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/skidusers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const (
	hubAdminKey      = "hub-test-management-key"
	hubConfigKey     = "hub-test-config-client-key"
	hubAGToken       = "ya29.hub-test-antigravity-token"
	hubClaudeToken   = "sk-ant-oat-hub-test-claude-token"
	hubAGProject     = "hub-test-project"
	hubAGSummaryURL  = "https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary"
	hubClaudeUsage   = "https://api.anthropic.com/api/oauth/usage"
	hubGoogleProfile = "https://www.googleapis.com/oauth2/v2/userinfo"
)

// lastHubHandler is the handler hubTestRouter built last.
var lastHubHandler *Handler

// hubRecorder answers every outbound request and records it.
type hubRecorder struct {
	mu   sync.Mutex
	seen []*http.Request
	body []string
}

func (r *hubRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	var body string
	if req.Body != nil {
		raw, _ := io.ReadAll(req.Body)
		body = string(raw)
	}
	r.mu.Lock()
	r.seen = append(r.seen, req)
	r.body = append(r.body, body)
	r.mu.Unlock()
	answer := `{"ok":true}`
	if req.URL.Path == "/oauth2/v2/userinfo" {
		answer = `{"id":"1234","email":"owner@example.com","name":"Owner","picture":"x"}`
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Set-Cookie": {"secret=1"}},
		Body: io.NopCloser(strings.NewReader(answer)), Request: req}, nil
}

func (r *hubRecorder) last(t *testing.T) (*http.Request, string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.seen) == 0 {
		t.Fatal("no outbound request")
	}
	return r.seen[len(r.seen)-1], r.body[len(r.body)-1]
}

func (r *hubRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.seen)
}

// hubTestRouter has a Claude and an Antigravity account, and a user whose
// key may use only Antigravity's Gemini models, with a daily limit.
func hubTestRouter(t *testing.T) (*gin.Engine, string, *hubRecorder, *skidusers.Store) {
	t.Helper()
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)
	manager := coreauth.NewManager(nil, nil, nil)
	expires := time.Now().Add(time.Hour).Format(time.RFC3339)
	registerAuthForLookupTest(t, manager, &coreauth.Auth{ID: "hub-claude", Provider: "claude", Status: coreauth.StatusActive,
		Attributes: map[string]string{"path": "/nonexistent/hub-claude.json", coreauth.AttributeAuthKind: coreauth.AuthKindOAuth},
		Metadata:   map[string]any{"access_token": hubClaudeToken, "email": "claude@example.com"}})
	registerAuthForLookupTest(t, manager, &coreauth.Auth{ID: "hub-antigravity", Provider: "antigravity", Status: coreauth.StatusActive,
		Attributes: map[string]string{"path": "/nonexistent/hub-antigravity.json", coreauth.AttributeAuthKind: coreauth.AuthKindOAuth},
		Metadata:   map[string]any{"access_token": hubAGToken, "expired": expires, "project_id": hubAGProject, "email": "ag@example.com"}})
	// An Antigravity API key account: never listed, never reachable.
	registerAuthForLookupTest(t, manager, &coreauth.Auth{ID: "hub-ag-apikey", Provider: "antigravity", Status: coreauth.StatusActive,
		Attributes: map[string]string{"path": "/nonexistent/hub-ag-apikey.json", coreauth.AttributeAuthKind: coreauth.AuthKindAPIKey, "api_key": "AIza-hub-test-api-key"}})
	reg := registry.GetGlobalRegistry()
	reg.RegisterClient("hub-claude", "claude", []*registry.ModelInfo{{ID: "claude-hub-test", OwnedBy: "anthropic"}})
	reg.RegisterClient("hub-antigravity", "antigravity", []*registry.ModelInfo{{ID: "gemini-hub-test", OwnedBy: "antigravity"}})
	t.Cleanup(func() { reg.UnregisterClient("hub-claude"); reg.UnregisterClient("hub-antigravity") })

	store, err := skidusers.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(skidusers.UseForTest(store))
	email := "friend@example.com"
	u, _ := store.CreateUser(skidusers.UserPatch{Email: &email})
	_, secret, _ := store.CreateKey(u.ID, skidusers.KeyPatch{Scope: &skidusers.Scope{Models: []string{"gemini-*"}},
		Limits: &skidusers.Limits{Daily: 1000}})

	recorder := &hubRecorder{}
	hubTestTransport = recorder
	t.Cleanup(func() { hubTestTransport = nil })
	hubCacheMu.Lock()
	hubCache = map[string]hubCacheEntry{}
	hubCacheMu.Unlock()

	cfg := &config.Config{}
	cfg.APIKeys = []string{hubConfigKey}
	h := &Handler{cfg: cfg, authManager: manager, tokenStore: &memoryAuthStore{},
		envSecret: hubAdminKey, allowRemoteOverride: true, failedAttempts: map[string]*attemptInfo{}}
	lastHubHandler = h
	router := gin.New()
	mgmt := router.Group("/v0/management", h.SkidHubMiddleware(), h.Middleware())
	mgmt.GET("/auth-files", h.ListAuthFiles)
	mgmt.POST("/api-call", h.APICall)
	mgmt.POST("/reset-quota", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"status": "reset"}) })
	mgmt.GET("/config", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"config": "secret"}) })
	return router, secret, recorder, store
}

func hubDo(router *gin.Engine, method, path, bearer, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func hubFiles(t *testing.T, router *gin.Engine, bearer string) []map[string]any {
	t.Helper()
	rec := hubDo(router, http.MethodGet, "/v0/management/auth-files", bearer, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("auth-files = %d %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Files []map[string]any `json:"files"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	return payload.Files
}

func apiCallBody(index, method, target string, header map[string]string, data string) string {
	raw, _ := json.Marshal(map[string]any{"auth_index": index, "method": method, "url": target, "header": header, "data": data})
	return string(raw)
}

func TestHubListsOnlyTheKeysAccountsAndItsLimits(t *testing.T) {
	router, secret, _, _ := hubTestRouter(t)
	files := hubFiles(t, router, secret)
	byProvider := map[string][]map[string]any{}
	for _, f := range files {
		byProvider[f["provider"].(string)] = append(byProvider[f["provider"].(string)], f)
	}
	if len(byProvider["claude"]) != 0 {
		t.Fatalf("a Gemini-only key sees the Claude account: %v", files)
	}
	if len(byProvider["antigravity"]) != 1 || byProvider["antigravity"][0]["project_id"] != hubAGProject {
		t.Fatalf("antigravity accounts = %v", byProvider["antigravity"])
	}
	if len(byProvider["xai"]) != 1 || byProvider["xai"][0]["email"] != "skid daily limit" {
		t.Fatalf("quota accounts = %v", byProvider["xai"])
	}
	for _, f := range files {
		for k := range f {
			switch k {
			case "id", "auth_index", "provider", "email", "disabled", "project_id", "id_token":
			default:
				t.Errorf("hub entry carries %q", k)
			}
		}
	}
	// The admin still sees everything.
	if all := hubFiles(t, router, hubAdminKey); len(all) < 2 {
		t.Fatalf("admin list = %v", all)
	}
}

func TestHubBuildsTheUsageRequestItself(t *testing.T) {
	router, secret, recorder, _ := hubTestRouter(t)
	var agIndex, quotaIndex string
	for _, f := range hubFiles(t, router, secret) {
		switch f["provider"] {
		case "antigravity":
			agIndex = f["auth_index"].(string)
		case "xai":
			quotaIndex = f["auth_index"].(string)
		}
	}

	// The project is the account's own, whatever the body says, and nothing
	// but known headers passes; the token goes into Authorization only.
	body := apiCallBody(agIndex, http.MethodPost, hubAGSummaryURL, map[string]string{
		"Authorization": "Bearer $TOKEN$", "Content-Type": "application/json", "Host": "evil.example.com",
		"X-Evil": "$TOKEN$", "User-Agent": "antigravity/1.0 linux/x64"}, `{"project":"$TOKEN$"}`)
	rec := hubDo(router, http.MethodPost, "/v0/management/api-call", secret, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("summary = %d %s", rec.Code, rec.Body.String())
	}
	req, sent := recorder.last(t)
	if req.Host != "" && req.Host != "daily-cloudcode-pa.googleapis.com" {
		t.Fatalf("Host = %q", req.Host)
	}
	if sent != `{"project":"`+hubAGProject+`"}` {
		t.Fatalf("body = %s", sent)
	}
	// skid sets every header itself: the client's are ignored.
	if req.Header.Get("Authorization") != "Bearer "+hubAGToken || req.Header.Get("X-Evil") != "" ||
		!strings.HasPrefix(req.Header.Get("User-Agent"), "antigravity/") || req.Header.Get("User-Agent") == "antigravity/1.0 linux/x64" {
		t.Fatalf("headers = %v", req.Header)
	}
	if strings.Contains(rec.Body.String(), "Set-Cookie") || strings.Contains(rec.Body.String(), hubAGToken) {
		t.Fatalf("response carries headers or the token: %s", rec.Body.String())
	}

	// Google's profile comes back trimmed to the account ID.
	rec = hubDo(router, http.MethodPost, "/v0/management/api-call", secret, apiCallBody(agIndex, http.MethodGet, hubGoogleProfile, nil, ""))
	var reply apiCallResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &reply)
	if reply.Body != `{"id":"1234"}` {
		t.Fatalf("userinfo = %s", rec.Body.String())
	}

	// The key's limit, in Grok's shape, without leaving skid.
	before := recorder.count()
	rec = hubDo(router, http.MethodPost, "/v0/management/api-call", secret, apiCallBody(quotaIndex, http.MethodGet, grokUsageURL, nil, ""))
	_ = json.Unmarshal(rec.Body.Bytes(), &reply)
	if !strings.Contains(reply.Body, "USAGE_PERIOD_TYPE_DAILY") || recorder.count() != before {
		t.Fatalf("quota window = %s", rec.Body.String())
	}

	refused := []struct{ name, body string }{
		{"another host", apiCallBody(agIndex, http.MethodGet, "https://evil.example.com/oauth2/v2/userinfo", nil, "")},
		{"another path", apiCallBody(agIndex, http.MethodGet, "https://www.googleapis.com/oauth2/v2/tokeninfo", nil, "")},
		{"an encoded path", apiCallBody(agIndex, http.MethodGet, "https://www.googleapis.com/oauth2/v2/%75serinfo", nil, "")},
		{"a port", apiCallBody(agIndex, http.MethodGet, "https://www.googleapis.com:8443/oauth2/v2/userinfo", nil, "")},
		{"plain http", apiCallBody(agIndex, http.MethodGet, "http://www.googleapis.com/oauth2/v2/userinfo", nil, "")},
		{"another method", apiCallBody(agIndex, http.MethodDelete, hubGoogleProfile, nil, "")},
		{"an out-of-scope account", apiCallBody("hub-claude-index-guess", http.MethodGet, hubClaudeUsage, nil, "")},
		{"a limit at another URL", apiCallBody("skid-quota:daily", http.MethodGet, hubClaudeUsage, nil, "")},
	}
	for _, tc := range refused {
		count := recorder.count()
		rec = hubDo(router, http.MethodPost, "/v0/management/api-call", secret, tc.body)
		if rec.Code != http.StatusForbidden || recorder.count() != count {
			t.Errorf("%s: status %d, outbound %d -> %d: %s", tc.name, rec.Code, count, recorder.count(), rec.Body.String())
		}
	}
	// The Claude account by its real index is out of the key's scope too.
	var claudeIndex string
	for _, f := range hubFiles(t, router, hubAdminKey) {
		if f["provider"] == "claude" {
			claudeIndex = f["auth_index"].(string)
		}
	}
	rec = hubDo(router, http.MethodPost, "/v0/management/api-call", secret, apiCallBody(claudeIndex, http.MethodGet, hubClaudeUsage, nil, ""))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope Claude account: %d %s", rec.Code, rec.Body.String())
	}
	// An in-scope API key account is never reachable: its key stays put.
	var apiKeyIndex string
	for _, f := range hubFiles(t, router, hubAdminKey) {
		if f["id"] == "hub-ag-apikey" {
			apiKeyIndex = f["auth_index"].(string)
		}
	}
	if apiKeyIndex == "" {
		t.Fatal("the admin list lacks the API key account")
	}
	count := recorder.count()
	rec = hubDo(router, http.MethodPost, "/v0/management/api-call", secret, apiCallBody(apiKeyIndex, http.MethodGet, hubGoogleProfile, nil, ""))
	if rec.Code != http.StatusForbidden || recorder.count() != count {
		t.Fatalf("API key account: %d %s", rec.Code, rec.Body.String())
	}
	rec = hubDo(router, http.MethodPost, "/v0/management/api-call", secret,
		`{"auth_index":"`+agIndex+`","method":"GET","url":"`+hubGoogleProfile+`","proxy_url":"http://evil.example.com:8080"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("proxy_url accepted: %d", rec.Code)
	}
}

func TestHubKeepsUserKeysOffOtherRoutesWithoutBanning(t *testing.T) {
	router, secret, _, store := hubTestRouter(t)
	for _, path := range []string{"/v0/management/config", "/v0/management/reset-quota"} {
		method := http.MethodGet
		if strings.HasSuffix(path, "reset-quota") {
			method = http.MethodPost
		}
		if rec := hubDo(router, method, path, secret, `{}`); rec.Code != http.StatusForbidden {
			t.Errorf("%s with a user key = %d %s", path, rec.Code, rec.Body.String())
		}
	}
	// Unknown skid keys and sessions are refused here, so they never count
	// toward the management login ban.
	for i := 0; i < 8; i++ {
		for _, bogus := range []string{"sk-skid-u-0000000000000000", skidusers.SessionPrefix + "0000", hubConfigKey} {
			if rec := hubDo(router, http.MethodGet, "/v0/management/auth-files", bogus, ""); rec.Code != http.StatusUnauthorized {
				t.Fatalf("unknown skid credential = %d", rec.Code)
			}
		}
	}
	if rec := hubDo(router, http.MethodGet, "/v0/management/config", hubAdminKey, ""); rec.Code != http.StatusOK {
		t.Fatalf("the admin was banned by unknown user keys: %d %s", rec.Code, rec.Body.String())
	}
	// A disabled key is refused too.
	u := store.Users()[0]
	disabled := true
	if _, err := store.UpdateKey(u.ID, u.Keys[0].ID, skidusers.KeyPatch{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if rec := hubDo(router, http.MethodGet, "/v0/management/auth-files", secret, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled key = %d", rec.Code)
	}
}

func TestHubCacheIgnoresURLSpelling(t *testing.T) {
	router, secret, recorder, _ := hubTestRouter(t)
	var agIndex string
	for _, f := range hubFiles(t, router, secret) {
		if f["provider"] == "antigravity" {
			agIndex = f["auth_index"].(string)
		}
	}
	for _, spelling := range []string{hubGoogleProfile, "https://WWW.googleapis.com/oauth2/v2/userinfo", hubGoogleProfile + "?"} {
		if rec := hubDo(router, http.MethodPost, "/v0/management/api-call", secret, apiCallBody(agIndex, http.MethodGet, spelling, nil, "")); rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", spelling, rec.Code, rec.Body.String())
		}
	}
	if n := recorder.count(); n != 1 {
		t.Fatalf("three spellings of one usage request reached the provider %d times", n)
	}
}

// OpenCode Go's windows, listed as xai accounts, reach user keys that may use
// Go's models, under the provider key Go's models are registered with.
func TestHubListsOpenCodeGoWindowsForKeysThatMayUseGo(t *testing.T) {
	t.Setenv(openCodeGoAsXAIEnv, "1")
	router, geminiOnly, _, store := hubTestRouter(t)
	goAuth := &coreauth.Auth{ID: "openai-compatibility:opencode-go:hubtest", Provider: opencodego.ProviderKey, Label: "opencode-go",
		Status: coreauth.StatusActive, Attributes: map[string]string{"api_key": testGoKey,
			"base_url": "https://opencode.ai/inference/go/openai/v1", "compat_name": "opencode-go", "provider_key": opencodego.ProviderKey}}
	registerAuthForLookupTest(t, lastHubHandler.authManager, goAuth)
	registry.GetGlobalRegistry().RegisterClient(goAuth.ID, opencodego.ProviderKey, []*registry.ModelInfo{{ID: "opencode-go/glm-hub-test", OwnedBy: "opencode-go"}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(goAuth.ID) })

	u := store.Users()[0]
	_, unscoped, err := store.CreateKey(u.ID, skidusers.KeyPatch{})
	if err != nil {
		t.Fatal(err)
	}
	goWindows := func(bearer string) int {
		n := 0
		for _, f := range hubFiles(t, router, bearer) {
			if strings.Contains(f["id"].(string), ":xai:") {
				n++
			}
		}
		return n
	}
	if n := goWindows(unscoped); n != 3 {
		t.Fatalf("an unscoped key sees %d Go windows, want 3", n)
	}
	if n := goWindows(geminiOnly); n != 0 {
		t.Fatalf("a Gemini-only key sees %d Go windows", n)
	}

	hide := true
	if _, err := store.UpdateUser(u.ID, skidusers.UserPatch{HideOpenCodeGoWindows: &hide}); err != nil {
		t.Fatal(err)
	}
	if n := goWindows(unscoped); n != 0 {
		t.Fatalf("a user hiding Go's windows sees %d, want 0", n)
	}
	providers := map[string]int{}
	for _, f := range hubFiles(t, router, unscoped) {
		providers[f["provider"].(string)]++
	}
	if providers["claude"] != 1 || providers["antigravity"] != 1 {
		t.Fatalf("hiding Go's windows also dropped an account: %v", providers)
	}
}
