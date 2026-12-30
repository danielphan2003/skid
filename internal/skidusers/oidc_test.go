package skidusers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func newMockOIDCProvider(t *testing.T, email string, groups []string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 srv.URL,
				"authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint":         srv.URL + "/token",
				"userinfo_endpoint":      srv.URL + "/userinfo",
			})
		case "/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			if r.Form.Get("code") != "good-code" || r.Form.Get("code_verifier") == "" {
				http.Error(w, "invalid grant", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"access_token": "oidc-access-token-123",
				"token_type":   "Bearer",
			})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer oidc-access-token-123" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":                "sub-1",
				"email":              email,
				"preferred_username": "danie",
				"groups":             groups,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func resetOIDCState() {
	oidcDiscoveryMu.Lock()
	oidcDiscoveries = map[string]cachedDiscovery{}
	oidcDiscoveryMu.Unlock()
	oidcFlowMu.Lock()
	oidcPending = map[string]oidcPendingFlow{}
	oidcExchanges = map[string]oidcExchangeEntry{}
	oidcFlowMu.Unlock()
	oidcBearerMu.Lock()
	oidcBearerCache = map[string]cachedBearerResult{}
	oidcBearerMu.Unlock()
	adminSessionMu.Lock()
	adminSessions = map[string]time.Time{}
	adminSessionMu.Unlock()
}

func TestOIDCWebSignInAccountAndAdmin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	resetOIDCState()

	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer UseForTest(s)()

	u, err := s.CreateUser(UserPatch{Email: ptr("danie@c-137.me"), Name: ptr("Daniel")})
	if err != nil {
		t.Fatal(err)
	}

	idp := newMockOIDCProvider(t, u.Email, []string{"admins"})
	t.Setenv(oidcIssuerEnv, idp.URL)
	t.Setenv(oidcClientIDEnv, "skid")
	t.Setenv(oidcClientSecretEnv, "secret")
	t.Setenv(oidcAdminGroupEnv, "admins")
	t.Setenv(oidcNameEnv, "Kanidm")

	engine := gin.New()
	RegisterRoutes(engine)

	// 1. Config endpoint reports enabled.
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/skid/auth/oidc/config", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("config status = %d", w.Code)
	}
	var cfgResp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &cfgResp); err != nil {
		t.Fatal(err)
	}
	if cfgResp["enabled"] != true || cfgResp["admin_enabled"] != true || cfgResp["name"] != "Kanidm" {
		t.Fatalf("unexpected config response: %#v", cfgResp)
	}

	// 2. Account flow: start -> callback -> exchange.
	runFlow := func(mode string) map[string]any {
		t.Helper()
		wStart := httptest.NewRecorder()
		reqStart := httptest.NewRequest(http.MethodGet, "https://citadel.c-137.me/v1/skid/auth/oidc/start?mode="+mode, nil)
		engine.ServeHTTP(wStart, reqStart)
		if wStart.Code != http.StatusFound {
			t.Fatalf("start(%s) status = %d", mode, wStart.Code)
		}
		loc, err := url.Parse(wStart.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		state := loc.Query().Get("state")
		if state == "" || loc.Query().Get("code_challenge_method") != "S256" {
			t.Fatalf("bad authorize redirect: %s", loc)
		}

		wCB := httptest.NewRecorder()
		reqCB := httptest.NewRequest(http.MethodGet, "https://citadel.c-137.me/v1/skid/auth/oidc/callback?code=good-code&state="+url.QueryEscape(state), nil)
		for _, c := range wStart.Result().Cookies() {
			reqCB.AddCookie(c)
		}
		engine.ServeHTTP(wCB, reqCB)
		if wCB.Code != http.StatusFound {
			t.Fatalf("callback(%s) status = %d", mode, wCB.Code)
		}
		cbLoc := wCB.Header().Get("Location")
		idx := strings.Index(cbLoc, "oidc_code=")
		if idx < 0 {
			t.Fatalf("callback(%s) missing oidc_code: %s", mode, cbLoc)
		}
		exCode := cbLoc[idx+len("oidc_code="):]

		body, _ := json.Marshal(map[string]string{"code": exCode})
		wEx := httptest.NewRecorder()
		reqEx := httptest.NewRequest(http.MethodPost, "/v1/skid/auth/oidc/exchange", bytes.NewReader(body))
		reqEx.Header.Set("Content-Type", "application/json")
		engine.ServeHTTP(wEx, reqEx)
		if wEx.Code != http.StatusOK {
			t.Fatalf("exchange(%s) status = %d body=%s", mode, wEx.Code, wEx.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(wEx.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	acct := runFlow("account")
	sess, _ := acct["session"].(string)
	if !strings.HasPrefix(sess, SessionPrefix) {
		t.Fatalf("account session = %q", sess)
	}
	if got, ok := s.SessionUser(sess); !ok || got.ID != u.ID {
		t.Fatalf("SessionUser failed: ok=%v user=%+v", ok, got)
	}

	adm := runFlow("admin")
	tok, _ := adm["token"].(string)
	if !ValidAdminSession(tok) {
		t.Fatalf("admin token not valid: %q", tok)
	}
	RevokeAdminSession(tok)
	if ValidAdminSession(tok) {
		t.Fatal("revoked admin token still valid")
	}
}

func TestOIDCBearerAuthenticate(t *testing.T) {
	resetOIDCState()

	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer UseForTest(s)()

	u, err := s.CreateUser(UserPatch{Email: ptr("danie@c-137.me"), Name: ptr("Daniel")})
	if err != nil {
		t.Fatal(err)
	}

	idp := newMockOIDCProvider(t, u.Email, []string{"admins"})
	t.Setenv(oidcCLIIssuerEnv, idp.URL)
	t.Setenv(oidcCLIClientIDEnv, "skid-cli")
	t.Setenv(oidcAdminGroupEnv, "admins")

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set("Authorization", "Bearer oidc-access-token-123")
	res, authErr := accessProvider{}.Authenticate(req.Context(), req)
	if authErr != nil {
		t.Fatalf("Authenticate failed: %+v", authErr)
	}
	if res == nil || res.Principal != OIDCPrincipalPrefix+u.ID {
		t.Fatalf("unexpected result: %+v", res)
	}
	grant, ok, refused := s.Lookup(res.Principal)
	if !ok || refused || grant.UserID != u.ID {
		t.Fatalf("Lookup(oidc principal) = ok:%v refused:%v grant:%+v", ok, refused, grant)
	}
}

func TestOIDCClientTrackingAndDisable(t *testing.T) {
	resetOIDCState()

	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer UseForTest(s)()

	u, err := s.CreateUser(UserPatch{Email: ptr("decth14@gmail.com"), Name: ptr("dec14th")})
	if err != nil {
		t.Fatal(err)
	}

	idp := newMockOIDCProvider(t, u.Email, []string{"skid_users"})
	t.Setenv(oidcCLIIssuerEnv, idp.URL)
	t.Setenv(oidcCLIClientIDEnv, "skid-cli")

	gin.SetMode(gin.TestMode)
	r := gin.New()
	RegisterRoutes(r)

	// 1. Report machine via PUT /v1/skid/oidc/machine.
	body := `{"id":"m_win11","label":"DESKTOP-DEC14","kind":"desktop","os":"Windows 11 Pro"}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/v1/skid/oidc/machine", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer oidc-access-token-123")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "203.0.113.42")
	req.Header.Set("User-Agent", "PowerShell/7.5 Windows")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("PUT /v1/skid/oidc/machine = %d: %s", w.Code, w.Body.String())
	}

	gotUser, err := s.User(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotUser.OIDCClients) != 1 {
		t.Fatalf("expected 1 OIDCClient, got %+v", gotUser.OIDCClients)
	}
	c := gotUser.OIDCClients[0]
	if c.ID != "m_win11" || c.Label != "DESKTOP-DEC14" || c.OS != "Windows 11 Pro" || c.IP != "203.0.113.42" || c.UserAgent != "PowerShell/7.5 Windows" {
		t.Fatalf("unexpected OIDCClient: %+v", c)
	}

	// 2. Live API request updates IP and User-Agent.
	apiReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	apiReq.Header.Set("Authorization", "Bearer oidc-access-token-123")
	apiReq.Header.Set("X-Forwarded-For", "198.51.100.7")
	apiReq.Header.Set("User-Agent", "opencode/1.2.3")
	apiReq.Header.Set("X-Skid-Machine-Id", "m_win11")
	res, authErr := accessProvider{}.Authenticate(apiReq.Context(), apiReq)
	if authErr != nil || res == nil {
		t.Fatalf("Authenticate failed: res=%+v err=%+v", res, authErr)
	}
	gotUser, _ = s.User(u.ID)
	if gotUser.OIDCClients[0].IP != "198.51.100.7" || gotUser.OIDCClients[0].UserAgent != "opencode/1.2.3" {
		t.Fatalf("expected updated IP/UA, got %+v", gotUser.OIDCClients[0])
	}

	// 3. Disabling the OIDC client blocks subsequent Authenticate calls with 403.
	disabled := true
	if _, err := s.UpdateOIDCClient(u.ID, "m_win11", OIDCClientPatch{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	_, authErr = accessProvider{}.Authenticate(apiReq.Context(), apiReq)
	if authErr == nil || authErr.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disabled OIDC client, got %+v", authErr)
	}

	// 4. Deleting the OIDC client removes it.
	if err := s.DeleteOIDCClient(u.ID, "m_win11"); err != nil {
		t.Fatal(err)
	}
	gotUser, _ = s.User(u.ID)
	if len(gotUser.OIDCClients) != 0 {
		t.Fatalf("expected 0 OIDCClients after delete, got %+v", gotUser.OIDCClients)
	}
}

func TestOIDCCreateCLIKey(t *testing.T) {
	gin.SetMode(gin.TestMode)
	resetOIDCState()
	cliKeysPerIPHour = newLimiter(20, time.Hour)

	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer UseForTest(s)()

	u, err := s.CreateUser(UserPatch{Email: ptr("dec14th@gmail.com"), Name: ptr("dec14th")})
	if err != nil {
		t.Fatal(err)
	}
	idp := newMockOIDCProvider(t, u.Email, []string{"skid_users"})
	t.Setenv(oidcCLIIssuerEnv, idp.URL)
	t.Setenv(oidcCLIClientIDEnv, "skid-cli")
	t.Setenv(oidcAdminGroupEnv, "admins")

	engine := gin.New()
	RegisterRoutes(engine)

	postCLIKey := func(payload string, bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/skid/auth/oidc/cli-key", bytes.NewReader([]byte(payload)))
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		return w
	}

	// 1. Bearer-only replay without PKCE code/verifier is rejected.
	if w := postCLIKey(`{}`, "oidc-access-token-123"); w.Code != http.StatusBadRequest {
		t.Fatalf("bearer-only status = %d", w.Code)
	}

	// 2. Non-loopback redirect_uri is rejected.
	if w := postCLIKey(`{"code":"good-code","code_verifier":"v123","redirect_uri":"https://evil.example/callback"}`, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("non-loopback redirect status = %d", w.Code)
	}

	// 3. Invalid authorization code is rejected with 401.
	if w := postCLIKey(`{"code":"bad-code","code_verifier":"v123","redirect_uri":"http://127.0.0.1:43210/callback"}`, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad code status = %d", w.Code)
	}

	// 4. Clearing CLI client ID disables issuance.
	t.Setenv(oidcCLIClientIDEnv, "")
	if w := postCLIKey(`{"code":"good-code","code_verifier":"v123","redirect_uri":"http://127.0.0.1:43210/callback"}`, ""); w.Code != http.StatusForbidden {
		t.Fatalf("disabled cli client_id status = %d", w.Code)
	}
	t.Setenv(oidcCLIClientIDEnv, "skid-cli")

	// 5. Valid PKCE exchange mints a persistent revocable key with detected machine metadata atomically.
	w := postCLIKey(`{"code":"good-code","code_verifier":"v123","redirect_uri":"http://127.0.0.1:43210/callback","id":"m_dec14","label":"DESKTOP-DEC14","kind":"bogus-kind","os":"Windows 11"}`, "")
	if w.Code != http.StatusCreated {
		t.Fatalf("cli-key status = %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Secret string  `json:"secret"`
		UserID string  `json:"user_id"`
		Key    KeyView `json:"key"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(resp.Secret, KeyPrefix) || resp.UserID != u.ID {
		t.Fatalf("unexpected cli-key metadata: user_id=%q key_id=%q has_prefix=%v", resp.UserID, resp.Key.ID, strings.HasPrefix(resp.Secret, KeyPrefix))
	}
	if resp.Key.Machine == nil || resp.Key.Machine.Label != "DESKTOP-DEC14" || resp.Key.Machine.Kind != "" || resp.Key.Machine.Source != "detected" {
		t.Fatalf("unexpected machine metadata: %+v", resp.Key.Machine)
	}
	grant, ok, refused := s.Lookup(resp.Secret)
	if !ok || refused || grant.UserID != u.ID || grant.KeyID != resp.Key.ID {
		t.Fatalf("Lookup failed: user=%q key=%q ok=%v refused=%v", grant.UserID, grant.KeyID, ok, refused)
	}

	// 6. Disabling the associated OIDC client refuses both the existing key and re-issuance.
	disabled := true
	if _, err := s.UpdateOIDCClient(u.ID, "m_dec14", OIDCClientPatch{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if _, ok, refused := s.Lookup(resp.Secret); ok || !refused {
		t.Fatalf("expected disabled OIDC client's key to be refused, ok=%v refused=%v", ok, refused)
	}
	if wDisabledClient := postCLIKey(`{"code":"good-code","code_verifier":"v123","redirect_uri":"http://127.0.0.1:43210/callback","id":"m_dec14","label":"DESKTOP-DEC14","os":"Windows 11"}`, ""); wDisabledClient.Code != http.StatusForbidden {
		t.Fatalf("disabled OIDC client issuance status = %d", wDisabledClient.Code)
	}

	// 6b. Deleting the disabled OIDC client permanently revokes its associated key (never reactivates it).
	if err := s.DeleteOIDCClient(u.ID, "m_dec14"); err != nil {
		t.Fatal(err)
	}
	if _, ok, refused := s.Lookup(resp.Secret); ok || !refused {
		t.Fatalf("expected deleted OIDC client's key to stay refused, ok=%v refused=%v", ok, refused)
	}

	// 7. Re-mint on a fresh client ID, then disabling the user blocks both minting and existing key.
	w2 := postCLIKey(`{"code":"good-code","code_verifier":"v123","redirect_uri":"http://127.0.0.1:43210/callback","id":"m_dec14_new"}`, "")
	if w2.Code != http.StatusCreated {
		t.Fatalf("re-mint status = %d: %s", w2.Code, w2.Body.String())
	}
	var resp2 struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(w2.Body.Bytes(), &resp2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateUser(u.ID, UserPatch{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if wDisabled := postCLIKey(`{"code":"good-code","code_verifier":"v123","redirect_uri":"http://127.0.0.1:43210/callback","id":"m_dec14_new"}`, ""); wDisabled.Code != http.StatusForbidden {
		t.Fatalf("disabled user status = %d", wDisabled.Code)
	}
	if _, ok, refused := s.Lookup(resp2.Secret); ok || !refused {
		t.Fatalf("expected disabled user key to be refused, ok=%v refused=%v", ok, refused)
	}

	// 8. Admin without a skid-users.json entry gets 403.
	resetOIDCState()
	idpAdmin := newMockOIDCProvider(t, "unlisted-admin@c-137.me", []string{"admins"})
	t.Setenv(oidcCLIIssuerEnv, idpAdmin.URL)
	if wAdmin := postCLIKey(`{"code":"good-code","code_verifier":"v123","redirect_uri":"http://127.0.0.1:43210/callback"}`, ""); wAdmin.Code != http.StatusForbidden {
		t.Fatalf("unlisted admin status = %d", wAdmin.Code)
	}
}
