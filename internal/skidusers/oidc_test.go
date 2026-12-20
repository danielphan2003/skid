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
