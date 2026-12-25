package vercel

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestDeviceFlowAndProxyRefresh(t *testing.T) {
	gin.SetMode(gin.TestMode)
	authDir := t.TempDir()

	var tokenCalls atomic.Int32
	var gatewayCalls atomic.Int32
	var lastAuth atomic.Value
	var lastTeam atomic.Value
	var lastTeamQuery atomic.Value
	var lastPath atomic.Value

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/device":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":               "dev_123",
				"user_code":                 "ABCD-EFGH",
				"verification_uri":          "https://vercel.com/oauth/device",
				"verification_uri_complete": "https://vercel.com/oauth/device?user_code=ABCD-EFGH",
				"expires_in":                60,
				"interval":                  1,
			})
		case "/token":
			_ = r.ParseForm()
			n := tokenCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			switch r.Form.Get("grant_type") {
			case "urn:ietf:params:oauth:grant-type:device_code":
				if n == 1 {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "vca_initial",
					"refresh_token": "vcr_initial",
					"token_type":    "Bearer",
					"scope":         "openid offline_access",
					"expires_in":    3600,
				})
			case "refresh_token":
				if r.Form.Get("refresh_token") != "vcr_initial" {
					t.Errorf("unexpected refresh_token %q", r.Form.Get("refresh_token"))
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "vca_refreshed",
					"refresh_token": "vcr_rotated",
					"token_type":    "Bearer",
					"expires_in":    3600,
				})
			default:
				t.Errorf("unexpected grant_type %q", r.Form.Get("grant_type"))
			}
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]string{"sub": "acct_1"})
		case "/teams":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"teams": []map[string]string{{"id": "team_1", "slug": "daniel-team"}},
			})
		case "/coding-agent/v1/models":
			lastPath.Store(r.URL.Path)
			lastAuth.Store(r.Header.Get("Authorization"))
			lastTeam.Store(r.Header.Get("X-Vercel-Ai-Gateway-Team"))
			lastTeamQuery.Store(r.URL.Query().Get("teamId"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"deepseek/deepseek-v4.1-flash-1214"}]}`))
		case "/v4/ai/language-model":
			c := gatewayCalls.Add(1)
			lastPath.Store(r.URL.Path)
			lastAuth.Store(r.Header.Get("Authorization"))
			lastTeam.Store(r.Header.Get("X-Vercel-Ai-Gateway-Team"))
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), `"prompt"`) {
				t.Errorf("missing prompt body on call %d: %s", c, body)
			}
			if c == 1 {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"message":"expired"}}`))
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: ok\n\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	sv := NewService(func() string { return authDir })
	sv.Endpoints = Endpoints{
		Issuer:        "https://vercel.com",
		ClientID:      "cl_test",
		GatewayURL:    upstream.URL,
		DeviceAuthURL: upstream.URL + "/device",
		TokenURL:      upstream.URL + "/token",
		TeamsURL:      upstream.URL + "/teams",
		UserInfoURL:   upstream.URL + "/userinfo",
	}

	engine := gin.New()
	authMW := func(c *gin.Context) {
		if c.GetHeader("Authorization") != "Bearer sk-client" {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	}
	sv.RegisterRoutes(engine, authMW)
	sv.RegisterAdminRoutes(engine.Group("/v8/management"))
	proxySrv := httptest.NewServer(engine)
	defer proxySrv.Close()
	hc := proxySrv.Client()
	do := func(method, path string, body io.Reader, headers map[string]string) (int, string) {
		t.Helper()
		req, errReq := http.NewRequest(method, proxySrv.URL+path, body)
		if errReq != nil {
			t.Fatal(errReq)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, errDo := hc.Do(req)
		if errDo != nil {
			t.Fatal(errDo)
		}
		defer resp.Body.Close()
		b, errRead := io.ReadAll(resp.Body)
		if errRead != nil {
			t.Fatal(errRead)
		}
		return resp.StatusCode, string(b)
	}

	// Unauthenticated client call is rejected.
	if code, _ := do(http.MethodGet, "/coding-agent/v1/models", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("unauth models status = %d, want 401", code)
	}

	// Unconfigured returns 503.
	if code, _ := do(http.MethodGet, "/coding-agent/v1/models", nil, map[string]string{"Authorization": "Bearer sk-client"}); code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured models status = %d, want 503", code)
	}

	// Start device login.
	if code, body := do(http.MethodPost, "/v8/management/skid/vercel/login", nil, nil); code != http.StatusOK || !strings.Contains(body, "ABCD-EFGH") {
		t.Fatalf("start login status=%d body=%s", code, body)
	}

	// Wait for background polling to finish.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		st, login := sv.Store.Status()
		if st.Configured && login != nil && login.Status == "ok" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	st, _ := sv.Store.Status()
	if !st.Configured || st.AuthMode != "oauth" || st.TeamID != "team_1" || st.AccountID != "acct_1" {
		t.Fatalf("unexpected credential status: %+v", st)
	}
	// Verify file permissions are 0600 and status never leaks tokens.
	info, err := os.Stat(filepath.Join(authDir, CredentialFileName))
	if err != nil {
		t.Fatalf("stat vercel.json: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("vercel.json mode = %o, want 0600", mode)
	}
	_, statusBody := do(http.MethodGet, "/v8/management/skid/vercel/status", nil, nil)
	if strings.Contains(statusBody, "vca_") || strings.Contains(statusBody, "vcr_") {
		t.Fatalf("status leaked secret token: %s", statusBody)
	}

	// Proxy GET /coding-agent/v1/models swaps client key for Vercel token + team header/query.
	code, body := do(http.MethodGet, "/coding-agent/v1/models?teamId=spoofed", nil, map[string]string{
		"Authorization":            "Bearer sk-client",
		"X-Vercel-Ai-Gateway-Team": "spoofed",
	})
	if code != http.StatusOK || !strings.Contains(body, "deepseek-v4.1-flash-1214") {
		t.Fatalf("models proxy status=%d body=%s", code, body)
	}
	if lastAuth.Load() != "Bearer vca_initial" || lastTeam.Load() != "team_1" || lastTeamQuery.Load() != "team_1" {
		t.Fatalf("upstream auth=%v teamHeader=%v teamQuery=%v", lastAuth.Load(), lastTeam.Load(), lastTeamQuery.Load())
	}

	// Proxy POST /v4/ai/language-model retries once after 401 by refreshing token.
	code, body = do(http.MethodPost, "/v4/ai/language-model", bytes.NewBufferString(`{"prompt":[]}`), map[string]string{
		"Authorization": "Bearer sk-client",
		"Content-Type":  "application/json",
	})
	if code != http.StatusOK || body != "data: ok\n\n" {
		t.Fatalf("language-model proxy status=%d body=%q", code, body)
	}
	if lastAuth.Load() != "Bearer vca_refreshed" {
		t.Fatalf("expected refreshed bearer token, got %v", lastAuth.Load())
	}
	cred, err := sv.Store.Load()
	if err != nil || cred == nil || cred.RefreshToken != "vcr_rotated" {
		t.Fatalf("expected rotated refresh token persisted, got %+v err=%v", cred, err)
	}
}
