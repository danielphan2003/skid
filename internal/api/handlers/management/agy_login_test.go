package management

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/agy"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/agy/agyfake"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// TestAgyFakeHelper is not a test: the agy fake re-executes the test binary
// into it.
func TestAgyFakeHelper(t *testing.T) {
	if os.Getenv("SKID_AGY_FAKE") != "1" {
		t.Skip("helper process")
	}
	args := os.Args[1:]
	for i, a := range args {
		if a == "--" {
			args = args[i+1:]
			break
		}
	}
	agyfake.Main(args)
	os.Exit(0)
}

func TestRequestAgyLoginSavesAnAgyRecordFromAPastedURL(t *testing.T) {
	gin.SetMode(gin.TestMode)
	useAgyBackend(t)
	root := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "agy-bin")
	body := fmt.Sprintf("#!/bin/sh\nSKID_AGY_FAKE=1 exec %q -test.run=^TestAgyFakeHelper$ -- \"$@\"\n", exe)
	if err = os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SKID_AGY_HOME", filepath.Join(root, "agy"))
	t.Setenv("SKID_AGY_PATH", script)
	t.Cleanup(agy.CloseDefault)
	authDir := filepath.Join(root, "auths")
	if err = os.MkdirAll(authDir, 0o700); err != nil {
		t.Fatal(err)
	}

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir, Port: 8317}, nil)
	router := gin.New()
	router.POST("/v8/management/oauth/auth-url", h.StartOAuthV8)
	router.POST("/v8/management/oauth/callback", h.PostOAuthCallbackV8)
	router.GET("/status", h.GetAuthStatus)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v8/management/oauth/auth-url", strings.NewReader(`{"provider":"antigravity"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("start status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var start struct{ URL, State string }
	_ = json.Unmarshal(rec.Body.Bytes(), &start)
	t.Cleanup(func() { CancelOAuthSession(start.State) })
	if start.State != "fakestate123" || !strings.HasPrefix(start.URL, "https://accounts.google.com/") {
		t.Fatalf("want agy's link and state, got %+v", start)
	}

	// The user pastes the page Google's redirect lands on.
	paste := `{"provider":"antigravity","redirect_url":"https://antigravity.google/oauth-callback?state=fakestate123&code=goodcode"}`
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v8/management/oauth/callback", strings.NewReader(paste)))
	if rec.Code != http.StatusOK {
		t.Fatalf("callback status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if status := waitForOAuthStatus(t, router, start.State); status.Status != "ok" {
		t.Fatalf("status = %#v, want ok", status)
	}

	raw, err := os.ReadFile(filepath.Join(authDir, "antigravity-agy-fake@example.com.json"))
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	_ = json.Unmarshal(raw, &record)
	if record["type"] != "antigravity" || record["agy_account"] == "" || record["email"] != "fake@example.com" {
		t.Fatalf("unexpected record %s", raw)
	}
	for _, key := range []string{"access_token", "refresh_token", "project_id"} {
		if _, ok := record[key]; ok {
			t.Fatalf("the record must hold no %s: %s", key, raw)
		}
	}
}
