package management

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// The v8 contract mirrors the YAML tree, so access.model-scopes is managed at
// /v8/management/config/access/model-scopes without a dedicated handler.
func TestConfigV8ManagesAPIKeyModelScopes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("config-version: 8\naccess:\n  api-keys: [sk-skid-bridge-codex-01]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{cfg: cfg, configFilePath: path}
	reloads := make(chan *config.Config, 1)
	h.SetConfigReloadHook(func(_ context.Context, next *config.Config) { reloads <- next })
	router := gin.New()
	router.Handle(http.MethodGet, "/v8/management/config/*path", h.ConfigV8)
	router.Handle(http.MethodPut, "/v8/management/config/*path", h.ConfigV8)
	router.Handle(http.MethodDelete, "/v8/management/config/*path", h.ConfigV8)
	const route = "/v8/management/config/access/model-scopes"

	body := `[{"headers":{"user-agent":["claude-cli/*"]},"providers":["anthropic"]},{"keys":["sk-skid-*-codex-*"],"providers":["openai"],"models":["gpt-*"]},{"excluded-providers":["anthropic"]}]`
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPut, route, strings.NewReader(body)))
	if response.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", response.Code, response.Body.String())
	}
	select {
	case next := <-reloads:
		if scope := next.ModelScopeForKey("sk-skid-bridge-codex-01"); scope == nil || len(scope.Models) != 1 || scope.Models[0] != "gpt-*" {
			t.Fatalf("reloaded scope for codex key = %+v", scope)
		}
		if scope := next.ModelScopeForKey("sk-skid-bridge-pi-01"); scope == nil || len(scope.ExcludedProviders) != 1 {
			t.Fatalf("reloaded catch-all scope = %+v", scope)
		}
		claudeCode := http.Header{"User-Agent": {"claude-cli/2.1.318 (external, sdk-cli)"}}
		if scope := next.ModelScopeFor("sk-skid-bridge-pi-01", claudeCode); scope == nil || len(scope.Providers) != 1 || scope.Providers[0] != "anthropic" {
			t.Fatalf("reloaded header scope for Claude Code = %+v", scope)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("missing config reload")
	}

	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = config.ValidateV8Config(saved); err != nil {
		t.Fatalf("saved config fails v8 validation: %v\n%s", err, saved)
	}
	if !strings.Contains(string(saved), "model-scopes:") || strings.Contains(string(saved), "api-key-model-scopes") {
		t.Fatalf("scopes not saved under access.model-scopes:\n%s", saved)
	}

	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, route, nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", response.Code, response.Body.String())
	}
	if got := mustCompactJSON(t, response.Body.String()); got != mustCompactJSON(t, body) {
		t.Fatalf("GET body = %s, want %s", got, body)
	}

	invalid := `[{"keys":["sk-skid-*"],"unknown-field":true}]`
	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPut, route, strings.NewReader(invalid)))
	if response.Code == http.StatusOK {
		t.Fatalf("PUT with an unknown scope field was accepted: %s", response.Body.String())
	}

	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodDelete, route, nil))
	if response.Code != http.StatusOK {
		t.Fatalf("DELETE status=%d body=%s", response.Code, response.Body.String())
	}
	select {
	case next := <-reloads:
		if len(next.APIKeyModelScopes) != 0 {
			t.Fatalf("scopes after DELETE = %+v, want none", next.APIKeyModelScopes)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("missing config reload after DELETE")
	}
}

func mustCompactJSON(t *testing.T, raw string) string {
	t.Helper()
	var value any
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(value)
	return string(out)
}
