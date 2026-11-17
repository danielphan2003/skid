package management

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/opencodego"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const testGoKey = "sk-go-test-key-never-listed"

// goTestHandler registers two Go keys (one disabled), a key of another
// openai-compatibility entry, and the router T3 Code's usage source calls.
func goTestHandler(t *testing.T, baseURL ...string) (*gin.Engine, *coreauth.Manager) {
	t.Helper()
	t.Setenv("MANAGEMENT_PASSWORD", "")
	base := "https://opencode.ai/inference/go/openai/v1"
	if len(baseURL) > 0 {
		base = baseURL[0]
	}
	manager := coreauth.NewManager(nil, nil, nil)
	registerAuthForLookupTest(t, manager, &coreauth.Auth{
		ID:       "openai-compatibility:opencode-go:aaaaaaaaaaaa",
		Provider: opencodego.ProviderKey,
		Label:    "opencode-go",
		Status:   coreauth.StatusActive,
		Attributes: map[string]string{
			"api_key":      testGoKey,
			"base_url":     base,
			"compat_name":  "opencode-go",
			"provider_key": opencodego.ProviderKey,
			"source":       "config:opencode-go[aaaaaaaaaaaa]",
		},
	})
	registerAuthForLookupTest(t, manager, &coreauth.Auth{
		ID:       "openai-compatibility:opencode-go:bbbbbbbbbbbb",
		Provider: opencodego.ProviderKey,
		Label:    "opencode-go",
		Status:   coreauth.StatusDisabled,
		Disabled: true,
		Attributes: map[string]string{
			"api_key": "sk-go-disabled-key",
		},
	})
	registerAuthForLookupTest(t, manager, &coreauth.Auth{
		ID:       "openai-compatibility:refuseless:cccccccccccc",
		Provider: "openai-compatible-refuseless",
		Label:    "refuseless",
		Status:   coreauth.StatusActive,
		Attributes: map[string]string{
			"api_key": "sk-refuseless-key",
		},
	})
	h := &Handler{cfg: &config.Config{}, authManager: manager, tokenStore: &memoryAuthStore{}}
	router := gin.New()
	router.GET("/v0/management/auth-files", h.ListAuthFiles)
	router.GET("/v8/management/credentials", func(c *gin.Context) {
		c.Set(ConfigV8ContextKey, true)
		h.ListAuthFiles(c)
	})
	router.POST("/v0/management/api-call", h.APICall)
	return router, manager
}

func listFiles(t *testing.T, router *gin.Engine, path string) (string, []map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, body %s", path, rec.Code, rec.Body.String())
	}
	var payload struct {
		Files []map[string]any `json:"files"`
	}
	if errDecode := json.Unmarshal(rec.Body.Bytes(), &payload); errDecode != nil {
		t.Fatalf("decode %s: %v", path, errDecode)
	}
	return rec.Body.String(), payload.Files
}

func TestLegacyAuthFilesListsOpenCodeGoKeys(t *testing.T) {
	router, _ := goTestHandler(t)
	body, files := listFiles(t, router, "/v0/management/auth-files")

	if len(files) != 2 {
		t.Fatalf("files = %d, want the two Go keys only: %s", len(files), body)
	}
	byID := map[string]map[string]any{}
	for _, file := range files {
		if file["provider"] != OpenCodeGoAuthFileProvider || file["type"] != OpenCodeGoAuthFileProvider {
			t.Fatalf("provider/type = %v/%v, want opencode-go", file["provider"], file["type"])
		}
		if index, _ := file["auth_index"].(string); index == "" {
			t.Fatalf("entry without auth_index: %v", file)
		}
		byID[file["id"].(string)] = file
	}
	if got := byID["openai-compatibility:opencode-go:aaaaaaaaaaaa"]["disabled"]; got != false {
		t.Fatalf("active key disabled = %v", got)
	}
	if got := byID["openai-compatibility:opencode-go:bbbbbbbbbbbb"]["disabled"]; got != true {
		t.Fatalf("disabled key disabled = %v", got)
	}
	for _, secret := range []string{testGoKey, "sk-go-disabled-key", "sk-refuseless-key"} {
		if strings.Contains(body, secret) {
			t.Fatalf("auth-files leaked a key: %s", body)
		}
	}
}

func TestLegacyAuthFilesOpenCodeGoHonorsFilters(t *testing.T) {
	router, manager := goTestHandler(t)
	auth, _ := manager.GetByID("openai-compatibility:opencode-go:aaaaaaaaaaaa")
	index := auth.EnsureIndex()

	_, files := listFiles(t, router, "/v0/management/auth-files?auth_index="+index)
	if len(files) != 1 || files[0]["auth_index"] != index {
		t.Fatalf("auth_index filter returned %v", files)
	}
	_, files = listFiles(t, router, "/v0/management/auth-files?name=nothing-by-this-name")
	if len(files) != 0 {
		t.Fatalf("name filter returned %v", files)
	}
}

// The panel reads Go keys from the openai-compatibility config; the v8 list
// it uses must not list them a second time.
func TestV8CredentialsLeaveOutOpenCodeGoKeys(t *testing.T) {
	router, _ := goTestHandler(t)
	body, files := listFiles(t, router, "/v8/management/credentials")
	if len(files) != 0 {
		t.Fatalf("v8 credentials listed API-key entries: %s", body)
	}
}

// T3 Code's flow: list the hub's accounts, then read each Go key's usage
// through api-call with $TOKEN$.
func TestOpenCodeGoUsageThroughAPICall(t *testing.T) {
	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"usage":{"rolling":{"percent":2},"weekly":{"percent":48},"monthly":{"percent":45}}}`))
	}))
	defer upstream.Close()

	router, _ := goTestHandler(t, upstream.URL+"/inference/go/openai/v1")
	_, files := listFiles(t, router, "/v0/management/auth-files")
	var index string
	for _, file := range files {
		if file["provider"] == OpenCodeGoAuthFileProvider && file["disabled"] == false {
			index = file["auth_index"].(string)
		}
	}
	if index == "" {
		t.Fatal("no enabled Go account listed")
	}

	body := `{"auth_index":"` + index + `","method":"GET","url":"` + upstream.URL + `/zen/go/v1/usage","header":{"Authorization":"Bearer $TOKEN$"}}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v0/management/api-call", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("api-call = %d, body %s", rec.Code, rec.Body.String())
	}
	if gotAuth != "Bearer "+testGoKey {
		t.Fatalf("upstream Authorization = %q, want the Go key", gotAuth)
	}
	var response apiCallResponse
	if errDecode := json.Unmarshal(rec.Body.Bytes(), &response); errDecode != nil {
		t.Fatalf("decode api-call: %v", errDecode)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(response.Body, `"weekly"`) {
		t.Fatalf("api-call response = %+v", response)
	}
}
