package gemini

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
)

func registerGeminiTestModels(t *testing.T, clientID string, ids ...string) {
	t.Helper()
	models := make([]*registry.ModelInfo, 0, len(ids))
	for _, id := range ids {
		models = append(models, &registry.ModelInfo{ID: id, Name: id, DisplayName: id})
	}
	registryRef := registry.GetGlobalRegistry()
	registryRef.RegisterClient(clientID, "gemini", models)
	t.Cleanup(func() {
		registryRef.UnregisterClient(clientID)
	})
}

func requestGeminiModelNames(t *testing.T, userAgent string) []string {
	t.Helper()
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	req := httptest.NewRequest(http.MethodGet, "/v1beta/models?pageSize=1000", nil)
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	ctx.Request = req

	NewGeminiAPIHandler(&handlers.BaseAPIHandler{}).GeminiModels(ctx)

	var response struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if errUnmarshal := json.Unmarshal(recorder.Body.Bytes(), &response); errUnmarshal != nil {
		t.Fatalf("decode response: %v", errUnmarshal)
	}
	names := make([]string, 0, len(response.Models))
	for _, model := range response.Models {
		names = append(names, model.Name)
	}
	return names
}

func TestGeminiModelsFiltersBareEffortFamiliesForAgyUserAgents(t *testing.T) {
	registerGeminiTestModels(t, "agy-model-filter-test",
		"gemini-helium",
		"gemini-helium-low",
		"gemini-helium-medium",
		"gemini-helium-high",
		"gemini-helium-xhigh",
		"gemini-helium-tiered",
		"gemini-helium-tiered-high",
		"gemini-helium-tiered-xhigh",
		"gemini-3.8-flash",
		"gemini-3.8-flash-tiered",
		"claude-sonnet-5-5",
		"claude-sonnet-5-5-high",
	)

	for _, ua := range []string{
		"antigravity/cli/1.6.4 (aidev_client; auth_method=gateway)",
		"agy_acp/1.5.14",
	} {
		t.Run(ua, func(t *testing.T) {
			names := requestGeminiModelNames(t, ua)
			for _, hidden := range []string{"models/gemini-helium", "models/gemini-helium-tiered"} {
				if slices.Contains(names, hidden) {
					t.Errorf("expected %s to be hidden for User-Agent %q", hidden, ua)
				}
			}
			for _, kept := range []string{
				"models/gemini-helium-low",
				"models/gemini-helium-medium",
				"models/gemini-helium-high",
				"models/gemini-helium-xhigh",
				"models/gemini-helium-tiered-high",
				"models/gemini-helium-tiered-xhigh",
				"models/gemini-3.8-flash",
				"models/gemini-3.8-flash-tiered",
				"models/claude-sonnet-5-5",
				"models/claude-sonnet-5-5-high",
			} {
				if !slices.Contains(names, kept) {
					t.Errorf("expected %s to be kept for User-Agent %q", kept, ua)
				}
			}
		})
	}

	t.Run("non-agy user agent keeps bare IDs", func(t *testing.T) {
		names := requestGeminiModelNames(t, "curl/8.0")
		for _, kept := range []string{"models/gemini-helium", "models/gemini-helium-tiered", "models/gemini-helium-high"} {
			if !slices.Contains(names, kept) {
				t.Errorf("expected %s to be kept for non-agy User-Agent", kept)
			}
		}
	})
}

func TestFilterAgyBareEffortModelsRespectsAllowedCallback(t *testing.T) {
	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx.Request = httptest.NewRequest(http.MethodGet, "/v1beta/models", nil)
	ctx.Request.Header.Set("User-Agent", "antigravity/cli/1.6.4")

	models := []map[string]any{
		{"name": "models/gemini-helium"},
		{"name": "models/gemini-helium-high"},
	}
	filtered := filterAgyBareEffortModels(ctx, models, func(_ *gin.Context, id string) bool {
		return id == "gemini-helium"
	})
	if len(filtered) != 2 {
		t.Fatalf("expected bare model to remain when suffixed siblings are disallowed, got %v", filtered)
	}
}
