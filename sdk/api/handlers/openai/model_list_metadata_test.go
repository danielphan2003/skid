package openai

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

// skid: /v1/models carries each model's name, limits and configured
// reasoning efforts; defaults are not presented as configured efforts.
func TestOpenAIModelsListCarriesMetadata(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const client = "model-list-metadata-test"
	registry.GetGlobalRegistry().RegisterClient(client, "openai-compatibility", []*registry.ModelInfo{
		{
			ID: "refuseless/glm-5.3-abliterated", Object: "model", OwnedBy: "refuseless", Type: "openai-compatibility",
			DisplayName: "GLM 5.3 Abliterated", ContextLength: 1048576, MaxCompletionTokens: 131072,
			ExplicitThinking: true, Thinking: &registry.ThinkingSupport{Levels: []string{"low", "high", "max"}},
		},
		{
			ID: "refuseless/plain-model", Object: "model", OwnedBy: "refuseless", Type: "openai-compatibility",
			Thinking: &registry.ThinkingSupport{Levels: []string{"low", "medium", "high"}},
		},
	})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(client) })

	h := NewOpenAIAPIHandler(handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, nil))
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	h.OpenAIModels(c)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	byID := map[string]map[string]any{}
	for _, m := range body.Data {
		byID[m["id"].(string)] = m
	}
	glm := byID["refuseless/glm-5.3-abliterated"]
	if glm == nil || glm["display_name"] != "GLM 5.3 Abliterated" || glm["context_length"] != float64(1048576) ||
		glm["max_completion_tokens"] != float64(131072) || glm["owned_by"] != "refuseless" {
		t.Fatalf("glm entry = %v", glm)
	}
	efforts, _ := glm["reasoning_efforts"].([]any)
	if len(efforts) != 3 || efforts[0] != "low" || efforts[2] != "max" {
		t.Fatalf("glm reasoning_efforts = %v", glm["reasoning_efforts"])
	}
	plain := byID["refuseless/plain-model"]
	if plain == nil {
		t.Fatal("plain model missing")
	}
	if _, ok := plain["reasoning_efforts"]; ok {
		t.Fatalf("default levels listed as configured efforts: %v", plain)
	}
}
