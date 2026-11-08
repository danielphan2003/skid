package cliproxy

import (
	"slices"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

// skid: a compat model's display name, limits and configured reasoning
// efforts reach the registry, so the OpenAI-format model list can carry them.
func TestOpenAICompatModelsCarryListingMetadata(t *testing.T) {
	models := buildOpenAICompatibilityConfigModels(&config.OpenAICompatibility{
		Name: "refuseless",
		Models: []config.OpenAICompatibilityModel{
			{
				Name: "glm-5.3-abliterated", DisplayName: "GLM 5.3 Abliterated",
				MaxContextLength: 1048576, MaxCompletionTokens: 131072,
				Thinking: &registry.ThinkingSupport{Levels: []string{"low", "high", "max"}},
			},
			{Name: "plain-model"},
		},
	})
	if len(models) != 2 {
		t.Fatalf("built %d models, want 2", len(models))
	}
	glm := models[0]
	if glm.DisplayName != "GLM 5.3 Abliterated" || glm.ContextLength != 1048576 || glm.MaxCompletionTokens != 131072 {
		t.Fatalf("glm = %+v", glm)
	}
	if !glm.ExplicitThinking || glm.Thinking == nil || !slices.Equal(glm.Thinking.Levels, []string{"low", "high", "max"}) {
		t.Fatalf("glm thinking = %+v (explicit %v)", glm.Thinking, glm.ExplicitThinking)
	}
	if plain := models[1]; plain.ExplicitThinking || plain.MaxCompletionTokens != 0 {
		t.Fatalf("plain = %+v", plain)
	}
}
