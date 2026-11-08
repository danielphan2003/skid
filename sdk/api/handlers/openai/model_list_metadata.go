package openai

// skid (see FORK.md): the OpenAI-format model list carries what a client needs
// to present a model it does not know: its name, context and output limits,
// and the reasoning efforts configured for it. Clients that read only id and
// owned_by ignore the extra fields.

import (
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

// listedModelFields are copied from the registry's OpenAI-format entry.
var listedModelFields = []string{"display_name", "context_length", "max_completion_tokens"}

func addListedModelMetadata(listed, model map[string]any) {
	for _, field := range listedModelFields {
		if value, ok := model[field]; ok {
			listed[field] = value
		}
	}
	id, _ := model["id"].(string)
	if efforts := configuredReasoningEfforts(id); len(efforts) > 0 {
		listed["reasoning_efforts"] = efforts
	}
}

// configuredReasoningEfforts returns the effort levels set explicitly for the
// model in the config. Defaults are left out: they say nothing about the model.
func configuredReasoningEfforts(id string) []string {
	if strings.TrimSpace(id) == "" {
		return nil
	}
	info := registry.LookupModelInfo(id)
	if info == nil || !info.ExplicitThinking || info.Thinking == nil {
		return nil
	}
	var efforts []string
	for _, level := range info.Thinking.Levels {
		if level = strings.TrimSpace(level); level != "" {
			efforts = append(efforts, level)
		}
	}
	return efforts
}
