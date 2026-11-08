package opencodego

import (
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
)

func TestProviderKeyMatchesCompatKey(t *testing.T) {
	if got := util.OpenAICompatibleProviderKey(Name); got != ProviderKey {
		t.Fatalf("ProviderKey = %q, the compat key of %q is %q", ProviderKey, Name, got)
	}
	if !IsProvider("OpenAI-Compatible-OpenCode-Go") || IsProvider("openai-compatible-openrouter") || IsProvider(Name) {
		t.Fatal("IsProvider matches the wrong keys")
	}
}

func TestIsEntry(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"opencode-go", true},
		{" OpenCode-Go ", true},
		{"opencode-go-generic", false},
		{"openrouter", false},
	} {
		if got := IsEntry(&config.OpenAICompatibility{Name: tc.name}); got != tc.want {
			t.Errorf("IsEntry(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
	if IsEntry(nil) {
		t.Error("IsEntry(nil) = true")
	}
}

func TestEndpointURLs(t *testing.T) {
	for _, tc := range []struct {
		base, models, usage string
	}{
		{"https://opencode.ai/inference/go/openai/v1", "https://opencode.ai/inference/go/v1/models", "https://opencode.ai/zen/go/v1/usage"},
		{"https://opencode.ai/inference/go/openai/v1/", "https://opencode.ai/inference/go/v1/models", "https://opencode.ai/zen/go/v1/usage"},
		{"http://127.0.0.1:9000/inference/go/openai/v1", "http://127.0.0.1:9000/inference/go/v1/models", "http://127.0.0.1:9000/zen/go/v1/usage"},
		{"http://127.0.0.1:9000/v1", "http://127.0.0.1:9000/v1/models", "http://127.0.0.1:9000/zen/go/v1/usage"},
		{"", "", ""},
	} {
		if got := ModelsURL(tc.base); got != tc.models {
			t.Errorf("ModelsURL(%q) = %q, want %q", tc.base, got, tc.models)
		}
		if got := UsageURL(tc.base); got != tc.usage {
			t.Errorf("UsageURL(%q) = %q, want %q", tc.base, got, tc.usage)
		}
	}
}
