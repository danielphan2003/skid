package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestAPIKeyModelScopeAllows(t *testing.T) {
	gpt := &APIKeyModelScope{Providers: []string{"openai"}, Models: []string{"gpt-*"}, ExcludedModels: []string{"*-image-*"}}
	goOnly := &APIKeyModelScope{Providers: []string{"opencode-go"}, Models: []string{"opencode-go/*"}}
	noAnthropic := &APIKeyModelScope{ExcludedProviders: []string{"anthropic", "claude"}}
	tests := []struct {
		name                     string
		scope                    *APIKeyModelScope
		provider, ownedBy, model string
		want                     bool
	}{
		{"nil scope allows all", nil, "claude", "anthropic", "claude-opus-5-5", true},
		{"owned_by matches", gpt, "codex", "openai", "gpt-6-luna", true},
		{"provider name matches", &APIKeyModelScope{Providers: []string{"codex"}}, "codex", "", "gpt-6-luna", true},
		{"provider mismatch", gpt, "claude", "anthropic", "gpt-6-luna", false},
		{"model glob mismatch", gpt, "codex", "openai", "codex-auto-review", false},
		{"excluded model", gpt, "codex", "openai", "gpt-image-2", false},
		{"case-insensitive", gpt, "Codex", "OpenAI", "GPT-6-Luna", true},
		{"glob spans slash", goOnly, "opencode-go", "opencode-go", "opencode-go/claude-haiku-5-5", true},
		{"go copy of a subscription model", goOnly, "claude", "anthropic", "claude-haiku-5-5", false},
		{"excluded provider by owned_by", noAnthropic, "claude", "anthropic", "claude-opus-5-5", false},
		{"excluded provider leaves others", noAnthropic, "antigravity", "antigravity", "claude-opus-4-6-thinking", true},
		{"excluded provider by name when owner is unknown", noAnthropic, "claude", "", "claude-unregistered", false},
		{"empty identity never matches a provider list", gpt, "", "", "gpt-6-luna", false},
		{"keys-only scope allows all", &APIKeyModelScope{Keys: []string{"*"}}, "claude", "anthropic", "claude-opus-5-5", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.scope.Allows(tc.provider, tc.ownedBy, tc.model); got != tc.want {
				t.Fatalf("Allows(%q, %q, %q) = %v, want %v", tc.provider, tc.ownedBy, tc.model, got, tc.want)
			}
		})
	}
}

func TestModelScopeForKeyFirstMatchWins(t *testing.T) {
	cfg := &SDKConfig{APIKeyModelScopes: []APIKeyModelScope{
		{Keys: []string{"sk-skid-*-claude-*"}, Providers: []string{"anthropic"}},
		{Keys: []string{"sk-skid-*-codex-*"}, Providers: []string{"openai"}},
		{Keys: []string{"sk-skid-*"}, ExcludedProviders: []string{"anthropic"}},
	}}
	tests := []struct {
		key  string
		want int
	}{
		{"sk-skid-bridge-claude-0a1b", 0},
		{"sk-skid-bridge-codex-0a1b", 1},
		{"sk-skid-bridge-opencode-0a1b", 2},
		{"sk-SKID-bridge-claude-0a1b", -1},
		{"legacy-key", -1},
		{"", -1},
	}
	for _, tc := range tests {
		got := cfg.ModelScopeForKey(tc.key)
		if tc.want < 0 {
			if got != nil {
				t.Errorf("ModelScopeForKey(%q) = %+v, want unscoped", tc.key, got)
			}
			continue
		}
		if got != &cfg.APIKeyModelScopes[tc.want] {
			t.Errorf("ModelScopeForKey(%q) = %+v, want rule %d", tc.key, got, tc.want)
		}
	}
}

func TestModelScopesLoadFromBothLayouts(t *testing.T) {
	want := []APIKeyModelScope{{
		Keys:              []string{"sk-skid-*-opencode-*"},
		Providers:         []string{"opencode-go"},
		Models:            []string{"opencode-go/*"},
		ExcludedProviders: []string{"anthropic"},
		ExcludedModels:    []string{"opencode-go/claude-*"},
	}}
	v8 := `config-version: 8
access:
  api-keys: [sk-skid-bridge-opencode-01]
  model-scopes:
    - keys: ["sk-skid-*-opencode-*"]
      providers: [opencode-go]
      models: ["opencode-go/*"]
      excluded-providers: [anthropic]
      excluded-models: ["opencode-go/claude-*"]
`
	legacy := `api-keys: [sk-skid-bridge-opencode-01]
api-key-model-scopes:
  - keys: ["sk-skid-*-opencode-*"]
    providers: [opencode-go]
    models: ["opencode-go/*"]
    excluded-providers: [anthropic]
    excluded-models: ["opencode-go/claude-*"]
`
	for name, raw := range map[string]string{"v8": v8, "legacy": legacy} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadConfig(path)
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if !reflect.DeepEqual(cfg.APIKeyModelScopes, want) {
				t.Fatalf("APIKeyModelScopes = %+v, want %+v", cfg.APIKeyModelScopes, want)
			}
			if got := cfg.CloneForRuntime().APIKeyModelScopes; !reflect.DeepEqual(got, want) {
				t.Fatalf("cloned APIKeyModelScopes = %+v, want %+v", got, want)
			}
		})
	}
	if err := ValidateV8Config([]byte(v8)); err != nil {
		t.Fatalf("ValidateV8Config rejected access.model-scopes: %v", err)
	}
	normalized, _, err := NormalizeConfigLayout([]byte(legacy), true)
	if err != nil {
		t.Fatalf("NormalizeConfigLayout: %v", err)
	}
	if err = ValidateV8Config(normalized); err != nil {
		t.Fatalf("migrated legacy layout fails v8 validation: %v\n%s", err, normalized)
	}
	cfg, err := ParseConfigBytes(normalized)
	if err != nil {
		t.Fatalf("ParseConfigBytes(migrated): %v", err)
	}
	if !reflect.DeepEqual(cfg.APIKeyModelScopes, want) {
		t.Fatalf("migrated APIKeyModelScopes = %+v, want %+v\n%s", cfg.APIKeyModelScopes, want, normalized)
	}
}
