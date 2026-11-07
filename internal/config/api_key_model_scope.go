package config

import "strings"

// APIKeyModelScope limits the models that a group of client API keys can list
// and call. It is configured under access.model-scopes (skid; see FORK.md).
//
// Keys, Models and ExcludedModels take '*' wildcards that match any run of
// characters, '/' included. Providers and ExcludedProviders match either the
// upstream provider serving a model (claude, codex, antigravity, or an
// openai-compatibility name) or the model's owned_by value (anthropic, openai,
// ...), and take the same wildcards. Model and provider matching ignores case;
// key matching does not.
type APIKeyModelScope struct {
	// Keys selects the client API keys this scope applies to.
	Keys []string `yaml:"keys" json:"keys"`
	// Providers, when set, allows only models served by or owned by one of them.
	Providers []string `yaml:"providers,omitempty" json:"providers,omitempty"`
	// Models, when set, allows only model IDs matching one of the patterns.
	Models []string `yaml:"models,omitempty" json:"models,omitempty"`
	// ExcludedProviders removes models served by or owned by one of them.
	ExcludedProviders []string `yaml:"excluded-providers,omitempty" json:"excluded-providers,omitempty"`
	// ExcludedModels removes model IDs matching one of the patterns.
	ExcludedModels []string `yaml:"excluded-models,omitempty" json:"excluded-models,omitempty"`
}

// ModelScopeForKey returns the first scope whose Keys match key, or nil when
// the key is unscoped and may use every model.
func (c *SDKConfig) ModelScopeForKey(key string) *APIKeyModelScope {
	if c == nil || key == "" {
		return nil
	}
	for i := range c.APIKeyModelScopes {
		for _, pattern := range c.APIKeyModelScopes[i].Keys {
			if pattern = strings.TrimSpace(pattern); pattern != "" && matchScopePattern(pattern, key) {
				return &c.APIKeyModelScopes[i]
			}
		}
	}
	return nil
}

// Allows reports whether the scope permits model as served by provider, whose
// registration reports ownedBy. Empty provider or ownedBy values match nothing.
func (s *APIKeyModelScope) Allows(provider, ownedBy, model string) bool {
	if s == nil {
		return true
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	ownedBy = strings.ToLower(strings.TrimSpace(ownedBy))
	model = strings.ToLower(strings.TrimSpace(model))
	if len(s.Providers) > 0 && !matchAnyScopePattern(s.Providers, true, provider, ownedBy) {
		return false
	}
	if len(s.Models) > 0 && !matchAnyScopePattern(s.Models, true, model) {
		return false
	}
	return !matchAnyScopePattern(s.ExcludedProviders, true, provider, ownedBy) &&
		!matchAnyScopePattern(s.ExcludedModels, true, model)
}

func matchAnyScopePattern(patterns []string, foldCase bool, values ...string) bool {
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		if foldCase {
			pattern = strings.ToLower(pattern)
		}
		if pattern == "" {
			continue
		}
		for _, value := range values {
			if value != "" && matchScopePattern(pattern, value) {
				return true
			}
		}
	}
	return false
}

// matchScopePattern matches value against pattern, where '*' matches any run
// of characters.
func matchScopePattern(pattern, value string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == value
	}
	if !strings.HasPrefix(value, parts[0]) {
		return false
	}
	value = value[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, part := range parts[1 : len(parts)-1] {
		idx := strings.Index(value, part)
		if idx < 0 {
			return false
		}
		value = value[idx+len(part):]
	}
	return strings.HasSuffix(value, last)
}
