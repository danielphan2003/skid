package config

import (
	"net/http"
	"strings"
)

// APIKeyModelScope limits the models that a group of client requests can list
// and call. It is configured under access.model-scopes (skid; see FORK.md).
// A request belongs to the group when its client key matches Keys and one of
// its headers matches Headers; an empty selector matches every request.
//
// Keys, Headers, Models and ExcludedModels take '*' wildcards that match any run of
// characters, '/' included. Providers and ExcludedProviders match either the
// upstream provider serving a model (claude, codex, antigravity, or an
// openai-compatibility name) or the model's owned_by value (anthropic, openai,
// ...), and take the same wildcards. Model, provider and header matching ignore
// case; key matching does not.
type APIKeyModelScope struct {
	// Keys selects the client API keys this scope applies to.
	Keys []string `yaml:"keys,omitempty" json:"keys,omitempty"`
	// Headers selects requests by header: the scope applies when any named
	// header has a value matching one of its patterns.
	Headers map[string][]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	// Providers, when set, allows only models served by or owned by one of them.
	Providers []string `yaml:"providers,omitempty" json:"providers,omitempty"`
	// Models, when set, allows only model IDs matching one of the patterns.
	Models []string `yaml:"models,omitempty" json:"models,omitempty"`
	// ExcludedProviders removes models served by or owned by one of them.
	ExcludedProviders []string `yaml:"excluded-providers,omitempty" json:"excluded-providers,omitempty"`
	// ExcludedModels removes model IDs matching one of the patterns.
	ExcludedModels []string `yaml:"excluded-models,omitempty" json:"excluded-models,omitempty"`

	// also lists further scopes a model must pass too: a skid user's ceiling
	// and their key's own scope (internal/skidusers).
	also []*APIKeyModelScope
}

// And returns a new scope that allows a model only when s and every non-nil
// other scope allow it. A nil s allows every model. s is not changed.
func (s *APIKeyModelScope) And(others ...*APIKeyModelScope) *APIKeyModelScope {
	out := &APIKeyModelScope{}
	if s != nil {
		*out = *s
		out.also = append([]*APIKeyModelScope(nil), s.also...)
	}
	for _, o := range others {
		if o != nil {
			out.also = append(out.also, o)
		}
	}
	return out
}

// Also returns the further scopes a model must pass (see And).
func (s *APIKeyModelScope) Also() []*APIKeyModelScope {
	if s == nil {
		return nil
	}
	return s.also
}

// ModelScopeForKey returns the first scope that applies to a request made with
// key, judged by the key alone, or nil when the key may use every model.
func (c *SDKConfig) ModelScopeForKey(key string) *APIKeyModelScope {
	return c.ModelScopeFor(key, nil)
}

// ModelScopeFor returns the first scope that applies to a request made with
// key and header, or nil when the request may use every model.
func (c *SDKConfig) ModelScopeFor(key string, header http.Header) *APIKeyModelScope {
	if c == nil {
		return nil
	}
	for i := range c.APIKeyModelScopes {
		if c.APIKeyModelScopes[i].appliesTo(key, header) {
			return &c.APIKeyModelScopes[i]
		}
	}
	return nil
}

func (s *APIKeyModelScope) appliesTo(key string, header http.Header) bool {
	if len(s.Keys) > 0 && (key == "" || !matchAnyScopePattern(s.Keys, false, key)) {
		return false
	}
	if len(s.Headers) == 0 {
		return true
	}
	for name, patterns := range s.Headers {
		if matchAnyScopePattern(patterns, true, lowerAll(header.Values(strings.TrimSpace(name)))...) {
			return true
		}
	}
	return false
}

func lowerAll(values []string) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = strings.ToLower(v)
	}
	return out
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
	if matchAnyScopePattern(s.ExcludedProviders, true, provider, ownedBy) || matchAnyScopePattern(s.ExcludedModels, true, model) {
		return false
	}
	for _, o := range s.also {
		if !o.Allows(provider, ownedBy, model) {
			return false
		}
	}
	return true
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
