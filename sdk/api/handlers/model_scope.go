package handlers

// Per-client-key model scopes (skid; see FORK.md). A scoped key sees only
// in-scope models in every model listing and can route a request only to
// providers its scope allows.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	claudemodels "github.com/router-for-me/CLIProxyAPI/v8/internal/client/claude/models"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// requestModelScope returns the model scope of the client key that
// authenticated ctx, or nil when the key is unscoped.
func (h *BaseAPIHandler) requestModelScope(ctx context.Context) *internalconfig.APIKeyModelScope {
	cfg := h.CurrentConfig()
	if cfg == nil || len(cfg.APIKeyModelScopes) == 0 {
		return nil
	}
	return cfg.ModelScopeForKey(coreusage.APIKeyFromContext(ctx))
}

// scopeAllowsProvider reports whether model may be served by provider. owned_by
// is taken only from the provider's own registration of the model, looked up
// the way provider resolution does: exact ID first, then lowercase.
func scopeAllowsProvider(scope *internalconfig.APIKeyModelScope, model, provider string) bool {
	ownedBy := ""
	reg := registry.GetGlobalRegistry()
	for _, id := range []string{model, strings.ToLower(model)} {
		if slices.Contains(reg.GetModelProviders(id), provider) {
			if info := reg.GetModelInfo(id, provider); info != nil {
				ownedBy = info.OwnedBy
			}
			break
		}
	}
	return scope.Allows(provider, ownedBy, model)
}

// scopeAllowsModel reports whether any provider serving model is in scope.
// listedOwnedBy is used for catalog entries the registry does not know.
func scopeAllowsModel(scope *internalconfig.APIKeyModelScope, model, listedOwnedBy string) bool {
	model = thinking.ParseSuffix(claudemodels.ResolveClaudeModelIDPrefix(model)).ModelName
	providers := registry.GetGlobalRegistry().GetModelProviders(model)
	if len(providers) == 0 {
		providers = registry.GetGlobalRegistry().GetModelProviders(strings.ToLower(model))
	}
	if len(providers) == 0 {
		return scope.Allows("", listedOwnedBy, model)
	}
	for _, provider := range providers {
		if scopeAllowsProvider(scope, model, provider) {
			return true
		}
	}
	return false
}

// scopeExecutionProviders keeps the providers the request's client key may use
// for model and refuses the request when none remain.
func (h *BaseAPIHandler) scopeExecutionProviders(ctx context.Context, providers []string, model string) ([]string, *interfaces.ErrorMessage) {
	scope := h.requestModelScope(ctx)
	if scope == nil {
		return providers, nil
	}
	baseModel := thinking.ParseSuffix(model).ModelName
	allowed := make([]string, 0, len(providers))
	for _, provider := range providers {
		if scopeAllowsProvider(scope, baseModel, provider) {
			allowed = append(allowed, provider)
		}
	}
	if len(allowed) == 0 {
		return nil, modelScopeError(model)
	}
	return allowed, nil
}

// checkPluginExecutorScope applies the request's scope to a plugin executor
// route, treating the plugin ID as the provider.
func (h *BaseAPIHandler) checkPluginExecutorScope(ctx context.Context, pluginID, model string) *interfaces.ErrorMessage {
	scope := h.requestModelScope(ctx)
	if scope == nil || scope.Allows(pluginID, "", thinking.ParseSuffix(model).ModelName) {
		return nil
	}
	return modelScopeError(model)
}

func modelScopeError(model string) *interfaces.ErrorMessage {
	body := `{"error":{"message":"","type":"invalid_request_error","code":"model_not_allowed","param":"model"}}`
	body, errSet := sjson.Set(body, "error.message", fmt.Sprintf("model %s is outside this API key's model scope", model))
	if errSet != nil {
		body = `{"error":{"message":"model is outside this API key's model scope","type":"invalid_request_error","code":"model_not_allowed","param":"model"}}`
	}
	return &interfaces.ErrorMessage{StatusCode: http.StatusForbidden, Error: errors.New(body)}
}

// ModelAllowedForRequest reports whether the client key behind c may use model.
func (h *BaseAPIHandler) ModelAllowedForRequest(c *gin.Context, model string) bool {
	if c == nil || c.Request == nil {
		return true
	}
	scope := h.requestModelScope(c.Request.Context())
	return scope == nil || scopeAllowsModel(scope, strings.TrimPrefix(model, "models/"), "")
}

// filterModelListForRequest drops out-of-scope entries from a model catalog
// body in any of the served formats: "data" (OpenAI, Anthropic) or "models"
// (Gemini, Codex), keyed by "id", "slug" or "name".
func (h *BaseAPIHandler) filterModelListForRequest(c *gin.Context, body []byte) []byte {
	if c == nil || c.Request == nil {
		return body
	}
	scope := h.requestModelScope(c.Request.Context())
	if scope == nil {
		return body
	}
	for _, field := range []string{"data", "models"} {
		list := gjson.GetBytes(body, field)
		if !list.IsArray() {
			continue
		}
		var drop []int
		for i, entry := range list.Array() {
			id := entry.Get("id").String()
			if id == "" {
				id = entry.Get("slug").String()
			}
			if id == "" {
				id = strings.TrimPrefix(entry.Get("name").String(), "models/")
			}
			if !scopeAllowsModel(scope, id, entry.Get("owned_by").String()) {
				drop = append(drop, i)
			}
		}
		for i := len(drop) - 1; i >= 0; i-- {
			if updated, errDelete := sjson.DeleteBytes(body, fmt.Sprintf("%s.%d", field, drop[i])); errDelete == nil {
				body = updated
			}
		}
	}
	// Keep the Anthropic envelope's cursor fields consistent with the filtered list.
	if gjson.GetBytes(body, "first_id").Exists() || gjson.GetBytes(body, "last_id").Exists() {
		last := gjson.GetBytes(body, "data.#").Int() - 1
		for field, path := range map[string]string{"first_id": "data.0.id", "last_id": fmt.Sprintf("data.%d.id", last)} {
			if updated, errSet := sjson.SetBytes(body, field, gjson.GetBytes(body, path).String()); errSet == nil {
				body = updated
			}
		}
	}
	return body
}
