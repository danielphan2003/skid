package handlers

// Per-client model scopes (skid; see FORK.md). A request's client key and
// headers pick its scope; a scoped request sees only in-scope models in every
// model listing and can route only to providers its scope allows.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/copilot"
	claudemodels "github.com/router-for-me/CLIProxyAPI/v8/internal/client/claude/models"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/skidusers"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

// requestModelScope returns the model scope of the request behind ctx, picked
// by its client key and headers, or nil when the request is unscoped.
func (h *BaseAPIHandler) requestModelScope(ctx context.Context) *internalconfig.APIKeyModelScope {
	if h == nil {
		return nil
	}
	var header http.Header
	if ctx != nil {
		if ginCtx, ok := ctx.Value("gin").(*gin.Context); ok && ginCtx != nil && ginCtx.Request != nil {
			header = ginCtx.Request.Header
		}
	}
	return h.modelScopeFor(coreusage.APIKeyFromContext(ctx), header)
}

// ginModelScope is requestModelScope for a handler holding the gin context.
func (h *BaseAPIHandler) ginModelScope(c *gin.Context) *internalconfig.APIKeyModelScope {
	return h.modelScopeFor(coreusage.APIKeyFromContext(c.Request.Context()), c.Request.Header)
}

func (h *BaseAPIHandler) modelScopeFor(key string, header http.Header) *internalconfig.APIKeyModelScope {
	var scope *internalconfig.APIKeyModelScope
	if cfg := h.CurrentConfig(); cfg != nil && len(cfg.APIKeyModelScopes) > 0 {
		scope = cfg.ModelScopeFor(key, header)
	}
	// A skid user's key also stays within its user's and its own scope. A key
	// disabled or deleted after the request was let in allows no model, so a
	// race with its revocation never lifts those scopes.
	grant, ok, refused := skidusers.Default().Lookup(key)
	switch {
	case refused:
		return scope.And(denyAllScope)
	case ok && (grant.UserScope != nil || grant.KeyScope != nil):
		scope = scope.And(grant.UserScope, grant.KeyScope)
	}
	return scope
}

// scopeAllowsProvider reports whether model may be served by provider. owned_by
// is taken only from the provider's own registration of the model: the ID
// routing picks (scopeRouteModelID) when the provider registered it, else its
// base name, else the suffixed ID (a provider chosen by a model router or a
// forced provider need not serve the routed ID). Each is looked up the way
// provider resolution does: exact ID first, then lowercase. Scope patterns
// always match the base name.
func scopeAllowsProvider(scope *internalconfig.APIKeyModelScope, model, provider string) bool {
	id := scopeRouteModelID(model)
	base := strings.TrimSpace(thinking.ParseSuffix(model).ModelName)
	ownedBy := ""
	reg := registry.GetGlobalRegistry()
	for _, candidate := range []string{id, strings.ToLower(id), base, strings.ToLower(base), model, strings.ToLower(model)} {
		if slices.Contains(reg.GetModelProviders(candidate), provider) {
			if info := reg.GetModelInfo(candidate, provider); info != nil {
				ownedBy = info.OwnedBy
			}
			break
		}
	}
	return scope.Allows(provider, ownedBy, base)
}

// scopeRouteModelID returns the model ID whose registrations routing uses, the
// way getRequestDetailsWithOptions decides: the base name, unless nothing serves
// it or Copilot registered the exact suffixed ID (such as "gpt-6.1(high)").
func scopeRouteModelID(model string) string {
	base := strings.TrimSpace(thinking.ParseSuffix(model).ModelName)
	if base != model && (len(util.GetProviderName(base)) == 0 || slices.Contains(util.GetProviderName(model), copilot.Provider)) {
		return model
	}
	return base
}

// scopeAllowsModel reports whether any provider serving model is in scope.
// listedOwnedBy is used for catalog entries the registry does not know.
func scopeAllowsModel(scope *internalconfig.APIKeyModelScope, model, listedOwnedBy string) bool {
	model = claudemodels.ResolveClaudeModelIDPrefix(model)
	providers := util.GetProviderName(scopeRouteModelID(model))
	if len(providers) == 0 {
		return scope.Allows("", listedOwnedBy, thinking.ParseSuffix(model).ModelName)
	}
	for _, provider := range providers {
		if scopeAllowsProvider(scope, model, provider) {
			return true
		}
	}
	return false
}

// scopeExecutionProviders keeps the providers the request may use
// for model and refuses the request when none remain.
func (h *BaseAPIHandler) scopeExecutionProviders(ctx context.Context, entryProtocol string, providers []string, model string) ([]string, *interfaces.ErrorMessage) {
	if errMsg := userKeyGate(ctx, entryProtocol); errMsg != nil {
		return nil, errMsg
	}
	scope := h.requestModelScope(ctx)
	if scope == nil {
		return providers, nil
	}
	allowed := make([]string, 0, len(providers))
	for _, provider := range providers {
		if scopeAllowsProvider(scope, model, provider) {
			allowed = append(allowed, provider)
		}
	}
	if len(allowed) == 0 {
		return nil, modelScopeRefusal(scope, entryProtocol, model)
	}
	return allowed, nil
}

// checkPluginExecutorScope applies the request's scope to a plugin executor
// route, treating the plugin ID as the provider.
func (h *BaseAPIHandler) checkPluginExecutorScope(ctx context.Context, entryProtocol, pluginID, model string) *interfaces.ErrorMessage {
	if errMsg := userKeyGate(ctx, entryProtocol); errMsg != nil {
		return errMsg
	}
	scope := h.requestModelScope(ctx)
	if scope == nil || scope.Allows(pluginID, "", thinking.ParseSuffix(model).ModelName) {
		return nil
	}
	return modelScopeRefusal(scope, entryProtocol, model)
}

// scopeRefusalError carries a model scope refusal in the wire format of the
// API the client called, so the client handles it as that API's own answer
// for a model it cannot use.
type scopeRefusalError struct{ body string }

func (e *scopeRefusalError) Error() string { return e.body }

// IsModelScopeRefusal reports whether msg refuses a model outside the client
// key's scope. Such a refusal is the client's fault, never a credential's.
func IsModelScopeRefusal(msg *interfaces.ErrorMessage) bool {
	var refusal *scopeRefusalError
	return msg != nil && errors.As(msg.Error, &refusal)
}

// modelScopeRefusal mirrors what each upstream answers for a model the caller
// cannot use: Anthropic and Google a 404 in their own shapes, OpenAI a 404
// model_not_found, and OpenCode Go, for keys scoped to it, its 400.
func modelScopeRefusal(scope *internalconfig.APIKeyModelScope, entryProtocol, model string) *interfaces.ErrorMessage {
	status, body := http.StatusNotFound, ""
	switch entryProtocol {
	case constant.Claude:
		body, _ = ojson.Set(`{"type":"error","error":{"type":"not_found_error"}}`, "error.message", "model: "+model)
	case constant.Gemini, constant.GeminiInteractions, constant.Interactions:
		body, _ = ojson.Set(`{"error":{"code":404,"status":"NOT_FOUND"}}`, "error.message",
			fmt.Sprintf("models/%s is not found for API version v1beta, or is not supported for generateContent. Call ListModels to see the list of available models and their supported methods.", model))
	default:
		if scopeTargetsOpenCodeGo(scope) {
			status = http.StatusBadRequest
			body = `{"error":{"type":"server_error","message":"Upstream request failed: Model is unavailable."}}`
			break
		}
		body, _ = ojson.Set(`{"error":{"type":"invalid_request_error","param":null,"code":"model_not_found"}}`, "error.message",
			fmt.Sprintf("The model `%s` does not exist or you do not have access to it.", model))
	}
	return &interfaces.ErrorMessage{StatusCode: status, Error: &scopeRefusalError{body: body}}
}

// scopeTargetsOpenCodeGo reports whether the scope names OpenCode Go as one of
// its providers, so its requests come from an OpenCode Go client.
func scopeTargetsOpenCodeGo(scope *internalconfig.APIKeyModelScope) bool {
	if scope == nil {
		return false
	}
	for _, pattern := range scope.Providers {
		if strings.EqualFold(strings.TrimSpace(pattern), "opencode-go") {
			return true
		}
	}
	for _, also := range scope.Also() {
		if scopeTargetsOpenCodeGo(also) {
			return true
		}
	}
	return false
}

// ModelAllowedForRequest reports whether the request behind c may use model.
func (h *BaseAPIHandler) ModelAllowedForRequest(c *gin.Context, model string) bool {
	if c == nil || c.Request == nil {
		return true
	}
	scope := h.ginModelScope(c)
	return scope == nil || scopeAllowsModel(scope, strings.TrimPrefix(model, "models/"), "")
}

// decisionsRouteAllowedForRequest reports whether the caller may reach POST /v1/decisions.
func decisionsRouteAllowedForRequest(c *gin.Context) bool {
	if c == nil || c.Request == nil {
		return true
	}
	store := skidusers.Default()
	if store == nil {
		return true
	}
	_, ok, refused := store.Lookup(coreusage.APIKeyFromContext(c.Request.Context()))
	if refused {
		return false
	}
	return !ok || skidusers.UserRouteAllowed(http.MethodPost, "/v1/decisions")
}

// decisionsSupportedForRequest reports whether any Decisions-capable provider
// for slug is allowed by the request's scope.
func (h *BaseAPIHandler) decisionsSupportedForRequest(c *gin.Context, slug string) bool {
	if h == nil || h.AuthManager == nil {
		return false
	}
	providers := h.AuthManager.DecisionsProvidersForModel(slug)
	if len(providers) == 0 {
		return false
	}
	if c == nil || c.Request == nil {
		return true
	}
	scope := h.ginModelScope(c)
	if scope == nil {
		return true
	}
	for _, provider := range providers {
		if scopeAllowsProvider(scope, slug, provider) {
			return true
		}
	}
	return false
}

// filterModelListForRequest drops out-of-scope entries from a model catalog
// body in any of the served formats: "data" (OpenAI, Anthropic) or "models"
// (Gemini, Codex), keyed by "id", "slug" or "name".
func (h *BaseAPIHandler) filterModelListForRequest(c *gin.Context, body []byte) []byte {
	if c == nil || c.Request == nil {
		return body
	}
	scope := h.ginModelScope(c)
	if scope == nil {
		return body
	}
	for _, field := range []string{"data", "models"} {
		list := ojson.GetBytes(body, field)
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
			if updated, errDelete := ojson.DeleteBytes(body, fmt.Sprintf("%s.%d", field, drop[i])); errDelete == nil {
				body = updated
			}
		}
	}
	// Keep the Anthropic envelope's cursor fields consistent with the filtered list.
	if ojson.GetBytes(body, "first_id").Exists() || ojson.GetBytes(body, "last_id").Exists() {
		last := ojson.GetBytes(body, "data.#").Int() - 1
		for field, path := range map[string]string{"first_id": "data.0.id", "last_id": fmt.Sprintf("data.%d.id", last)} {
			if updated, errSet := ojson.SetBytes(body, field, ojson.GetBytes(body, path).String()); errSet == nil {
				body = updated
			}
		}
	}
	return body
}
