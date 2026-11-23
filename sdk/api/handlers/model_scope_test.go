package handlers

import (
	"context"
	"net/http"
	"testing"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

func TestCheckPluginExecutorScope(t *testing.T) {
	h := NewBaseAPIHandlers(&sdkconfig.SDKConfig{APIKeyModelScopes: []internalconfig.APIKeyModelScope{
		{Keys: []string{"scoped-*"}, Providers: []string{"my-router"}, Models: []string{"gpt-*"}},
	}}, nil)
	tests := []struct {
		key, plugin, model string
		allowed            bool
	}{
		{"unscoped", "other-router", "claude-opus-5-5", true},
		{"scoped-a", "my-router", "gpt-6-luna(high)", true},
		{"scoped-a", "other-router", "gpt-6-luna", false},
		{"scoped-a", "my-router", "claude-opus-5-5", false},
	}
	for _, tc := range tests {
		ctx := coreusage.WithAPIKey(context.Background(), tc.key)
		errMsg := h.checkPluginExecutorScope(ctx, "openai", tc.plugin, tc.model)
		if tc.allowed != (errMsg == nil) {
			t.Errorf("key %s plugin %s model %s: err=%v, want allowed=%v", tc.key, tc.plugin, tc.model, errMsg, tc.allowed)
		}
		if errMsg != nil && (errMsg.StatusCode != http.StatusNotFound || !IsModelScopeRefusal(errMsg)) {
			t.Errorf("refusal = %d %v, want a 404 scope refusal", errMsg.StatusCode, errMsg.Error)
		}
	}
}

func TestModelScopeRefusalMirrorsEachAPI(t *testing.T) {
	gpt := &internalconfig.APIKeyModelScope{Providers: []string{"openai"}}
	goOnly := &internalconfig.APIKeyModelScope{Providers: []string{"opencode-go"}}
	tests := []struct {
		name, protocol string
		scope          *internalconfig.APIKeyModelScope
		status         int
		body           string
	}{
		{"openai chat", "openai", gpt, 404, `{"error":{"type":"invalid_request_error","param":null,"code":"model_not_found","message":"The model ` + "`m`" + ` does not exist or you do not have access to it."}}`},
		{"openai responses", "openai-response", gpt, 404, `{"error":{"type":"invalid_request_error","param":null,"code":"model_not_found","message":"The model ` + "`m`" + ` does not exist or you do not have access to it."}}`},
		{"opencode go", "openai", goOnly, 400, `{"error":{"type":"server_error","message":"Upstream request failed: Model is unavailable."}}`},
		{"anthropic", "claude", goOnly, 404, `{"type":"error","error":{"type":"not_found_error","message":"model: m"}}`},
		{"google", "gemini", gpt, 404, `{"error":{"code":404,"status":"NOT_FOUND","message":"models/m is not found for API version v1beta, or is not supported for generateContent. Call ListModels to see the list of available models and their supported methods."}}`},
	}
	for _, tc := range tests {
		msg := modelScopeRefusal(tc.scope, tc.protocol, "m")
		if msg.StatusCode != tc.status || msg.Error.Error() != tc.body || !IsModelScopeRefusal(msg) {
			t.Errorf("%s: got %d %s, want %d %s", tc.name, msg.StatusCode, msg.Error, tc.status, tc.body)
		}
	}
}

// The Responses websocket fails over in place only when another credential can
// serve the replay. A credential the client's scope excludes does not count:
// the replay would be refused, and the client would lose the original error.
func TestHasAlternativeExecutionTargetHonorsScope(t *testing.T) {
	const model = "gpt-97-scope-alternative"
	manager := coreauth.NewManager(nil, nil, nil)
	r := registry.GetGlobalRegistry()
	for _, auth := range []*coreauth.Auth{
		{ID: "scope-alt-codex-a", Provider: "codex", Status: coreauth.StatusActive},
		{ID: "scope-alt-claude", Provider: "claude", Status: coreauth.StatusActive},
	} {
		manager.RegisterExecutor(&patchRouteExecutor{id: auth.Provider})
		if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
			t.Fatalf("register %s: %v", auth.ID, errRegister)
		}
		r.RegisterClient(auth.ID, auth.Provider, []*registry.ModelInfo{{ID: model}})
		t.Cleanup(func() { r.UnregisterClient(auth.ID) })
	}
	h := NewBaseAPIHandlers(&sdkconfig.SDKConfig{APIKeyModelScopes: []internalconfig.APIKeyModelScope{
		{Keys: []string{"codex-only"}, Providers: []string{"codex"}},
	}}, manager)

	for _, tc := range []struct {
		key  string
		want bool
	}{
		{"unscoped", true},    // Claude serves the model too
		{"codex-only", false}, // but not within this key's scope
	} {
		ctx := coreusage.WithAPIKey(context.Background(), tc.key)
		if got := h.HasAlternativeExecutionTarget(ctx, "openai-response", model, []byte(`{"model":"`+model+`"}`), "scope-alt-codex-a"); got != tc.want {
			t.Errorf("key %s: alternative = %v, want %v", tc.key, got, tc.want)
		}
	}
}

// Routing sends an exact Copilot alias such as "<model>(high)" to Copilot even
// when another provider serves the base name (upstream v8.1.0). A scope must
// list exactly the aliases it lets the key call.
func TestModelScopeFollowsExactCopilotRoute(t *testing.T) {
	const model = "gpt-97-scope-copilot-alias"
	r := registry.GetGlobalRegistry()
	r.RegisterClient(t.Name()+"/codex", "codex", []*registry.ModelInfo{{ID: model}})
	r.RegisterClient(t.Name()+"/copilot", "copilot", []*registry.ModelInfo{{ID: model + "(high)"}})
	t.Cleanup(func() {
		r.UnregisterClient(t.Name() + "/codex")
		r.UnregisterClient(t.Name() + "/copilot")
	})
	h := NewBaseAPIHandlers(&sdkconfig.SDKConfig{APIKeyModelScopes: []internalconfig.APIKeyModelScope{
		{Keys: []string{"codex-only"}, Providers: []string{"codex"}},
		{Keys: []string{"copilot-only"}, Providers: []string{"copilot"}},
	}}, coreauth.NewManager(nil, nil, nil))

	for _, tc := range []struct {
		key, request string
		allowed      bool
	}{
		{"codex-only", model, true},
		{"codex-only", model + "(low)", true},
		{"codex-only", model + "(high)", false},
		{"copilot-only", model, false},
		{"copilot-only", model + "(high)", true},
		{"codex-only", "GPT-97-SCOPE-COPILOT-ALIAS(HIGH)", false},
		{"copilot-only", "GPT-97-SCOPE-COPILOT-ALIAS(HIGH)", true},
	} {
		ctx := coreusage.WithAPIKey(context.Background(), tc.key)
		providers, resolved, errMsg := h.getRequestDetails(tc.request)
		if errMsg != nil {
			t.Fatalf("getRequestDetails(%q): %v", tc.request, errMsg.Error)
		}
		_, errMsg = h.scopeExecutionProviders(ctx, "openai", providers, resolved)
		if called := errMsg == nil; called != tc.allowed {
			t.Errorf("key %s calls %s: allowed = %v, want %v", tc.key, tc.request, called, tc.allowed)
		}
		if listed := scopeAllowsModel(h.requestModelScope(ctx), tc.request, ""); listed != tc.allowed {
			t.Errorf("key %s lists %s: listed = %v, want %v", tc.key, tc.request, listed, tc.allowed)
		}
	}
}

// A suffixed registration only decides owned_by when routing picks it. When
// the base name routes, the base registration's owner applies.
func TestModelScopeOwnedByFollowsRoutedRegistration(t *testing.T) {
	const model = "gemini-97-scope-owned-by"
	r := registry.GetGlobalRegistry()
	r.RegisterClient(t.Name()+"/base", "vertex", []*registry.ModelInfo{{ID: model, OwnedBy: "google"}})
	r.RegisterClient(t.Name()+"/exact", "vertex", []*registry.ModelInfo{{ID: model + "(high)", OwnedBy: "anthropic"}})
	t.Cleanup(func() {
		r.UnregisterClient(t.Name() + "/base")
		r.UnregisterClient(t.Name() + "/exact")
	})
	h := NewBaseAPIHandlers(&sdkconfig.SDKConfig{APIKeyModelScopes: []internalconfig.APIKeyModelScope{
		{Keys: []string{"no-google"}, ExcludedProviders: []string{"google"}},
	}}, coreauth.NewManager(nil, nil, nil))

	ctx := coreusage.WithAPIKey(context.Background(), "no-google")
	providers, resolved, errMsg := h.getRequestDetails(model + "(high)")
	if errMsg != nil {
		t.Fatalf("getRequestDetails: %v", errMsg.Error)
	}
	if _, errMsg = h.scopeExecutionProviders(ctx, "openai", providers, resolved); errMsg == nil {
		t.Error("call allowed, want refused: the base registration is owned by an excluded provider")
	}
	if scopeAllowsModel(h.requestModelScope(ctx), model+"(high)", "") {
		t.Error("listed, want hidden")
	}
}

// A model router or forced provider can send a Copilot alias to another
// provider that serves only the base name. That provider's base registration
// decides owned_by, so an owner exclusion still holds.
func TestModelScopeOwnedByFollowsExplicitProvider(t *testing.T) {
	const model = "claude-97-scope-explicit-route"
	r := registry.GetGlobalRegistry()
	r.RegisterClient(t.Name()+"/claude", "claude", []*registry.ModelInfo{{ID: model, OwnedBy: "anthropic"}})
	r.RegisterClient(t.Name()+"/copilot", "copilot", []*registry.ModelInfo{{ID: model + "(high)", OwnedBy: "copilot"}})
	t.Cleanup(func() {
		r.UnregisterClient(t.Name() + "/claude")
		r.UnregisterClient(t.Name() + "/copilot")
	})
	h := NewBaseAPIHandlers(&sdkconfig.SDKConfig{APIKeyModelScopes: []internalconfig.APIKeyModelScope{
		{Keys: []string{"no-anthropic"}, ExcludedProviders: []string{"anthropic"}},
	}}, coreauth.NewManager(nil, nil, nil))

	ctx := coreusage.WithAPIKey(context.Background(), "no-anthropic")
	if _, errMsg := h.scopeExecutionProviders(ctx, "claude", []string{"claude"}, model+"(high)"); errMsg == nil {
		t.Error("claude allowed, want refused: its registration is owned by an excluded provider")
	}
	if allowed, errMsg := h.scopeExecutionProviders(ctx, "claude", []string{"copilot"}, model+"(high)"); errMsg != nil || len(allowed) != 1 {
		t.Errorf("copilot = %v, %v; want allowed", allowed, errMsg)
	}
}
