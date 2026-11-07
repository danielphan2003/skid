package handlers

import (
	"context"
	"net/http"
	"testing"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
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
