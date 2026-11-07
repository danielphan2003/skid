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
		errMsg := h.checkPluginExecutorScope(ctx, tc.plugin, tc.model)
		if tc.allowed != (errMsg == nil) {
			t.Errorf("key %s plugin %s model %s: err=%v, want allowed=%v", tc.key, tc.plugin, tc.model, errMsg, tc.allowed)
		}
		if errMsg != nil && errMsg.StatusCode != http.StatusForbidden {
			t.Errorf("refusal status = %d, want 403", errMsg.StatusCode)
		}
	}
}
