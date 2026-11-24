package handlers

import (
	"context"
	"reflect"
	"testing"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

func registerEffortVariantModels(t *testing.T, clientID, provider string, models ...string) {
	t.Helper()
	infos := make([]*registry.ModelInfo, 0, len(models))
	for _, model := range models {
		infos = append(infos, &registry.ModelInfo{ID: model})
	}
	registry.GetGlobalRegistry().RegisterClient(clientID, provider, infos)
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(clientID) })
}

func TestAntigravityEffortVariantResolvesBareGeminiName(t *testing.T) {
	registerEffortVariantModels(t, "effort-variant-agy", "antigravity",
		"gemini-97.1-flash-high", "gemini-97.1-flash-low", "gemini-97.2-pro-medium", "gemini-97.3-flash", "gemini-97.8-neon-xhigh")
	h := NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, nil)

	cases := []struct {
		requested string
		model     string
	}{
		{"gemini-97.1-flash", "gemini-97.1-flash-high"},           // -high is preferred
		{"gemini-97.1-flash(low)", "gemini-97.1-flash-high(low)"}, // the thinking suffix is kept
		{"gemini-97.2-pro", "gemini-97.2-pro-medium"},             // the only variant served
		{"gemini-97.3-flash", "gemini-97.3-flash"},                // a served name is left alone
		{"gemini-97.1-flash-high", "gemini-97.1-flash-high"},      // a variant name is left alone
		{"gemini-97.8-neon", "gemini-97.8-neon-xhigh"},            // an -xhigh-only model, like gemini-4-neon
		{"gemini-97.8-neon-xhigh", "gemini-97.8-neon-xhigh"},      // an -xhigh variant name is left alone
	}
	for _, tc := range cases {
		providers, model, errMsg := h.getRequestDetails(tc.requested)
		if errMsg != nil {
			t.Fatalf("%s: unexpected error %v", tc.requested, errMsg.Error)
		}
		if model != tc.model || !reflect.DeepEqual(providers, []string{"antigravity"}) {
			t.Fatalf("%s: got %q %v, want %q [antigravity]", tc.requested, model, providers, tc.model)
		}
	}
}

func TestAntigravityEffortVariantLeavesOtherNamesUnknown(t *testing.T) {
	registerEffortVariantModels(t, "effort-variant-agy-2", "antigravity",
		"claude-opus-97-high", "gemini-97.4-flash-high")
	// Served by two providers: resolving would pick between subscriptions.
	registerEffortVariantModels(t, "effort-variant-agy-3", "antigravity", "gemini-97.5-flash-high")
	registerEffortVariantModels(t, "effort-variant-vertex", "vertex", "gemini-97.5-flash-high")
	h := NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, nil)

	for _, requested := range []string{
		"claude-opus-97",           // not a Gemini name
		"gemini-97.4-flash-medium", // an unserved variant is not rewritten to another variant
		"gemini-97.5-flash",        // the variant is not Antigravity's alone
		"gemini-97.6-flash",        // no variant at all
	} {
		if providers, model, errMsg := h.getRequestDetails(requested); errMsg == nil {
			t.Fatalf("%s: resolved to %q %v, want model_not_found", requested, model, providers)
		}
	}
}

// A bare name another provider serves goes to that provider and is not
// rewritten to Antigravity's variant, as v8.1.1's vertex gemini-4-neon entry
// does once a Vertex credential registers it. An Antigravity-only scope then
// refuses it rather than switching subscriptions.
func TestAntigravityEffortVariantYieldsToServedBareName(t *testing.T) {
	registerEffortVariantModels(t, "effort-variant-agy-5", "antigravity", "gemini-97.9-neon-xhigh")
	registerEffortVariantModels(t, "effort-variant-vertex-2", "vertex", "gemini-97.9-neon")
	h := NewBaseAPIHandlers(&sdkconfig.SDKConfig{APIKeyModelScopes: []internalconfig.APIKeyModelScope{
		{Keys: []string{"agy"}, Providers: []string{"antigravity"}, Models: []string{"gemini-*"}},
	}}, nil)

	providers, model, errMsg := h.getRequestDetails("gemini-97.9-neon")
	if errMsg != nil {
		t.Fatalf("resolve: %v", errMsg.Error)
	}
	if model != "gemini-97.9-neon" || !reflect.DeepEqual(providers, []string{"vertex"}) {
		t.Fatalf("got %q %v, want %q [vertex]", model, providers, "gemini-97.9-neon")
	}
	if _, errScope := h.scopeExecutionProviders(coreusage.WithAPIKey(context.Background(), "agy"), "gemini", providers, model); errScope == nil {
		t.Fatal("antigravity scope allowed a Vertex model")
	}
}

// A resolved variant still goes through the client's scope, exactly as the
// execution paths call it: on the resolved name and providers.
func TestAntigravityEffortVariantStaysInScope(t *testing.T) {
	registerEffortVariantModels(t, "effort-variant-agy-4", "antigravity", "gemini-97.7-flash-high")
	h := NewBaseAPIHandlers(&sdkconfig.SDKConfig{APIKeyModelScopes: []internalconfig.APIKeyModelScope{
		{Keys: []string{"agy"}, Providers: []string{"antigravity"}, Models: []string{"gemini-*"}},
		{Keys: []string{"go"}, Providers: []string{"opencode-go"}},
	}}, nil)

	providers, model, errMsg := h.getRequestDetails("gemini-97.7-flash")
	if errMsg != nil {
		t.Fatalf("resolve: %v", errMsg.Error)
	}
	if _, errScope := h.scopeExecutionProviders(coreusage.WithAPIKey(context.Background(), "agy"), "gemini", providers, model); errScope != nil {
		t.Fatalf("antigravity scope refused the variant: %v", errScope.Error)
	}
	if _, errScope := h.scopeExecutionProviders(coreusage.WithAPIKey(context.Background(), "go"), "gemini", providers, model); errScope == nil {
		t.Fatal("opencode-go scope allowed an Antigravity variant")
	}
}
