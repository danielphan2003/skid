package handlers

import (
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/skidusers"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

// A key revoked between the gate and the scope lookup must not run with no
// scope at all.
func TestARevokedKeyAllowsNoModel(t *testing.T) {
	store, err := skidusers.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer skidusers.UseForTest(store)()
	email := "a@example.com"
	u, _ := store.CreateUser(skidusers.UserPatch{Email: &email, Scope: &skidusers.Scope{Providers: []string{"antigravity"}}})
	k, secret, _ := store.CreateKey(u.ID, skidusers.KeyPatch{})
	h := NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, nil)

	scope := h.modelScopeFor(secret, nil)
	if scope == nil || scope.Allows("claude", "anthropic", "claude-sonnet-5") || !scope.Allows("antigravity", "google", "gemini-3") {
		t.Fatalf("live key scope = %+v", scope)
	}
	if err = store.DeleteKey(u.ID, k.ID); err != nil {
		t.Fatal(err)
	}
	scope = h.modelScopeFor(secret, nil)
	if scope == nil || scope.Allows("antigravity", "google", "gemini-3") || scope.Allows("claude", "anthropic", "claude-sonnet-5") {
		t.Fatalf("revoked key scope = %+v", scope)
	}
}
