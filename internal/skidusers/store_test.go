package skidusers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

func ptr[T any](v T) *T { return &v }

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustUser(t *testing.T, s *Store, email string) User {
	t.Helper()
	u, err := s.CreateUser(UserPatch{Email: ptr(email)})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestKeysAreStoredHashedAndLookUp(t *testing.T) {
	s := newStore(t)
	u := mustUser(t, s, " Friend@Example.com ")
	if u.Email != "friend@example.com" {
		t.Fatalf("email = %q", u.Email)
	}
	if _, err := s.CreateUser(UserPatch{Email: ptr("friend@example.com")}); err == nil {
		t.Fatal("a second user with the same email was created")
	}
	k, secret, err := s.CreateKey(u.ID, KeyPatch{Name: ptr("laptop"), Scope: &Scope{Models: []string{"gpt-*"}}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, KeyPrefix) || k.Last4 != secret[len(secret)-4:] {
		t.Fatalf("key %q last4 %q", secret, k.Last4)
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, usersFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatal("skid-users.json holds the plaintext key")
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(filepath.Join(s.dir, usersFile)); info.Mode().Perm() != 0o600 {
			t.Fatalf("skid-users.json mode %v", info.Mode().Perm())
		}
	}
	g, ok, refused := s.Lookup(secret)
	if !ok || refused || g.UserID != u.ID || g.KeyID != k.ID || g.KeyScope == nil || g.UserScope != nil {
		t.Fatalf("lookup = %+v ok=%v refused=%v", g, ok, refused)
	}
	if _, ok, refused = s.Lookup("sk-unknown-key-0000"); ok || refused {
		t.Fatal("an unknown key looked up as a user's")
	}

	// It survives a restart.
	s2, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ = s2.Lookup(secret); !ok {
		t.Fatal("key lost after reopening the store")
	}
}

func TestHideOpenCodeGoWindowsPersistsAndReachesTheGrant(t *testing.T) {
	s := newStore(t)
	u := mustUser(t, s, "a@example.com")
	_, secret, err := s.CreateKey(u.ID, KeyPatch{})
	if err != nil {
		t.Fatal(err)
	}
	grant, ok, _ := s.Lookup(secret)
	if !ok || grant.HideOpenCodeGoWindows {
		t.Fatalf("fresh grant hides Go's windows: %+v", grant)
	}
	if _, err := s.UpdateUser(u.ID, UserPatch{HideOpenCodeGoWindows: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, usersFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"hide_opencode_go_windows": true`) {
		t.Fatalf("skid-users.json does not record the flag: %s", raw)
	}
	grant, ok, _ = s.Lookup(secret)
	if !ok || !grant.HideOpenCodeGoWindows {
		t.Fatalf("grant after the update = %+v, want the flag", grant)
	}
}

func TestDisabledAndDeletedKeysAreRefused(t *testing.T) {
	s := newStore(t)
	u := mustUser(t, s, "a@example.com")
	k, secret, _ := s.CreateKey(u.ID, KeyPatch{})
	if _, err := s.UpdateKey(u.ID, k.ID, KeyPatch{Disabled: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	if _, ok, refused := s.Lookup(secret); ok || !refused {
		t.Fatal("a disabled key is not refused")
	}
	if _, err := s.UpdateKey(u.ID, k.ID, KeyPatch{Disabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateUser(u.ID, UserPatch{Disabled: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	if _, ok, refused := s.Lookup(secret); ok || !refused {
		t.Fatal("a disabled user's key is not refused")
	}
	if _, err := s.UpdateUser(u.ID, UserPatch{Disabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteKey(u.ID, k.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, refused := s.Lookup(secret); ok || !refused {
		t.Fatal("a deleted key is not refused")
	}
	if _, err := s.ImportKey(u.ID, secret, KeyPatch{}); err == nil {
		t.Fatal("a deleted key was imported again")
	}

	// Another user cannot touch someone else's key.
	other := mustUser(t, s, "b@example.com")
	k2, _, _ := s.CreateKey(u.ID, KeyPatch{})
	if _, err := s.UpdateKey(other.ID, k2.ID, KeyPatch{Disabled: ptr(true)}); err != ErrNotFound {
		t.Fatalf("cross-user update: %v", err)
	}
	if err := s.DeleteKey(other.ID, k2.ID); err != ErrNotFound {
		t.Fatalf("cross-user delete: %v", err)
	}
}

func TestMagicLinksAreSingleUseAndSessionsEndWithTheUser(t *testing.T) {
	s := newStore(t)
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	u := mustUser(t, s, "a@example.com")
	token := s.NewMagicToken(u.ID)
	session, got, err := s.Redeem(token)
	if err != nil || got.ID != u.ID || !strings.HasPrefix(session, SessionPrefix) {
		t.Fatalf("redeem: %v %v", err, got.ID)
	}
	if _, _, err = s.Redeem(token); err == nil {
		t.Fatal("a magic link worked twice")
	}
	if _, ok := s.SessionUser(session); !ok {
		t.Fatal("session not accepted")
	}
	// A session is never a client key.
	if _, ok, _ := s.Lookup(session); ok {
		t.Fatal("a session looked up as a key")
	}

	expired := s.NewMagicToken(u.ID)
	now = now.Add(16 * time.Minute)
	if _, _, err = s.Redeem(expired); err == nil {
		t.Fatal("an expired magic link worked")
	}

	if _, err = s.UpdateUser(u.ID, UserPatch{Disabled: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.SessionUser(session); ok {
		t.Fatal("a disabled user's session still works")
	}
}

func TestReportMachineNeverReplacesTheUsersLabel(t *testing.T) {
	s := newStore(t)
	u := mustUser(t, s, "a@example.com")
	k, secret, _ := s.CreateKey(u.ID, KeyPatch{})
	if err := s.ReportMachine(secret, Machine{Label: "Jane's MacBook", Kind: "laptop"}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.User(u.ID)
	if m := got.Keys[0].Machine; m == nil || m.Label != "Jane's MacBook" || m.Source != "detected" {
		t.Fatalf("machine = %+v", m)
	}
	if err := s.ReportMachine(secret, Machine{Kind: "toaster"}); err == nil {
		t.Fatal("an unknown machine kind was accepted")
	}
	if _, err := s.UpdateKey(u.ID, k.ID, KeyPatch{Machine: &Machine{Label: "work", Kind: "desktop"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReportMachine(secret, Machine{Label: "other", Kind: "server"}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.User(u.ID)
	if m := got.Keys[0].Machine; m.Label != "work" || m.Source != "user" {
		t.Fatalf("the setup report replaced the user's label: %+v", m)
	}
}

func TestQuotaWindowsCountKeysAndTheirUser(t *testing.T) {
	time.Local = time.FixedZone("ICT", 7*3600)
	t.Cleanup(func() { time.Local = time.UTC })
	s := newStore(t)
	now := time.Date(2026, 11, 13, 10, 0, 0, 0, time.Local) // a Friday
	s.now = func() time.Time { return now }
	s.usage.now = s.now
	u, _ := s.CreateUser(UserPatch{Email: ptr("a@example.com"), Limits: &Limits{Weekly: 1000}})
	k1, secret1, _ := s.CreateKey(u.ID, KeyPatch{Limits: &Limits{Daily: 100}})
	_, secret2, _ := s.CreateKey(u.ID, KeyPatch{})

	record := func(key string, in, cacheRead, out int64, at time.Time) {
		detail := coreusage.Detail{InputTokens: in + cacheRead, CachedTokens: cacheRead, CacheReadTokens: cacheRead, OutputTokens: out, TotalTokens: in + cacheRead + out}
		s.HandleUsage(context.Background(), coreusage.Record{APIKey: key, Provider: "codex", Model: "gpt-6", Detail: detail, RequestedAt: at})
	}
	grant1, _, _ := s.Lookup(secret1)
	record(secret1, 50, 10000, 40, now) // cache reads are free: 90 tokens
	if _, full := s.QuotaExceeded(grant1); full {
		t.Fatal("90 of 100 is not full")
	}
	record(secret1, 10, 0, 0, now)
	ex, full := s.QuotaExceeded(grant1)
	if !full || ex.Owner != "key" || ex.Window != Daily || !ex.ResetAt.Equal(time.Date(2026, 11, 14, 0, 0, 0, 0, time.Local)) {
		t.Fatalf("exceeded = %+v %v", ex, full)
	}
	// Yesterday's usage does not count today, but counts this week.
	now = now.Add(24 * time.Hour)
	if _, full = s.QuotaExceeded(grant1); full {
		t.Fatal("yesterday's usage counted today")
	}
	record(secret2, 900, 0, 0, now)
	grant2, _, _ := s.Lookup(secret2)
	ex, full = s.QuotaExceeded(grant2)
	if !full || ex.Owner != "user" || ex.Window != Weekly || !ex.ResetAt.Equal(time.Date(2026, 11, 16, 0, 0, 0, 0, time.Local)) {
		t.Fatalf("user weekly = %+v %v", ex, full)
	}
	// A deleted key's usage still counts toward its user.
	if err := s.DeleteKey(u.ID, k1.ID); err != nil {
		t.Fatal(err)
	}
	if w := s.UserWindows(u.ID, Limits{Weekly: 1000}); w[1].Used != 1000 {
		t.Fatalf("user weekly used = %d, want 1000", w[1].Used)
	}
	series, err := s.KeySeries(u.ID, "", "7d")
	if err != nil || series.Total.Tokens() != 1000 || series.Total.CacheRead != 10000 || len(series.Models) != 1 {
		t.Fatalf("series = %+v %v", series.Total, err)
	}

	// Usage survives a restart.
	s.Flush()
	s2, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	s2.now = s.now
	if w := s2.UserWindows(u.ID, Limits{}); w[1].Used != 1000 {
		t.Fatalf("after reopening, weekly used = %d", w[1].Used)
	}
}

func authenticate(t *testing.T, path, key string) (*sdkaccess.Result, *sdkaccess.AuthError) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, nil)
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	return accessProvider{}.Authenticate(context.Background(), r)
}

func TestAccessProvider(t *testing.T) {
	s := newStore(t)
	defer UseForTest(s)()
	defer storeBroken.Store(false)

	// Nothing configured: requests pass, as upstream does without any key.
	RegisterAccess(false)
	if res, err := authenticate(t, "/v1/chat/completions", ""); res != nil || err != nil {
		t.Fatalf("no keys anywhere: %v %v", res, err)
	}
	// With a store that could not be read, they do not.
	storeBroken.Store(true)
	if _, err := authenticate(t, "/v1/chat/completions", ""); err == nil {
		t.Fatal("a broken store let a request in")
	}
	storeBroken.Store(false)

	u := mustUser(t, s, "a@example.com")
	k, secret, _ := s.CreateKey(u.ID, KeyPatch{})
	// Users exist and config.yaml has no key: no key is no entry.
	if _, err := authenticate(t, "/v1/chat/completions", ""); err == nil || err.Code != sdkaccess.AuthErrorCodeNoCredentials {
		t.Fatalf("no key with users: %v", err)
	}
	if res, err := authenticate(t, "/v1/chat/completions", secret); err != nil || res.Principal != secret || res.Provider != AccessProviderType {
		t.Fatalf("user key: %v %v", res, err)
	}
	if _, err := authenticate(t, "/v1/chat/completions", "some-config-key"); err == nil || err.Code != sdkaccess.AuthErrorCodeInvalidCredential {
		t.Fatalf("a key the users do not own must be left to the config provider: %v", err)
	}
	for _, path := range []string{"/v1/realtime", "/v1/realtime/client_secrets", "/v1/live", "/v1/alpha/search", "/backend-api/codex/alpha/search"} {
		if _, err := authenticate(t, path, secret); err == nil || err.Code != sdkaccess.AuthErrorCodeDenied {
			t.Errorf("%s: user key not denied: %v", path, err)
		}
	}
	if err := s.DeleteKey(u.ID, k.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := authenticate(t, "/v1/chat/completions", secret); err == nil || err.Code != sdkaccess.AuthErrorCodeDenied {
		t.Fatalf("a deleted key must be denied, not passed on: %v", err)
	}
}

func TestSignInLinkComesOnlyFromTheEnvironment(t *testing.T) {
	t.Setenv(PanelURLEnv, "")
	if link := SignInLink("t"); link != "" {
		t.Fatalf("link without %s: %q", PanelURLEnv, link)
	}
	t.Setenv(PanelURLEnv, "https://skid.example.ts.net:8317/")
	if link := SignInLink("abc"); link != "https://skid.example.ts.net:8317/management.html#/account?token=abc" {
		t.Fatalf("link = %q", link)
	}
	t.Setenv(PanelURLEnv, "javascript:alert(1)")
	if link := SignInLink("abc"); link != "" {
		t.Fatalf("unsafe base accepted: %q", link)
	}
}

func TestUsageOfADeletedKeyStillCounts(t *testing.T) {
	s := newStore(t)
	u, _ := s.CreateUser(UserPatch{Email: ptr("a@example.com"), Limits: &Limits{Daily: 100}})
	k, secret, _ := s.CreateKey(u.ID, KeyPatch{})
	// The key is deleted while its request runs; the usage arrives after.
	if err := s.DeleteKey(u.ID, k.ID); err != nil {
		t.Fatal(err)
	}
	s.HandleUsage(context.Background(), coreusage.Record{APIKey: secret, Provider: "codex", Model: "gpt-6", RequestedAt: s.now(),
		Detail: coreusage.Detail{InputTokens: 150, TotalTokens: 150}})
	if w := s.UserWindows(u.ID, u.Limits); w[0].Used != 150 {
		t.Fatalf("user daily used = %d, want 150", w[0].Used)
	}
	_, next, _ := s.CreateKey(u.ID, KeyPatch{})
	g, _, _ := s.Lookup(next)
	if _, full := s.QuotaExceeded(g); !full {
		t.Fatal("deleting a key reset the user's quota")
	}
}

func TestTheUserCannotEnableAKeyTheAdminDisabled(t *testing.T) {
	s := newStore(t)
	u := mustUser(t, s, "a@example.com")
	k, secret, _ := s.CreateKey(u.ID, KeyPatch{})
	if _, err := s.UpdateKeyAsAdmin(u.ID, k.ID, KeyPatch{Disabled: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateKey(u.ID, k.ID, KeyPatch{Disabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	if _, ok, refused := s.Lookup(secret); ok || !refused {
		t.Fatal("the user enabled a key the admin disabled")
	}
	if _, err := s.UpdateKeyAsAdmin(u.ID, k.ID, KeyPatch{Disabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Lookup(secret); !ok {
		t.Fatal("the admin could not enable the key again")
	}
}

type otherProvider struct{}

func (otherProvider) Identifier() string { return "plugin-test" }
func (otherProvider) Authenticate(context.Context, *http.Request) (*sdkaccess.Result, *sdkaccess.AuthError) {
	return nil, sdkaccess.NewNoCredentialsError()
}

func TestAccessLeavesTheDecisionToAPluginProvider(t *testing.T) {
	defer UseForTest(newStore(t))()
	RegisterAccess(false)
	sdkaccess.RegisterProvider("plugin-test", otherProvider{})
	defer sdkaccess.UnregisterProvider("plugin-test")
	if _, err := authenticate(t, "/v1/chat/completions", ""); err == nil || err.Code != sdkaccess.AuthErrorCodeNotHandled {
		t.Fatalf("with a plugin provider, no keys must not mean open: %v", err)
	}
}

func TestALostStoreNeverOpensSkidWhenKeysAreRequired(t *testing.T) {
	defer UseForTest(newStore(t))()
	RegisterAccess(false)
	t.Setenv(PanelURLEnv, "")
	t.Setenv(RequireKeyEnv, "1")
	if _, err := authenticate(t, "/v1/chat/completions", ""); err == nil || err.Code != sdkaccess.AuthErrorCodeNoCredentials {
		t.Fatalf("SKID_REQUIRE_KEY with an empty store: %v", err)
	}
	t.Setenv(RequireKeyEnv, "")
	t.Setenv(PanelURLEnv, "https://skid.example.ts.net")
	if _, err := authenticate(t, "/v1/chat/completions", ""); err == nil {
		t.Fatal("SKID_PANEL_URL with an empty store let a request in")
	}
}

func TestOverlongScopesAreRefused(t *testing.T) {
	s := newStore(t)
	many := make([]string, maxScopePatterns+1)
	for i := range many {
		many[i] = "model-" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	if _, err := s.CreateUser(UserPatch{Email: ptr("a@example.com"), Scope: &Scope{ExcludedModels: many}}); err == nil {
		t.Fatal("101 excluded models were accepted, which would drop one")
	}
}
