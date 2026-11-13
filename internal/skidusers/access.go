package skidusers

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

// AccessProviderType names the skid users access provider.
const AccessProviderType = "skid-users"

var (
	defaultStore atomic.Pointer[Store]
	// storeBroken is set when the store could not be read: skid then refuses
	// every key not in config.yaml rather than letting requests in.
	storeBroken  atomic.Bool
	initMu       sync.Mutex
	flushStarted bool
)

// Default returns the store opened by Init, or nil.
func Default() *Store { return defaultStore.Load() }

// UseForTest makes s the default store until the returned func runs.
func UseForTest(s *Store) (restore func()) {
	previous := defaultStore.Swap(s)
	return func() { defaultStore.Store(previous) }
}

// Init opens the store next to the config file, registers its usage plugin
// and starts saving usage every 30 seconds. Calling it again is a no-op.
func Init(configFilePath string) {
	initMu.Lock()
	defer initMu.Unlock()
	if defaultStore.Load() != nil {
		return
	}
	dir := filepath.Dir(configFilePath)
	if configFilePath == "" {
		dir = "."
	}
	store, err := Open(dir)
	if err != nil {
		// Without the store no user key works; every other key still does.
		log.WithError(err).Error("skid users: store unavailable, user keys are refused")
		storeBroken.Store(true)
		return
	}
	defaultStore.Store(store)
	coreusage.RegisterNamedPlugin(AccessProviderType, store)
	if !flushStarted {
		flushStarted = true
		go func() {
			for range time.Tick(30 * time.Second) {
				Default().Flush()
			}
		}()
	}
}

// configHasKeys records whether config.yaml lists any client key.
var configHasKeys atomic.Bool

// RegisterAccess registers the access provider, telling it whether config.yaml
// lists client keys. It is always registered, so moving the last config key
// into a user never leaves skid without a provider, which would let every
// request in.
func RegisterAccess(hasConfigKeys bool) {
	configHasKeys.Store(hasConfigKeys)
	sdkaccess.RegisterProvider(AccessProviderType, accessProvider{})
}

type accessProvider struct{}

func (accessProvider) Identifier() string { return AccessProviderType }

// unscopedRoutes skip model scopes and quotas (they call Codex credentials
// without naming a model), so user keys never reach them.
func unscopedRoute(path string) bool {
	path = strings.TrimRight(path, "/")
	return strings.HasPrefix(path, "/v1/realtime") || path == "/v1/live" || strings.HasPrefix(path, "/v1/live/") ||
		strings.HasSuffix(path, "/alpha/search")
}

// Authenticate accepts an enabled user key. A disabled or deleted user key is
// denied outright, so a copy left in config.yaml's api-keys cannot get in;
// anything else is left to the other providers.
func (accessProvider) Authenticate(_ context.Context, r *http.Request) (*sdkaccess.Result, *sdkaccess.AuthError) {
	store := Default()
	if !configHasKeys.Load() && !storeBroken.Load() && !store.HasUsers() {
		// No client key anywhere: let the request in, as upstream does when no
		// provider is registered.
		return nil, nil
	}
	candidates := presentedKeys(r)
	if len(candidates) == 0 {
		return nil, sdkaccess.NewNoCredentialsError()
	}
	if store == nil {
		return nil, sdkaccess.NewInvalidCredentialError()
	}
	for _, c := range candidates {
		_, ok, refused := store.Lookup(c.value)
		switch {
		case refused:
			return nil, &sdkaccess.AuthError{Code: sdkaccess.AuthErrorCodeDenied, Message: "API key disabled", StatusCode: http.StatusForbidden}
		case ok && r.URL != nil && unscopedRoute(r.URL.Path):
			return nil, &sdkaccess.AuthError{Code: sdkaccess.AuthErrorCodeDenied, Message: "this route is not available to user keys", StatusCode: http.StatusForbidden}
		case ok:
			return &sdkaccess.Result{Provider: AccessProviderType, Principal: c.value, Metadata: map[string]string{"source": c.source}}, nil
		}
	}
	return nil, sdkaccess.NewInvalidCredentialError()
}

type candidate struct{ value, source string }

// presentedKeys reads a client key the way the config provider does.
func presentedKeys(r *http.Request) []candidate {
	var out []candidate
	add := func(v, source string) {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, candidate{v, source})
		}
	}
	add(bearer(r.Header.Get("Authorization")), "authorization")
	add(r.Header.Get("X-Goog-Api-Key"), "x-goog-api-key")
	add(r.Header.Get("X-Api-Key"), "x-api-key")
	if r.URL != nil {
		q := r.URL.Query()
		add(q.Get("key"), "query-key")
		add(q.Get("auth_token"), "query-auth-token")
	}
	return out
}

func bearer(header string) string {
	scheme, token, found := strings.Cut(header, " ")
	if found && strings.EqualFold(scheme, "bearer") {
		return strings.TrimSpace(token)
	}
	return header
}
