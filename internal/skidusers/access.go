package skidusers

import (
	"context"
	"net"
	"net/http"
	"os"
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

// RequireKeyEnv, when truthy, makes every request need a key even with no
// user and no key in config.yaml, so a lost skid-users.json never opens skid.
// SKID_PANEL_URL being set (skid serves users) has the same effect.
const RequireKeyEnv = "SKID_REQUIRE_KEY"

func requireKey() bool {
	if strings.TrimSpace(os.Getenv(PanelURLEnv)) != "" || loadOIDCConfig().cliEnabled() {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv(RequireKeyEnv))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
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

// userRoutes are the only client routes a user key may use: each one runs a
// model request through the choke points that apply the user's and key's
// scope and quota (sdk/api/handlers/model_scope.go), or lists models through
// the scope. Every other route, including any a later upstream merge adds, is
// denied to user keys: the Codex realtime, live and alpha-search routes, the
// AI Studio websocket gateway (/v1/ws, where a key would attach as an upstream
// provider), and video generation, which quotas do not meter and whose results
// a user key could not fetch.
var userRoutes = map[string][]string{
	http.MethodGet: {
		"/quota", "/v1/models", "/v1/models/*", "/v1/responses", "/backend-api/codex/responses",
		"/v1beta/models", "/v1beta/models/*",
		"/coding-agent/v1/models", "/coding-agent/v1/credits",
	},
	http.MethodPost: {
		"/v1/chat/completions", "/v1/completions", "/v1/images/generations", "/v1/images/edits",
		"/v1/audio/speech", "/v1/tts", "/v1/messages", "/v1/messages/count_tokens",
		"/v1/responses", "/v1/responses/compact",
		"/backend-api/codex/responses", "/backend-api/codex/responses/compact",
		"/v1beta/models/*", "/v1beta/interactions",
		"/v4/ai/language-model",
	},
}

// UserRouteAllowed reports whether a user key may use method and path.
func UserRouteAllowed(method, path string) bool {
	path = "/" + strings.Trim(path, "/")
	for _, pattern := range userRoutes[method] {
		if prefix, wildcard := strings.CutSuffix(pattern, "/*"); wildcard {
			if strings.HasPrefix(path, prefix+"/") && len(path) > len(prefix)+1 {
				return true
			}
		} else if path == pattern {
			return true
		}
	}
	return false
}

// Authenticate accepts an enabled user key. A disabled or deleted user key is
// denied outright, so a copy left in config.yaml's api-keys cannot get in;
// anything else is left to the other providers.
func (accessProvider) Authenticate(ctx context.Context, r *http.Request) (*sdkaccess.Result, *sdkaccess.AuthError) {
	store := Default()
	if !configHasKeys.Load() && !storeBroken.Load() && !store.HasUsers() && !requireKey() {
		if len(sdkaccess.RegisteredProviders()) > 1 {
			// Another provider (a plugin) decides.
			return nil, sdkaccess.NewNotHandledError()
		}
		// No client key anywhere: let the request in, as upstream does when no
		// provider is registered.
		return nil, nil
	}
	candidates := presentedKeys(r)
	if len(candidates) == 0 {
		return nil, sdkaccess.NewNoCredentialsError()
	}
	refusedAny := false
	for _, c := range candidates {
		if store != nil {
			_, ok, refused := store.Lookup(c.value)
			switch {
			case refused:
				refusedAny = true
				continue
			case ok && (r.URL == nil || !UserRouteAllowed(r.Method, r.URL.Path)):
				return nil, &sdkaccess.AuthError{Code: sdkaccess.AuthErrorCodeDenied, Message: "this route is not available to user keys", StatusCode: http.StatusForbidden}
			case ok:
				return &sdkaccess.Result{Provider: AccessProviderType, Principal: c.value, Metadata: map[string]string{"source": c.source}}, nil
			}
		}
		principal, ok, refused := VerifyOIDCBearer(ctx, c.value)
		switch {
		case refused:
			refusedAny = true
		case ok && !strings.HasPrefix(principal, OIDCAdminPrincipalPrefix) && (r.URL == nil || !UserRouteAllowed(r.Method, r.URL.Path)):
			return nil, &sdkaccess.AuthError{Code: sdkaccess.AuthErrorCodeDenied, Message: "this route is not available to user keys", StatusCode: http.StatusForbidden}
		case ok:
			if store != nil && strings.HasPrefix(principal, OIDCPrincipalPrefix) {
				userID := strings.TrimPrefix(principal, OIDCPrincipalPrefix)
				if recordOIDCRequestClient(store, userID, r) {
					return nil, &sdkaccess.AuthError{Code: sdkaccess.AuthErrorCodeDenied, Message: "OIDC client disabled", StatusCode: http.StatusForbidden}
				}
			}
			return &sdkaccess.Result{Provider: AccessProviderType, Principal: principal, Metadata: map[string]string{"source": c.source, "auth": "oidc"}}, nil
		}
	}
	if refusedAny {
		// A disabled or deleted user key, and no other user key: refused
		// outright, so a copy left in config.yaml cannot get in.
		return nil, &sdkaccess.AuthError{Code: sdkaccess.AuthErrorCodeDenied, Message: "API key disabled", StatusCode: http.StatusForbidden}
	}
	return nil, sdkaccess.NewInvalidCredentialError()
}

// DenyUserKey refuses a request that presents a user key, enabled or not, for
// a route that checks config.yaml's keys itself instead of going through the
// access manager (upstream's /v1/tunnel). It returns nil for any other key.
func DenyUserKey(r *http.Request) *sdkaccess.AuthError {
	if r == nil {
		return nil
	}
	_, err := accessProvider{}.Authenticate(r.Context(), r)
	if err != nil && err.Code == sdkaccess.AuthErrorCodeDenied {
		return err
	}
	return nil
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
	// Trim first, as /v1/tunnel does, so a key it would read is never missed here.
	header = strings.TrimSpace(header)
	scheme, token, found := strings.Cut(header, " ")
	if found && strings.EqualFold(scheme, "bearer") {
		return strings.TrimSpace(token)
	}
	return header
}

func requestClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first, _, _ := strings.Cut(xff, ",")
		if ip := strings.TrimSpace(first); ip != "" {
			return ip
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func inferOSFromUA(ua string) string {
	low := strings.ToLower(ua)
	switch {
	case strings.Contains(low, "windows"):
		return "Windows"
	case strings.Contains(low, "mac os x"), strings.Contains(low, "macintosh"), strings.Contains(low, "darwin"):
		return "macOS"
	case strings.Contains(low, "android"):
		return "Android"
	case strings.Contains(low, "iphone"), strings.Contains(low, "ipad"), strings.Contains(low, "ios"):
		return "iOS"
	case strings.Contains(low, "linux"), strings.Contains(low, "ubuntu"), strings.Contains(low, "fedora"):
		return "Linux"
	default:
		return ""
	}
}

func uaFamily(ua string) string {
	ua = strings.TrimSpace(ua)
	if ua == "" {
		return "unknown"
	}
	first, _, _ := strings.Cut(ua, " ")
	name, _, _ := strings.Cut(first, "/")
	if name == "" {
		return first
	}
	return name
}

func recordOIDCRequestClient(store *Store, userID string, r *http.Request) bool {
	if store == nil || r == nil || userID == "" {
		return false
	}
	ip := requestClientIP(r)
	ua := strings.TrimSpace(r.UserAgent())
	clientID := cleanText(r.Header.Get("X-Skid-Machine-Id"), maxLabelLength)
	label := cleanText(r.Header.Get("X-Skid-Machine"), maxLabelLength)
	kind := strings.TrimSpace(r.Header.Get("X-Skid-Machine-Kind"))
	osName := cleanText(r.Header.Get("X-Skid-OS"), maxOSLength)
	if osName == "" {
		osName = inferOSFromUA(ua)
	}
	if clientID == "" {
		fam := uaFamily(ua)
		clientID = "oidc-" + Hash(ip+"|"+fam)[:12]
		if label == "" {
			if fam != "unknown" && ip != "" {
				label = fam + " (" + ip + ")"
			} else if ip != "" {
				label = ip
			} else {
				label = fam
			}
		}
	}
	return store.RecordOIDCClient(userID, clientID, label, kind, osName, ip, ua)
}
