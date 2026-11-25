package management

// The usage hub for skid users (internal/skidusers, FORK.md). T3 Code's usage
// limits read a hub's accounts with GET /v0/management/auth-files and each
// account's usage with POST /v0/management/api-call, sending the hub key as a
// bearer. A user's client key works there too, never on another management
// route:
//
//   - auth-files lists only the codex, claude, xai and antigravity accounts
//     whose provider serves a model the key may use, trimmed to what T3 reads,
//     plus one account per quota window of the key (or its user) that has a
//     limit, answered in Grok's usage shape.
//   - api-call never runs the generic api-call. It builds the request itself:
//     the (method, URL) must be one of the usage requests T3 makes for that
//     account's provider; skid sets every header itself, as T3 does, with the
//     token in Authorization only; the Antigravity body is the account's own
//     project; redirects are not followed; and only the status and body come
//     back. Answers are cached for a minute, so several users' T3 polls do not
//     run into a provider's rate limit.
//   - Any other management route, and reset-quota, refuse a user key.
//
// Any other client credential (a disabled or deleted user key, a session, a
// key in config.yaml) is refused here, so it never counts as a failed
// management login (five of those ban the address).

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/opencodego"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/skidusers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/singleflight"
)

const (
	hubQuotaIndexPrefix = "skid-quota:"
	hubCacheTTL         = time.Minute
	hubMaxResponse      = 1 << 20
)

// hubRequest is one usage request T3 makes for an account of a provider.
type hubRequest struct {
	method, host, path string
	queries            []string // allowed raw queries; "" is none
}

var hubRequests = map[string][]hubRequest{
	"codex": {
		{http.MethodGet, "chatgpt.com", "/backend-api/wham/usage", []string{""}},
		{http.MethodGet, "chatgpt.com", "/backend-api/wham/rate-limit-reset-credits", []string{""}},
	},
	"claude": {
		{http.MethodGet, "api.anthropic.com", "/api/oauth/usage", []string{""}},
	},
	"xai": {
		{http.MethodGet, grokUsageHost, grokUsagePath, []string{"", "format=credits"}},
	},
	"antigravity": {
		{http.MethodPost, "daily-cloudcode-pa.googleapis.com", "/v1internal:retrieveUserQuotaSummary", []string{""}},
		{http.MethodGet, "www.googleapis.com", "/oauth2/v2/userinfo", []string{""}},
	},
}

// claudeUsageUserAgent is the Claude Code user agent T3 sends for Claude's
// usage request.
const claudeUsageUserAgent = "claude-code/2.1.273"

// hubHeaders are the headers of a usage request, set by skid alone, the way
// T3 sends them; the token goes into Authorization afterwards.
func hubHeaders(provider string, auth *coreauth.Auth) http.Header {
	header := http.Header{}
	switch provider {
	case "codex":
		header.Set("Content-Type", "application/json")
		header.Set("OpenAI-Beta", "codex-1")
		header.Set("Originator", "Codex Desktop")
		if id, _ := extractCodexIDTokenClaims(auth)["chatgpt_account_id"].(string); strings.TrimSpace(id) != "" {
			header.Set("Chatgpt-Account-Id", strings.TrimSpace(id))
		}
	case "claude":
		header.Set("anthropic-beta", "oauth-2025-04-20")
		header.Set("User-Agent", claudeUsageUserAgent)
	case "xai":
		version := helps.GetXAIClientVersion()
		header.Set("x-xai-token-auth", "xai-grok-cli")
		header.Set("x-grok-client-version", version)
		header.Set("User-Agent", "grok-cli/"+version)
	case "antigravity":
		header.Set("Content-Type", "application/json")
		header.Set("User-Agent", misc.AntigravityUserAgent())
	}
	return header
}

type hubCacheEntry struct {
	expires time.Time
	status  int
	body    string
}

type hubAnswer struct {
	status int
	body   string
}

var (
	hubFlight  singleflight.Group
	hubCacheMu sync.Mutex
	hubCache   = map[string]hubCacheEntry{}
	// hubTestTransport replaces the outbound transport in tests.
	hubTestTransport http.RoundTripper
)

// SkidHubMiddleware lets a skid user's key read the usage hub and keeps every
// other user credential away from the management routes. It runs before the
// management key check.
func (h *Handler) SkidHubMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := hubBearer(c)
		if token == "" {
			c.Next()
			return
		}
		store := skidusers.Default()
		grant, ok, refused := store.Lookup(token)
		if !ok {
			if refused || strings.HasPrefix(token, skidusers.KeyPrefix) || strings.HasPrefix(token, skidusers.SessionPrefix) || h.HasClientAPIKey(token) {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid management key"})
				return
			}
			c.Next()
			return
		}
		switch c.Request.Method + " " + c.FullPath() {
		case http.MethodGet + " /v0/management/auth-files":
			h.hubAuthFiles(c, grant)
		case http.MethodPost + " /v0/management/api-call":
			h.hubAPICall(c, grant)
		default:
			c.JSON(http.StatusForbidden, gin.H{"error": "a skid user key only reads usage"})
		}
		c.Abort()
	}
}

func hubBearer(c *gin.Context) string {
	if ah := c.GetHeader("Authorization"); ah != "" {
		scheme, token, found := strings.Cut(ah, " ")
		if found && strings.EqualFold(scheme, "bearer") {
			return strings.TrimSpace(token)
		}
		return strings.TrimSpace(ah)
	}
	return strings.TrimSpace(c.GetHeader("X-Management-Key"))
}

// hubProviders are the account providers T3 reads from a hub.
func hubProvider(auth *coreauth.Auth) string {
	if auth == nil {
		return ""
	}
	p := strings.ToLower(strings.TrimSpace(auth.Provider))
	if _, ok := hubRequests[p]; ok {
		return p
	}
	return ""
}

// hubAccount returns the account's trimmed auth-files entry when the key may
// read it: an enabled codex, claude, xai or antigravity account the list
// shows, whose provider serves a model the key may use. auth-files and
// api-call admit accounts by this one test.
// hubScopes are the scopes the key's requests pass: its user's, its own, and
// an access.model-scopes rule that names the key. Rules picked by headers
// alone do not apply: T3 sends its own, not the CLI's.
func (h *Handler) hubScopes(grant skidusers.Grant) []*config.APIKeyModelScope {
	h.mu.Lock()
	cfg := h.cfg
	h.mu.Unlock()
	scopes := []*config.APIKeyModelScope{grant.UserScope, grant.KeyScope}
	if rule := cfg.ModelScopeForKey(grant.Key); rule != nil && len(rule.Keys) > 0 {
		scopes = append(scopes, rule)
	}
	return scopes
}

func (h *Handler) hubAccount(auth *coreauth.Auth, grant skidusers.Grant) gin.H {
	p := hubProvider(auth)
	// OAuth logins only: an API key account's key must never be sent to a
	// first-party usage host it was not made for.
	if p == "" || auth.Disabled || auth.Status == coreauth.StatusDisabled || auth.AuthKind() != coreauth.AuthKindOAuth ||
		!skidusers.ProviderAllowed(p, h.hubScopes(grant)...) {
		return nil
	}
	entry := h.buildAuthFileEntry(auth, authFileQuotaContext{})
	if entry == nil {
		return nil
	}
	return trimHubEntry(entry)
}

func (h *Handler) hubAuthFiles(c *gin.Context, grant skidusers.Grant) {
	files := []gin.H{}
	if h.authManager != nil {
		auths := h.authManager.List()
		for _, auth := range auths {
			if entry := h.hubAccount(auth, grant); entry != nil {
				files = append(files, entry)
			}
		}
		if openCodeGoAsXAI() && !grant.HideOpenCodeGoWindows && skidusers.ProviderAllowed(opencodego.ProviderKey, h.hubScopes(grant)...) {
			for _, entry := range opencodeGoAuthFileEntries(auths, "", "", false, false, time.Now(), true) {
				if entry["provider"] == "xai" {
					files = append(files, trimHubEntry(entry))
				}
			}
		}
	}
	for _, w := range hubQuotaWindows(grant) {
		files = append(files, gin.H{
			"id":         hubQuotaIndexPrefix + string(w.Window),
			"auth_index": hubQuotaIndexPrefix + string(w.Window),
			"provider":   "xai",
			"email":      "skid " + string(w.Window) + " limit",
			"disabled":   false,
		})
	}
	c.JSON(http.StatusOK, gin.H{"files": files})
}

// trimHubEntry keeps what T3 reads of an account.
func trimHubEntry(entry gin.H) gin.H {
	out := gin.H{}
	for _, k := range []string{"id", "auth_index", "provider", "email", "disabled", "project_id"} {
		if v, ok := entry[k]; ok {
			out[k] = v
		}
	}
	if claims, ok := entry["id_token"].(gin.H); ok {
		token := gin.H{}
		for _, k := range []string{"chatgpt_account_id", "plan_type", "chatgpt_plan_type"} {
			if v, ok := claims[k]; ok {
				token[k] = v
			}
		}
		out["id_token"] = token
	}
	return out
}

// hubQuotaWindows returns, for each window with a limit, the fuller of the
// key's and its user's.
func hubQuotaWindows(grant skidusers.Grant) []skidusers.WindowUsage {
	store := skidusers.Default()
	if store == nil {
		return nil
	}
	keyWindows := store.KeyWindows(grant.KeyID, grant.KeyLimits)
	userWindows := store.UserWindows(grant.UserID, grant.UserLimits)
	var out []skidusers.WindowUsage
	for i := range keyWindows {
		best := skidusers.WindowUsage{}
		for _, w := range []skidusers.WindowUsage{keyWindows[i], userWindows[i]} {
			if w.Limit > 0 && (best.Limit == 0 || fraction(w) > fraction(best)) {
				best = w
			}
		}
		if best.Limit > 0 {
			out = append(out, best)
		}
	}
	return out
}

func fraction(w skidusers.WindowUsage) float64 {
	if w.Limit <= 0 {
		return 0
	}
	return float64(w.Used) / float64(w.Limit)
}

type hubAPICallRequest struct {
	AuthIndex string            `json:"auth_index"`
	Method    string            `json:"method"`
	URL       string            `json:"url"`
	Header    map[string]string `json:"header"`
	Data      string            `json:"data"`
	ProxyURL  string            `json:"proxy_url"`
}

func (h *Handler) hubAPICall(c *gin.Context, grant skidusers.Grant) {
	var body hubAPICallRequest
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	if strings.TrimSpace(body.ProxyURL) != "" {
		c.JSON(http.StatusForbidden, gin.H{"error": "proxy_url is not allowed"})
		return
	}
	method := strings.ToUpper(strings.TrimSpace(body.Method))
	target, err := url.Parse(strings.TrimSpace(body.URL))
	if err != nil || target.Scheme != "https" || target.User != nil || target.Fragment != "" {
		c.JSON(http.StatusForbidden, gin.H{"error": "that request is not a usage request"})
		return
	}
	index := strings.TrimSpace(body.AuthIndex)

	// The calling key's own quota windows, in Grok's usage shape.
	if window, ok := strings.CutPrefix(index, hubQuotaIndexPrefix); ok {
		if method != http.MethodGet || !isGrokUsage(target) {
			c.JSON(http.StatusForbidden, gin.H{"error": "that request is not a usage request"})
			return
		}
		for _, w := range hubQuotaWindows(grant) {
			if string(w.Window) == window {
				c.JSON(http.StatusOK, apiCallResponse{StatusCode: http.StatusOK, Body: grokUsageFromQuota(w)})
				return
			}
		}
		c.JSON(http.StatusOK, apiCallResponse{StatusCode: http.StatusNotFound, Body: `{"error":"no such limit"}`})
		return
	}

	// An OpenCode Go key's usage window, listed as an xai account.
	if openCodeGoAsXAI() {
		if goAuth, window, ok := h.openCodeGoXAIAuth(index); ok {
			if method != http.MethodGet || !isGrokUsage(target) || goAuth.Disabled ||
				!skidusers.ProviderAllowed(opencodego.ProviderKey, h.hubScopes(grant)...) {
				c.JSON(http.StatusForbidden, gin.H{"error": "that request is not a usage request"})
				return
			}
			h.serveOpenCodeGoAsGrokUsage(c, goAuth, window, "")
			return
		}
	}

	auth := h.authByIndex(index)
	if auth == nil || opencodego.IsProvider(auth.Provider) || h.hubAccount(auth, grant) == nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "that account is not yours to read"})
		return
	}
	provider := hubProvider(auth)
	if !hubRequestAllowed(provider, method, target) {
		c.JSON(http.StatusForbidden, gin.H{"error": "that request is not a usage request"})
		return
	}

	var payload string
	if method == http.MethodPost {
		// Antigravity's quota summary: the account's own project, nothing else.
		project := strings.TrimSpace(authProjectID(auth))
		if project == "" {
			c.JSON(http.StatusOK, apiCallResponse{StatusCode: http.StatusBadRequest, Body: `{"error":"no project"}`})
			return
		}
		raw, _ := json.Marshal(map[string]string{"project": project})
		payload = string(raw)
	}

	header := hubHeaders(provider, auth)
	// One key per usage request however its URL is spelled (host case, an
	// empty "?"), so no spelling skips the cache.
	cacheKey := auth.ID + "\x00" + method + "\x00" + strings.ToLower(target.Hostname()) + target.EscapedPath() + "?" + target.RawQuery
	if status, cached, ok := hubCacheGet(cacheKey); ok {
		c.JSON(http.StatusOK, apiCallResponse{StatusCode: status, Body: cached})
		return
	}
	// Several users' polls of one account share one upstream call and one
	// token refresh. The call is not tied to the first caller's request.
	result, errDo, _ := hubFlight.Do(cacheKey, func() (any, error) {
		token, errToken := h.resolveTokenForAuth(context.Background(), auth, "")
		if errToken != nil || token == "" {
			return hubAnswer{status: http.StatusBadGateway, body: `{"error":"the account's token is unavailable"}`}, nil
		}
		header.Set("Authorization", "Bearer "+token)
		status, respBody, err := h.hubDo(context.Background(), auth, method, target, header, payload)
		if err != nil {
			return nil, err
		}
		if provider == "antigravity" && method == http.MethodGet {
			respBody = trimUserInfo(respBody)
		}
		if status >= 200 && status < 300 {
			hubCachePut(cacheKey, status, respBody)
		}
		return hubAnswer{status: status, body: respBody}, nil
	})
	if errDo != nil {
		log.WithError(errDo).Debug("skid hub: usage request failed")
		c.JSON(http.StatusBadGateway, gin.H{"error": "request failed"})
		return
	}
	answer := result.(hubAnswer)
	c.JSON(http.StatusOK, apiCallResponse{StatusCode: answer.status, Body: answer.body})
}

func isGrokUsage(u *url.URL) bool {
	return hubRequestAllowed("xai", http.MethodGet, u)
}

func hubRequestAllowed(provider, method string, u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.User != nil || u.Port() != "" {
		return false
	}
	for _, r := range hubRequests[provider] {
		if r.method != method || !strings.EqualFold(u.Hostname(), r.host) || u.EscapedPath() != r.path {
			continue
		}
		for _, q := range r.queries {
			if u.RawQuery == q {
				return true
			}
		}
	}
	return false
}

// hubDo sends the usage request without following redirects. The deadline is
// the management api-call's.
func (h *Handler) hubDo(ctx context.Context, auth *coreauth.Auth, method string, target *url.URL, header http.Header, payload string) (int, string, error) {
	var reader io.Reader
	if payload != "" {
		reader = strings.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), reader)
	if err != nil {
		return 0, "", err
	}
	req.Header = header
	transport := h.apiCallTransport(auth, "")
	if hubTestTransport != nil {
		transport = hubTestTransport
	}
	client := &http.Client{
		Timeout:       defaultAPICallTimeout,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("skid hub: close response body: %v", errClose)
		}
	}()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, hubMaxResponse))
	if err != nil {
		return 0, "", err
	}
	return resp.StatusCode, string(raw), nil
}

// trimUserInfo keeps the account ID T3 fingerprints an Antigravity login by.
func trimUserInfo(body string) string {
	id := ojson.Get(body, "id")
	if !id.Exists() {
		return `{}`
	}
	doc := ojson.NewDoc([]byte(`{}`))
	if doc.Set("id", id.String()) != nil {
		return `{}`
	}
	return string(doc.Bytes())
}

func hubCacheGet(key string) (int, string, bool) {
	hubCacheMu.Lock()
	defer hubCacheMu.Unlock()
	e, ok := hubCache[key]
	if !ok || time.Now().After(e.expires) {
		return 0, "", false
	}
	return e.status, e.body, true
}

func hubCachePut(key string, status int, body string) {
	hubCacheMu.Lock()
	defer hubCacheMu.Unlock()
	now := time.Now()
	for k, e := range hubCache {
		if now.After(e.expires) {
			delete(hubCache, k)
		}
	}
	hubCache[key] = hubCacheEntry{expires: now.Add(hubCacheTTL), status: status, body: body}
}

// grokUsageFromQuota renders a quota window as Grok's billing response, the
// way an OpenCode Go window is rendered.
func grokUsageFromQuota(w skidusers.WindowUsage) string {
	start, _ := skidusers.WindowBounds(w.Window, w.ResetAt.Add(-time.Second))
	periodType := map[skidusers.Window]string{
		skidusers.Daily: "USAGE_PERIOD_TYPE_DAILY", skidusers.Weekly: "USAGE_PERIOD_TYPE_WEEKLY", skidusers.Monthly: "USAGE_PERIOD_TYPE_MONTHLY",
	}[w.Window]
	percent := math.Min(100, math.Round(fraction(w)*1000)/10)
	doc := ojson.NewDoc([]byte(`{}`))
	if doc.Set("config.creditUsagePercent", percent) != nil ||
		doc.Set("config.currentPeriod.type", periodType) != nil ||
		doc.Set("config.currentPeriod.start", start.UTC().Format(time.RFC3339)) != nil ||
		doc.Set("config.currentPeriod.end", w.ResetAt.UTC().Format(time.RFC3339)) != nil {
		return fmt.Sprintf(`{"error":%q}`, "render failed")
	}
	return string(doc.Bytes())
}
