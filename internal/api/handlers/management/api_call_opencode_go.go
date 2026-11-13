package management

import (
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/opencodego"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// openCodeGoAsXAIEnv, when truthy, also lists each OpenCode Go key in the
// legacy auth-files list as three xai accounts, one per Go usage window, and
// answers the Grok usage request T3 Code makes for each with that window. T3's usage view reads
// codex, claude, xai and antigravity accounts from a hub, not opencode-go, so
// this shows Go's usage there until T3 reads opencode-go itself. Temporary:
// unset it once T3 does, or Go shows twice.
const openCodeGoAsXAIEnv = "SKID_T3_OPENCODE_GO_AS_XAI"

// grokUsageHost and grokUsagePath are where T3 reads an xai account's usage:
// https://cli-chat-proxy.grok.com/v1/billing?format=credits.
const (
	grokUsageHost = "cli-chat-proxy.grok.com"
	grokUsagePath = "/v1/billing"
)

// openCodeGoXAIWindow is a Go usage window listed as its own xai account.
// Grok's billing response holds one period; T3 labels WEEKLY and MONTHLY by
// name and any other type "Subscription", with its length and reset.
type openCodeGoXAIWindow struct {
	name       string // the window's name in Go's usage, and the auth index suffix
	label      string // appended to the account's email
	periodType string
	start      func(resetsAt time.Time) time.Time
}

var openCodeGoXAIWindows = []openCodeGoXAIWindow{
	{"rolling", "5h", "USAGE_PERIOD_TYPE_ROLLING", func(t time.Time) time.Time { return t.Add(-5 * time.Hour) }},
	{"weekly", "weekly", "USAGE_PERIOD_TYPE_WEEKLY", func(t time.Time) time.Time { return t.AddDate(0, 0, -7) }},
	{"monthly", "monthly", "USAGE_PERIOD_TYPE_MONTHLY", func(t time.Time) time.Time { return t.AddDate(0, -1, 0) }},
}

// openCodeGoXAIIndexSeparator joins a Go key's auth index and a window name in
// the auth index of that window's xai account.
const openCodeGoXAIIndexSeparator = ":"

// openCodeGoXAIAuth resolves the auth index of a window's xai account to the
// Go key and the window. It reports false for any other index.
func (h *Handler) openCodeGoXAIAuth(authIndex string) (*coreauth.Auth, openCodeGoXAIWindow, bool) {
	keyIndex, name, found := strings.Cut(strings.TrimSpace(authIndex), openCodeGoXAIIndexSeparator)
	if !found {
		return nil, openCodeGoXAIWindow{}, false
	}
	for _, window := range openCodeGoXAIWindows {
		if window.name != name {
			continue
		}
		auth := h.authByIndex(keyIndex)
		if auth == nil || !opencodego.IsProvider(auth.Provider) {
			return nil, openCodeGoXAIWindow{}, false
		}
		return auth, window, true
	}
	return nil, openCodeGoXAIWindow{}, false
}

func openCodeGoAsXAI() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(openCodeGoAsXAIEnv))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// opencodeGoAPICall handles an api-call made with an OpenCode Go key, or with
// a window's xai account, and reports whether it did. A Go key only ever
// reaches its own entry's host: a request elsewhere is refused. An xai
// account only answers T3's Grok usage request, from Go's usage endpoint,
// without the key leaving for Grok.
func (h *Handler) opencodeGoAPICall(c *gin.Context, authIndex string, auth *coreauth.Auth, target *url.URL, requestProxyURL string) bool {
	if auth == nil && openCodeGoAsXAI() {
		goAuth, window, ok := h.openCodeGoXAIAuth(authIndex)
		if !ok {
			return false
		}
		if !strings.EqualFold(target.Hostname(), grokUsageHost) || target.Path != grokUsagePath {
			c.JSON(http.StatusBadRequest, gin.H{"error": "an OpenCode Go usage account only answers Grok's usage request"})
			return true
		}
		h.serveOpenCodeGoAsGrokUsage(c, goAuth, window, requestProxyURL)
		return true
	}
	if auth == nil || !opencodego.IsProvider(auth.Provider) {
		return false
	}
	baseURL := strings.TrimSpace(authAttribute(auth, "base_url"))
	base, errParse := url.Parse(baseURL)
	if errParse != nil || base.Hostname() == "" || !strings.EqualFold(target.Hostname(), base.Hostname()) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "an OpenCode Go key only reaches its own host"})
		return true
	}
	return false
}

// serveOpenCodeGoAsGrokUsage answers with one Go window in the shape of
// Grok's billing response.
func (h *Handler) serveOpenCodeGoAsGrokUsage(c *gin.Context, auth *coreauth.Auth, window openCodeGoXAIWindow, requestProxyURL string) {
	baseURL := strings.TrimSpace(authAttribute(auth, "base_url"))
	client := &http.Client{Transport: h.apiCallTransport(auth, requestProxyURL)}
	usage, errFetch := opencodego.FetchUsage(c.Request.Context(), client, opencodego.UsageURL(baseURL), tokenValueForAuth(auth), time.Now())
	if errFetch != nil {
		c.JSON(http.StatusOK, apiCallResponse{StatusCode: http.StatusBadGateway, Body: `{"error":"OpenCode Go usage is unavailable"}`})
		return
	}
	body, ok := grokUsageFromOpenCodeGo(usage, window)
	if !ok {
		c.JSON(http.StatusOK, apiCallResponse{StatusCode: http.StatusBadGateway, Body: `{"error":"OpenCode Go did not report this window"}`})
		return
	}
	c.JSON(http.StatusOK, apiCallResponse{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       body,
	})
}

// grokUsageFromOpenCodeGo renders one Go window as Grok's
// {"config":{"creditUsagePercent":…,"currentPeriod":{"type":…,"start":…,"end":…}}}.
func grokUsageFromOpenCodeGo(usage opencodego.Usage, want openCodeGoXAIWindow) (string, bool) {
	for _, window := range usage.Windows {
		if window.Name != want.name {
			continue
		}
		doc := ojson.NewDoc([]byte(`{}`))
		if doc.Set("config.creditUsagePercent", window.Percent) != nil ||
			doc.Set("config.currentPeriod.type", want.periodType) != nil ||
			doc.Set("config.currentPeriod.start", want.start(window.ResetsAt).UTC().Format(time.RFC3339)) != nil ||
			doc.Set("config.currentPeriod.end", window.ResetsAt.UTC().Format(time.RFC3339)) != nil {
			return "", false
		}
		return string(doc.Bytes()), true
	}
	return "", false
}
