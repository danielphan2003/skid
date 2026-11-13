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
// legacy auth-files list as an xai account, and answers the Grok usage request
// T3 Code makes for it with the key's weekly Go window. T3's usage view reads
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

func openCodeGoAsXAI() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(openCodeGoAsXAIEnv))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// opencodeGoAPICall handles an api-call made with an OpenCode Go key, and
// reports whether it did. A Go key only ever reaches its own entry's host:
// a request elsewhere is refused, except T3's Grok usage request for the xai
// listing above, which is answered from Go's usage endpoint without the key
// leaving for Grok.
func (h *Handler) opencodeGoAPICall(c *gin.Context, auth *coreauth.Auth, target *url.URL, requestProxyURL string) bool {
	if auth == nil || !opencodego.IsProvider(auth.Provider) {
		return false
	}
	baseURL := strings.TrimSpace(authAttribute(auth, "base_url"))
	if openCodeGoAsXAI() && strings.EqualFold(target.Hostname(), grokUsageHost) && target.Path == grokUsagePath {
		h.serveOpenCodeGoAsGrokUsage(c, auth, baseURL, requestProxyURL)
		return true
	}
	base, errParse := url.Parse(baseURL)
	if errParse != nil || base.Hostname() == "" || !strings.EqualFold(target.Hostname(), base.Hostname()) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "an OpenCode Go key only reaches its own host"})
		return true
	}
	return false
}

// serveOpenCodeGoAsGrokUsage answers in the shape of Grok's billing response,
// which holds one window: Go's weekly window, the one soonest-reset ranks by.
func (h *Handler) serveOpenCodeGoAsGrokUsage(c *gin.Context, auth *coreauth.Auth, baseURL, requestProxyURL string) {
	client := &http.Client{Transport: h.apiCallTransport(auth, requestProxyURL)}
	usage, errFetch := opencodego.FetchUsage(c.Request.Context(), client, opencodego.UsageURL(baseURL), tokenValueForAuth(auth), time.Now())
	if errFetch != nil {
		c.JSON(http.StatusOK, apiCallResponse{StatusCode: http.StatusBadGateway, Body: `{"error":"OpenCode Go usage is unavailable"}`})
		return
	}
	body, ok := grokUsageFromOpenCodeGo(usage)
	if !ok {
		c.JSON(http.StatusOK, apiCallResponse{StatusCode: http.StatusBadGateway, Body: `{"error":"OpenCode Go reported no weekly window"}`})
		return
	}
	c.JSON(http.StatusOK, apiCallResponse{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       body,
	})
}

// grokUsageFromOpenCodeGo renders Go's weekly window as Grok's
// {"config":{"creditUsagePercent":…,"currentPeriod":{"type":"USAGE_PERIOD_TYPE_WEEKLY","start":…,"end":…}}}.
func grokUsageFromOpenCodeGo(usage opencodego.Usage) (string, bool) {
	for _, window := range usage.Windows {
		if window.Name != "weekly" {
			continue
		}
		doc := ojson.NewDoc([]byte(`{}`))
		if doc.Set("config.creditUsagePercent", window.Percent) != nil ||
			doc.Set("config.currentPeriod.type", "USAGE_PERIOD_TYPE_WEEKLY") != nil ||
			doc.Set("config.currentPeriod.start", window.ResetsAt.Add(-7*24*time.Hour).UTC().Format(time.RFC3339)) != nil ||
			doc.Set("config.currentPeriod.end", window.ResetsAt.UTC().Format(time.RFC3339)) != nil {
			return "", false
		}
		return string(doc.Bytes()), true
	}
	return "", false
}
