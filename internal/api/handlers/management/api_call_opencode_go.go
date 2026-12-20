package management

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/opencodego"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// grokUsageHost and grokUsagePath are where T3 reads an xai account's usage:
// https://cli-chat-proxy.grok.com/v1/billing?format=credits.
const (
	grokUsageHost = "cli-chat-proxy.grok.com"
	grokUsagePath = "/v1/billing"
)

// opencodeGoAPICall handles an api-call made with an OpenCode Go key and
// reports whether it refused it. A Go key only ever reaches its own entry's
// host: a request elsewhere is refused.
func (h *Handler) opencodeGoAPICall(c *gin.Context, _ string, auth *coreauth.Auth, target *url.URL, _ string) bool {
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
