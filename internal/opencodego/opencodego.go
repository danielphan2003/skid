// Package opencodego turns an openai-compatibility entry named "opencode-go"
// into a native OpenCode Go upstream.
//
// The entry keeps everything the generic provider already does: its keys, the
// dashboard that edits them, and Chat Completions translation. On top of that:
//
//   - its model list comes from Go's catalog (models.go), so the config needs
//     none;
//   - every request carries a stable x-opencode-session for its conversation
//     when the client gave one (session.go);
//   - Go's 5-hour, weekly and monthly usage windows (usage.go) feed cooldown,
//     and the weekly reset feeds the soonest-reset routing strategy.
//
// Several keys in the entry pool like OAuth credentials do: each key is its own
// credential, ranked and cooled down on its own windows.
package opencodego

import (
	"net/url"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

const (
	// Name is the openai-compatibility entry name that selects the native type.
	Name = "opencode-go"
	// ProviderKey is the internal provider key of the entry's credentials,
	// as util.OpenAICompatibleProviderKey derives it from Name.
	ProviderKey = "openai-compatible-" + Name
	// SessionHeader carries the conversation ID Go routes and caches by.
	SessionHeader = "X-Opencode-Session"
)

// IsEntry reports whether an openai-compatibility entry is the native Go type.
func IsEntry(compat *config.OpenAICompatibility) bool {
	return compat != nil && strings.EqualFold(strings.TrimSpace(compat.Name), Name)
}

// IsProvider reports whether a credential's provider key belongs to Go.
func IsProvider(provider string) bool {
	return strings.EqualFold(strings.TrimSpace(provider), ProviderKey)
}

// ModelsURL returns Go's model catalog for a Chat Completions base URL:
// https://opencode.ai/inference/go/openai/v1 lists its models at
// https://opencode.ai/inference/go/v1/models. A base URL of another shape
// lists them under itself.
func ModelsURL(baseURL string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return ""
	}
	if root, ok := strings.CutSuffix(base, "/openai/v1"); ok {
		return root + "/v1/models"
	}
	return base + "/models"
}

// UsageURL returns the usage endpoint on the base URL's origin:
// https://opencode.ai/zen/go/v1/usage for Go's own base URL.
func UsageURL(baseURL string) string {
	parsed, errParse := url.Parse(strings.TrimSpace(baseURL))
	if errParse != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host + "/zen/go/v1/usage"
}
