package management

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/opencodego"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// OpenCodeGoAuthFileProvider is the provider name OpenCode Go keys carry in the
// auth-files list. It is the name OpenCode and T3 Code give Go's credential.
const OpenCodeGoAuthFileProvider = "opencode-go"

// opencodeGoAuthFileEntries lists the native OpenCode Go entry's keys as
// accounts in the legacy GET /v0/management/auth-files list, so a usage
// client that lists a hub's accounts there (T3 Code's usage limits) can read
// each key's usage through api-call, which fills in the key for $TOKEN$.
//
// Go keys are API keys from the config, which the list otherwise leaves out.
// The v8 credentials list keeps leaving them out: the management panel reads
// Go keys from the openai-compatibility config and would show them twice.
// An entry carries the key's ID, auth index and state, never the key.
//
// With xaiAliases, each key is also listed as an xai account for each of its
// usage windows (see openCodeGoAsXAIEnv). The hub for skid user keys asks for
// them; the management list does not, because T3 Code reads Go from its own
// HTTP quota source now (factory's docs/cliproxyapi.md).
func opencodeGoAuthFileEntries(auths []*coreauth.Auth, name, authIndex string, v8 bool, cooldownsKnown bool, now time.Time, xaiAliases bool) []gin.H {
	if v8 {
		return nil
	}
	// The manager lists auths in map order. Number the keys by ID instead, so
	// "OpenCode Go 2" names the same key on every listing.
	goAuths := make([]*coreauth.Auth, 0, len(auths))
	for _, auth := range auths {
		if auth != nil && opencodego.IsProvider(auth.Provider) && !isRuntimeOnlyAuth(auth) {
			goAuths = append(goAuths, auth)
		}
	}
	slices.SortFunc(goAuths, func(a, b *coreauth.Auth) int { return strings.Compare(a.ID, b.ID) })
	var entries []gin.H
	keys := 0
	for _, auth := range goAuths {
		if strings.TrimSpace(authAttribute(auth, "path")) != "" || !matchesAuthFileLookup(auth, name, authIndex) {
			continue
		}
		unavailable, status, statusMessage, nextRetryAfter := reconcileAuthFileCooldownState(auth, now)
		entry := gin.H{
			"id":             auth.ID,
			"auth_index":     lockedAuthIndex(auth),
			"name":           auth.ID,
			"type":           OpenCodeGoAuthFileProvider,
			"provider":       OpenCodeGoAuthFileProvider,
			"label":          auth.Label,
			"account_type":   "api_key",
			"status":         status,
			"status_message": statusMessage,
			"disabled":       auth.Disabled || status == coreauth.StatusDisabled,
			"unavailable":    unavailable,
			"runtime_only":   true,
			"source":         "config",
			"size":           int64(0),
			"success":        auth.Success,
			"failed":         auth.Failed,
			"cooldowns":      nil,
		}
		if !nextRetryAfter.IsZero() {
			entry["next_retry_after"] = nextRetryAfter
		}
		if cooldownsKnown {
			entry["cooldowns"] = coreauth.CooldownSnapshotForAuth(auth, now)
		}
		entries = append(entries, entry)
		keys++
		if xaiAliases && openCodeGoAsXAI() {
			for _, window := range openCodeGoXAIWindows {
				entries = append(entries, opencodeGoAsXAIEntry(entry, keys, window))
			}
		}
	}
	return entries
}

// opencodeGoAsXAIEntry is the same key listed as an xai account for one of its
// usage windows, for T3 Code (see openCodeGoAsXAIEnv). T3 shows one window per
// xai account, under Grok, named by its email, so the email names the key and
// the window: "OpenCode Go 5h", then "OpenCode Go 2 5h" for the second key.
// The auth index is the key's own plus the window, which api-call maps back.
func opencodeGoAsXAIEntry(entry gin.H, ordinal int, window openCodeGoXAIWindow) gin.H {
	alias := make(gin.H, len(entry)+1)
	for key, value := range entry {
		alias[key] = value
	}
	email := "OpenCode Go"
	if ordinal > 1 {
		email += " " + strconv.Itoa(ordinal)
	}
	alias["id"] = entry["id"].(string) + ":xai:" + window.name
	alias["name"] = alias["id"]
	alias["auth_index"] = entry["auth_index"].(string) + openCodeGoXAIIndexSeparator + window.name
	alias["type"] = "xai"
	alias["provider"] = "xai"
	alias["email"] = email + " " + window.label
	return alias
}
