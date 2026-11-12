package management

import (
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
func opencodeGoAuthFileEntries(auths []*coreauth.Auth, name, authIndex string, v8 bool, cooldownsKnown bool, now time.Time) []gin.H {
	if v8 {
		return nil
	}
	var entries []gin.H
	for _, auth := range auths {
		if auth == nil || !opencodego.IsProvider(auth.Provider) || isRuntimeOnlyAuth(auth) {
			continue
		}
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
		if openCodeGoAsXAI() {
			entries = append(entries, opencodeGoAsXAIEntry(entry, len(entries)))
		}
	}
	return entries
}

// opencodeGoAsXAIEntry is the same key listed as an xai account for T3 Code
// (see openCodeGoAsXAIEnv). T3 shows an xai account under Grok, named by its
// email, so the email names the key: "OpenCode Go", then "OpenCode Go 2".
func opencodeGoAsXAIEntry(entry gin.H, count int) gin.H {
	alias := make(gin.H, len(entry)+1)
	for key, value := range entry {
		alias[key] = value
	}
	ordinal := (count + 1) / 2
	email := "OpenCode Go"
	if ordinal > 1 {
		email += " " + strconv.Itoa(ordinal)
	}
	alias["id"] = entry["id"].(string) + ":xai"
	alias["name"] = alias["id"]
	alias["type"] = "xai"
	alias["provider"] = "xai"
	alias["email"] = email
	return alias
}
