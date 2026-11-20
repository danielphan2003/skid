package handlers

import (
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
)

// antigravityEffortSuffixes are the default-effort variants Antigravity serves a
// Gemini model under, in the order a bare name prefers them.
var antigravityEffortSuffixes = []string{"high", "medium", "low", "xhigh"}

// resolveAntigravityEffortVariant maps a Gemini model name nothing serves to
// the Antigravity variant that does, for example gemini-3.8-flash to
// gemini-3.8-flash-high.
//
// Antigravity names a model by its default effort (-low, -medium, -high,
// -xhigh), and the catalog lists only one of them. The variants are one model: an effort
// the client sends overrides the variant's default (router-for-me/CLIProxyAPI
// #7037). Gemini API clients, such as Antigravity's own ACP runtime with an
// API key, ask for the bare name and send the effort in the body. Resolving
// the bare name here keeps them working as Google adds models, with no alias
// to maintain.
//
// It applies only to gemini-* names that no provider serves, and only when the
// variant is served by Antigravity alone, so it never moves a model between
// subscriptions. The thinking suffix, if any, is kept. It returns "" when no
// variant applies.
func resolveAntigravityEffortVariant(parsed thinking.SuffixResult) (string, []string) {
	base := strings.TrimSpace(parsed.ModelName)
	lower := strings.ToLower(base)
	if !strings.HasPrefix(lower, "gemini-") {
		return "", nil
	}
	for _, suffix := range antigravityEffortSuffixes {
		if strings.HasSuffix(lower, "-"+suffix) {
			return "", nil
		}
	}
	for _, suffix := range antigravityEffortSuffixes {
		variant := base + "-" + suffix
		providers := util.GetProviderName(variant)
		if len(providers) != 1 || !strings.EqualFold(providers[0], "antigravity") {
			continue
		}
		if parsed.HasSuffix {
			variant += "(" + parsed.RawSuffix + ")"
		}
		return variant, providers
	}
	return "", nil
}
