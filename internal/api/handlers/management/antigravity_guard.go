package management

import (
	"net/url"
	"strings"
)

// antigravityInternalHosts are Google's Cloud Code hosts. Antigravity exposes
// no quota API to external clients, and Google told T3 Code that calling its
// internal APIs can get an account flagged (pingdotgg/t3code#43026). The
// generic api-call refuses every /v1internal: request to them, so no client,
// current or old, can make skid send one with a user's token.
var antigravityInternalHosts = map[string]struct{}{
	"daily-cloudcode-pa.googleapis.com":         {},
	"daily-cloudcode-pa.sandbox.googleapis.com": {},
	"cloudcode-pa.googleapis.com":               {},
}

func isAntigravityInternalURL(u *url.URL) bool {
	if u == nil || (u.Scheme != "https" && u.Scheme != "http") {
		return false
	}
	if _, ok := antigravityInternalHosts[strings.ToLower(u.Hostname())]; !ok {
		return false
	}
	return strings.HasPrefix(u.Path, "/v1internal:")
}
