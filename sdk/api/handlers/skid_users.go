package handlers

// skid users (internal/skidusers, FORK.md): before a model request runs, a
// user's key that was disabled or deleted is refused, and so is one whose own
// or whose user's token quota is used up. Refusals use the called API's own
// shapes, the way model scope refusals do.

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/skidusers"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

func userKeyGate(ctx context.Context, entryProtocol string) *interfaces.ErrorMessage {
	store := skidusers.Default()
	if store == nil {
		return nil
	}
	grant, ok, refused := store.Lookup(coreusage.APIKeyFromContext(ctx))
	if refused {
		return userKeyRefusal(entryProtocol, http.StatusUnauthorized, "This skid key was disabled or deleted.")
	}
	if !ok {
		return nil
	}
	if ex, full := store.QuotaExceeded(grant); full {
		whose := "This skid key's"
		if ex.Owner == "user" {
			whose = "Your skid account's"
		}
		return userKeyRefusal(entryProtocol, http.StatusTooManyRequests, fmt.Sprintf(
			"%s %s token limit (%d) is used up. It resets at %s.", whose, ex.Window, ex.Limit, ex.ResetAt.Format(time.RFC3339)))
	}
	return nil
}

// userKeyRefusal answers in each API's own error shape: an invalid key (401)
// or a used-up quota (429). OpenAI's quota error is insufficient_quota, which
// Codex does not retry.
func userKeyRefusal(entryProtocol string, status int, message string) *interfaces.ErrorMessage {
	var body string
	switch entryProtocol {
	case constant.Claude:
		kind := "authentication_error"
		if status == http.StatusTooManyRequests {
			kind = "rate_limit_error"
		}
		body, _ = ojson.Set(`{"type":"error","error":{}}`, "error.type", kind)
		body, _ = ojson.Set(body, "error.message", message)
	case constant.Gemini, constant.GeminiInteractions, constant.Interactions:
		code := "UNAUTHENTICATED"
		if status == http.StatusTooManyRequests {
			code = "RESOURCE_EXHAUSTED"
		}
		body, _ = ojson.Set(`{"error":{}}`, "error.code", status)
		body, _ = ojson.Set(body, "error.status", code)
		body, _ = ojson.Set(body, "error.message", message)
	default:
		code := "invalid_api_key"
		if status == http.StatusTooManyRequests {
			code = "insufficient_quota"
		}
		body, _ = ojson.Set(`{"error":{"param":null}}`, "error.type", code)
		body, _ = ojson.Set(body, "error.code", code)
		body, _ = ojson.Set(body, "error.message", message)
	}
	return &interfaces.ErrorMessage{StatusCode: status, Error: &scopeRefusalError{body: body}}
}
