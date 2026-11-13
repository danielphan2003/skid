package handlers

// skid users (internal/skidusers, FORK.md): before a model request runs, a
// user's key that was disabled or deleted is refused, and so is one whose own
// or whose user's token quota is used up. Refusals use the called API's own
// shapes, the way model scope refusals do.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/MoeForge/moego/ojson"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/skidusers"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

// denyAllScope allows no model: no provider or owner is named "\x00".
var denyAllScope = &internalconfig.APIKeyModelScope{Providers: []string{"\x00"}}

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
	quota := status == http.StatusTooManyRequests
	var doc *ojson.Doc
	var err error
	switch entryProtocol {
	case constant.Claude:
		kind := "authentication_error"
		if quota {
			kind = "rate_limit_error"
		}
		doc = ojson.NewDocString(`{"type":"error","error":{}}`)
		err = errors.Join(doc.Set("error.type", kind), doc.Set("error.message", message))
	case constant.Gemini, constant.GeminiInteractions, constant.Interactions:
		code := "UNAUTHENTICATED"
		if quota {
			code = "RESOURCE_EXHAUSTED"
		}
		doc = ojson.NewDocString(`{"error":{}}`)
		err = errors.Join(doc.Set("error.code", status), doc.Set("error.status", code), doc.Set("error.message", message))
	default:
		code := "invalid_api_key"
		if quota {
			code = "insufficient_quota"
		}
		doc = ojson.NewDocString(`{"error":{"param":null}}`)
		err = errors.Join(doc.Set("error.type", code), doc.Set("error.code", code), doc.Set("error.message", message))
	}
	body := doc.String()
	if err != nil {
		body = `{"error":{"message":"request refused"}}`
	}
	return &interfaces.ErrorMessage{StatusCode: status, Error: &scopeRefusalError{body: body}}
}
