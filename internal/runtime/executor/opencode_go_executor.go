package executor

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/opencodego"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	log "github.com/sirupsen/logrus"
)

// OpenCodeGoExecutor serves the native OpenCode Go type (internal/opencodego).
// Inference goes through the OpenAI-compatible executor unchanged; around it,
// this executor
//
//   - sets x-opencode-session to the conversation's stable ID (or leaves it
//     out when the client sent nothing that identifies one),
//   - refuses paid models on a credential whose usage window is exhausted,
//     with a 429 that cools it down until the window resets, and
//   - reports the credential's usage windows with each response, which is how
//     the proxy records quota for routing (QuotaState.Signals).
type OpenCodeGoExecutor struct {
	inner    cliproxyauth.ProviderExecutor
	cfg      *config.Config
	provider string
	usage    *opencodego.Tracker
	catalog  *opencodego.Catalog
}

// NewOpenCodeGoExecutor returns the executor for the Go entry's provider key.
func NewOpenCodeGoExecutor(provider string, cfg *config.Config) *OpenCodeGoExecutor {
	return newOpenCodeGoExecutor(NewOpenAICompatExecutor(provider, cfg), cfg, provider, opencodego.DefaultTracker, opencodego.DefaultCatalog)
}

func newOpenCodeGoExecutor(inner cliproxyauth.ProviderExecutor, cfg *config.Config, provider string, usage *opencodego.Tracker, catalog *opencodego.Catalog) *OpenCodeGoExecutor {
	return &OpenCodeGoExecutor{inner: inner, cfg: cfg, provider: strings.ToLower(strings.TrimSpace(provider)), usage: usage, catalog: catalog}
}

// IsOpenCodeGoExecutor reports whether an executor is the native Go executor.
func IsOpenCodeGoExecutor(executor cliproxyauth.ProviderExecutor) bool {
	_, ok := executor.(*OpenCodeGoExecutor)
	return ok
}

// UsesConfig reports whether the executor was built for cfg.
func (e *OpenCodeGoExecutor) UsesConfig(cfg *config.Config) bool { return e != nil && e.cfg == cfg }

// Identifier implements cliproxyauth.ProviderExecutor.
func (e *OpenCodeGoExecutor) Identifier() string { return e.provider }

// ForAPIKey keeps the wrapper around the execution-local view of the inner executor.
func (e OpenCodeGoExecutor) ForAPIKey() cliproxyauth.ProviderExecutor {
	if scoped, ok := e.inner.(cliproxyauth.APIKeyConfigExecutor); ok {
		e.inner = scoped.ForAPIKey()
	}
	return &e
}

// Execute implements cliproxyauth.ProviderExecutor.
func (e *OpenCodeGoExecutor) Execute(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	if errLimit := e.refuseIfLimited(ctx, auth, req.Model); errLimit != nil {
		return cliproxyexecutor.Response{}, errLimit
	}
	resp, errExec := e.inner.Execute(e.withSession(ctx, req, opts), auth, req, opts)
	return resp, e.afterUpstream(ctx, auth, errExec)
}

// ExecuteStream implements cliproxyauth.ProviderExecutor.
func (e *OpenCodeGoExecutor) ExecuteStream(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	if errLimit := e.refuseIfLimited(ctx, auth, req.Model); errLimit != nil {
		return nil, errLimit
	}
	result, errExec := e.inner.ExecuteStream(e.withSession(ctx, req, opts), auth, req, opts)
	return result, e.afterUpstream(ctx, auth, errExec)
}

// CountTokens counts locally; it never reaches Go.
func (e *OpenCodeGoExecutor) CountTokens(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return e.inner.CountTokens(ctx, auth, req, opts)
}

// HttpRequest sends a request with the credential's key, as the inner executor does.
func (e *OpenCodeGoExecutor) HttpRequest(ctx context.Context, auth *cliproxyauth.Auth, req *http.Request) (*http.Response, error) {
	return e.inner.HttpRequest(ctx, auth, req)
}

// PrepareRequest injects the credential's key, as the inner executor does.
func (e *OpenCodeGoExecutor) PrepareRequest(req *http.Request, auth *cliproxyauth.Auth) error {
	if preparer, ok := e.inner.(interface {
		PrepareRequest(*http.Request, *cliproxyauth.Auth) error
	}); ok {
		return preparer.PrepareRequest(req, auth)
	}
	return nil
}

// Refresh implements cliproxyauth.ProviderExecutor; Go keys need none.
func (e *OpenCodeGoExecutor) Refresh(ctx context.Context, auth *cliproxyauth.Auth) (*cliproxyauth.Auth, error) {
	return e.inner.Refresh(ctx, auth)
}

// SupportsApplyPatch reports the inner executor's contract.
func (e *OpenCodeGoExecutor) SupportsApplyPatch() bool {
	support, ok := e.inner.(cliproxyauth.ApplyPatchSupport)
	return ok && support.SupportsApplyPatch()
}

func (e *OpenCodeGoExecutor) withSession(ctx context.Context, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) context.Context {
	payload := opts.OriginalRequest
	if len(payload) == 0 {
		payload = req.Payload
	}
	return opencodego.WithSession(ctx, opencodego.SessionID(opts.Headers, payload, opts.Metadata, opts.SourceFormat))
}

// refuseIfLimited answers for Go when the last reading of the credential
// shows an exhausted window: paid models are refused until it resets. Free
// models stay usable, as they do at Go.
func (e *OpenCodeGoExecutor) refuseIfLimited(ctx context.Context, auth *cliproxyauth.Auth, model string) error {
	if auth == nil {
		return nil
	}
	usage, known := e.usage.Snapshot(auth.ID)
	if !known {
		return nil
	}
	now := e.usage.Now()
	until, limited := usage.LimitedUntil(now)
	if !limited || e.catalog.IsFree(opencodego.ModelsURL(openCodeGoBaseURL(auth)), thinking.ParseSuffix(model).ModelName) {
		return nil
	}
	logging.MergeResponseHeaders(ctx, usage.Signals(now))
	return opencodego.NewLimitError(until, now, nil)
}

// afterUpstream reports the credential's usage windows with the response.
// Go's usage-limit refusal reads them at once, so the credential cools down
// until its window resets rather than for the default backoff. Other 429s
// (throttling, budgets) keep the generic handling.
func (e *OpenCodeGoExecutor) afterUpstream(ctx context.Context, auth *cliproxyauth.Auth, errExec error) error {
	if auth == nil {
		return errExec
	}
	baseURL, apiKey := openCodeGoBaseURL(auth), openCodeGoAPIKey(auth)
	newClient := func() *http.Client { return helps.NewProxyAwareHTTPClient(ctx, e.cfg, auth, 0) }
	if openCodeGoStatusCode(errExec) == http.StatusTooManyRequests && opencodego.IsUsageLimitRefusal(errExec) && apiKey != "" {
		usage, errUsage := e.usage.Refresh(ctx, newClient(), auth.ID, opencodego.UsageURL(baseURL), apiKey)
		if errUsage != nil {
			log.WithField("auth_id", auth.ID).Debugf("opencode go: usage after 429: %v", errUsage)
			return errExec
		}
		now := e.usage.Now()
		logging.MergeResponseHeaders(ctx, usage.Signals(now))
		if until, limited := usage.LimitedUntil(now); limited {
			return opencodego.NewLimitError(until, now, errExec)
		}
		return errExec
	}
	now := e.usage.Now()
	if usage, known := e.usage.Snapshot(auth.ID); known && usage.Fresh(now) {
		logging.MergeResponseHeaders(ctx, usage.Signals(now))
	}
	if apiKey != "" {
		authID := auth.ID
		e.usage.RefreshIfStale(newClient, authID, opencodego.UsageURL(baseURL), apiKey, func(errRefresh error) {
			if errRefresh != nil {
				log.WithField("auth_id", authID).Debugf("opencode go: usage: %v", errRefresh)
			}
		})
	}
	return errExec
}

func openCodeGoBaseURL(auth *cliproxyauth.Auth) string {
	if auth == nil || auth.Attributes == nil {
		return ""
	}
	return strings.TrimSpace(auth.Attributes["base_url"])
}

func openCodeGoAPIKey(auth *cliproxyauth.Auth) string {
	if auth == nil || auth.Attributes == nil {
		return ""
	}
	return strings.TrimSpace(auth.Attributes["api_key"])
}

func openCodeGoStatusCode(err error) int {
	var coder interface{ StatusCode() int }
	if errors.As(err, &coder) {
		return coder.StatusCode()
	}
	return 0
}

var _ cliproxyauth.ProviderExecutor = (*OpenCodeGoExecutor)(nil)
