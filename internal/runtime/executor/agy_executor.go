package executor

// skid: the Antigravity provider served through Google's own agy CLI over ACP
// (internal/agy). agy holds the login and makes every call to Google; this
// executor never sends an HTTP request. It replaces AntigravityExecutor, which
// stays in the tree, unregistered, so upstream merges stay clean.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/agy"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// AgyAccountMetadataKey names the agy account (a directory under the agy
// root) that an Antigravity auth record stands for.
const AgyAccountMetadataKey = "agy_account"

// AgyExecutor serves the "antigravity" provider through agy.
type AgyExecutor struct {
	cfg *config.Config
	m   *agy.Manager
}

// NewAgyExecutor returns the Antigravity executor.
func NewAgyExecutor(cfg *config.Config) *AgyExecutor {
	authDir := ""
	if cfg != nil {
		authDir = cfg.AuthDir
	}
	return &AgyExecutor{cfg: cfg, m: agy.Configure(authDir)}
}

func (e *AgyExecutor) Identifier() string { return antigravityAuthType }

// RequestToFormat tells the conductor this executor reads Gemini requests.
func (e *AgyExecutor) RequestToFormat(cliproxyexecutor.Request, cliproxyexecutor.Options) sdktranslator.Format {
	return sdktranslator.FormatGemini
}

func (e *AgyExecutor) PrepareRequest(*http.Request, *cliproxyauth.Auth) error { return nil }

// HttpRequest refuses: agy holds the login, so skid has no token to send.
func (e *AgyExecutor) HttpRequest(context.Context, *cliproxyauth.Auth, *http.Request) (*http.Response, error) {
	return nil, statusErr{code: http.StatusNotImplemented, msg: "antigravity: agy holds the login; skid makes no direct requests to Google"}
}

// Refresh is a no-op: agy refreshes its own login.
func (e *AgyExecutor) Refresh(_ context.Context, auth *cliproxyauth.Auth) (*cliproxyauth.Auth, error) {
	return auth, nil
}

// AgyAccount returns the agy account an auth record names.
func AgyAccount(auth *cliproxyauth.Auth) string {
	if auth == nil || auth.Metadata == nil {
		return ""
	}
	name, _ := auth.Metadata[AgyAccountMetadataKey].(string)
	return strings.TrimSpace(name)
}

func (e *AgyExecutor) account(auth *cliproxyauth.Auth) (string, error) {
	name := AgyAccount(auth)
	if name == "" {
		return "", statusErr{code: http.StatusUnauthorized, credentialScoped: true,
			msg: "antigravity: this login predates skid's agy backend; sign in to Antigravity again from the dashboard"}
	}
	return name, nil
}

// owner scopes agy sessions to the client key, so two keys never share one.
func agyOwner(ctx context.Context) string {
	key := helps.APIKeyFromContext(ctx)
	if key == "" {
		return "local"
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:8])
}

func agyStatusErr(err error) error {
	var ae *agy.Error
	if !errors.As(err, &ae) {
		return statusErr{code: http.StatusBadGateway, msg: err.Error(), cause: err}
	}
	se := statusErr{code: ae.Status, msg: ae.Message}
	if ae.RetryAfter > 0 {
		d := ae.RetryAfter
		se.retryAfter = &d
	}
	switch ae.Status {
	case http.StatusUnauthorized, http.StatusServiceUnavailable:
		se.credentialScoped = true
	case http.StatusBadRequest, http.StatusConflict:
		se.requestScoped = true
	}
	return se
}

// translate turns the client request into a Gemini body and an agy request.
func (e *AgyExecutor) translate(ctx context.Context, req cliproxyexecutor.Request, opts cliproxyexecutor.Options, stream bool) ([]byte, *agy.Request, error) {
	parsed := thinking.ParseSuffix(req.Model)
	baseModel := parsed.ModelName
	from := opts.SourceFormat
	to := sdktranslator.FormatGemini
	original := req.Payload
	if len(opts.OriginalRequest) > 0 {
		original = opts.OriginalRequest
	}
	_, body, err := helps.TranslateRequestPairReturningError(ctx, opts.Headers, e.cfg, from, to, baseModel, original, req.Payload, stream, false)
	if err != nil {
		return nil, nil, err
	}
	areq, err := agy.ParseGemini(body)
	if err != nil {
		return nil, nil, statusErr{code: http.StatusBadRequest, msg: err.Error(), requestScoped: true}
	}
	areq.Model = baseModel
	if parsed.HasSuffix {
		switch level := strings.ToLower(strings.TrimSpace(parsed.RawSuffix)); level {
		case "minimal", "low", "medium", "high", "xhigh", "max":
			areq.Effort = level
		}
	}
	areq.Owner = agyOwner(ctx)
	return body, areq, nil
}

func (e *AgyExecutor) Execute(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (resp cliproxyexecutor.Response, err error) {
	if opts.Alt == "responses/compact" {
		return resp, statusErr{code: http.StatusNotImplemented, msg: "/responses/compact not supported"}
	}
	name, err := e.account(auth)
	if err != nil {
		return resp, err
	}
	baseModel := thinking.ParseSuffix(req.Model).ModelName
	reporter := helps.NewExecutorUsageReporter(ctx, e, baseModel, auth)
	defer reporter.TrackFailure(ctx, &err)

	body, areq, err := e.translate(ctx, req, opts, false)
	if err != nil {
		return resp, err
	}
	cliproxyexecutor.MarkUpstreamAttempt(ctx)
	events, err := e.m.Run(ctx, name, areq)
	if err != nil {
		return resp, agyStatusErr(err)
	}
	var collected []agy.Event
	model := areq.Model
	for ev := range events {
		if ev.Kind == agy.EventError {
			return resp, agyStatusErr(ev.Err)
		}
		if ev.Model != "" {
			model = ev.Model
		}
		collected = append(collected, ev)
	}
	if ctx.Err() != nil {
		return resp, ctx.Err()
	}
	if len(collected) == 0 || collected[len(collected)-1].Kind != agy.EventDone {
		return resp, statusErr{code: http.StatusBadGateway, msg: "antigravity: agy ended the turn without a reply"}
	}
	data := agy.GeminiChunks{Model: model, ResponseID: "agy-" + fmt.Sprint(time.Now().UnixNano())}.Collect(collected)
	reporter.ObserveResponseModel(data)
	responseFormat := cliproxyexecutor.ResponseFormatOrSource(opts)
	var param any
	out := sdktranslator.TranslateNonStream(ctx, sdktranslator.FormatGemini, responseFormat, req.Model, helps.ApplyPatchOriginalRequest(req, opts), body, data, &param)
	if helps.ApplyPatchTranslationError(param) != nil || len(out) == 0 {
		return resp, statusErr{code: http.StatusBadGateway, msg: helps.ApplyPatchUpstreamErrorMessage}
	}
	reporter.Publish(ctx, helps.ParseGeminiUsage(data))
	if responseFormat == sdktranslator.FormatOpenAIResponse {
		out = helps.EnsureResponsesUsageDetails(out)
	}
	return cliproxyexecutor.Response{Payload: out}, nil
}

func (e *AgyExecutor) ExecuteStream(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (_ *cliproxyexecutor.StreamResult, err error) {
	if opts.Alt == "responses/compact" {
		return nil, statusErr{code: http.StatusNotImplemented, msg: "/responses/compact not supported"}
	}
	name, err := e.account(auth)
	if err != nil {
		return nil, err
	}
	baseModel := thinking.ParseSuffix(req.Model).ModelName
	reporter := helps.NewExecutorUsageReporter(ctx, e, baseModel, auth)
	defer reporter.TrackFailure(ctx, &err)

	body, areq, err := e.translate(ctx, req, opts, true)
	if err != nil {
		return nil, err
	}
	cliproxyexecutor.MarkUpstreamAttempt(ctx)
	events, err := e.m.Run(ctx, name, areq)
	if err != nil {
		return nil, agyStatusErr(err)
	}
	// Wait for the first event, so a quota or sign-in failure is an error the
	// conductor can act on before the stream starts.
	var first agy.Event
	select {
	case ev, ok := <-events:
		if !ok {
			return nil, statusErr{code: http.StatusBadGateway, msg: "antigravity: agy ended the turn without a reply"}
		}
		first = ev
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if first.Kind == agy.EventError {
		return nil, agyStatusErr(first.Err)
	}

	from := opts.SourceFormat
	to := sdktranslator.FormatGemini
	responseFormat := cliproxyexecutor.ResponseFormatOrSource(opts)
	original := req.Payload
	if len(opts.OriginalRequest) > 0 {
		original = opts.OriginalRequest
	}
	chunks := agy.GeminiChunks{Model: areq.Model, ResponseID: "agy-" + fmt.Sprint(time.Now().UnixNano())}
	out := make(chan cliproxyexecutor.StreamChunk, 8)
	go func() {
		defer close(out)
		defer reporter.EnsurePublished(ctx)
		claudeInputTokens := helps.NewClaudeInputTokenState(from, to, responseFormat, original)
		var param any
		helps.InitializeApplyPatchStream(ctx, to, responseFormat, req.Model, helps.ApplyPatchOriginalRequest(req, opts), body, &param)
		send := func(payload []byte) bool {
			lines := helps.TranslateStreamWithClaudeInputTokens(ctx, to, responseFormat, req.Model, helps.ApplyPatchOriginalRequest(req, opts), body, payload, &param, claudeInputTokens)
			for i := range lines {
				select {
				case out <- cliproxyexecutor.StreamChunk{Payload: lines[i]}:
				case <-ctx.Done():
					return false
				}
			}
			return true
		}
		fail := func(err error) {
			reporter.PublishFailure(ctx, err)
			select {
			case out <- cliproxyexecutor.StreamChunk{Err: err}:
			case <-ctx.Done():
			}
		}
		done := false
		handle := func(ev agy.Event) bool {
			switch ev.Kind {
			case agy.EventError:
				fail(agyStatusErr(ev.Err))
				return false
			case agy.EventDone:
				done = true
			}
			if ev.Model != "" {
				chunks.Model = ev.Model
			}
			payload := chunks.Chunk(ev)
			if payload == nil {
				return true
			}
			if ev.Kind == agy.EventDone {
				reporter.ObserveResponseModel(payload)
				reporter.Publish(ctx, helps.ParseGeminiUsage(payload))
			}
			return send(bytes.Clone(payload))
		}
		if !handle(first) {
			return
		}
		for ev := range events {
			if !handle(ev) {
				return
			}
		}
		if ctx.Err() != nil {
			return
		}
		if !done {
			fail(statusErr{code: http.StatusBadGateway, msg: "antigravity: agy ended the stream early", streamTruncated: true})
			return
		}
		send([]byte("[DONE]"))
		_ = helps.StopApplyPatchStream(ctx, param, reporter, out, statusErr{code: http.StatusBadGateway, msg: helps.ApplyPatchUpstreamErrorMessage})
	}()
	return &cliproxyexecutor.StreamResult{Headers: http.Header{}, Chunks: out}, nil
}

// CountTokens estimates: agy has no token counter, so this is four
// characters per token over the Gemini request, with images at 1600.
func (e *AgyExecutor) CountTokens(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	body, areq, err := e.translate(ctx, req, opts, false)
	if err != nil {
		return cliproxyexecutor.Response{}, err
	}
	chars := len(areq.System)
	images := 0
	for _, t := range areq.Turns {
		for _, p := range t.Parts {
			chars += len(p.Text) + len(p.Input)
			if p.Kind == agy.PartImage {
				images++
			}
			for _, r := range p.Result {
				chars += len(r.Text)
			}
		}
	}
	for _, t := range areq.Tools {
		chars += len(t.Name) + len(t.Description) + len(t.Schema)
	}
	count := int64(chars/4 + images*1600)
	data := []byte(fmt.Sprintf(`{"totalTokens":%d}`, count))
	_ = body
	respCtx := context.WithValue(ctx, "alt", opts.Alt)
	translated := sdktranslator.TranslateTokenCount(respCtx, sdktranslator.FormatGemini, cliproxyexecutor.ResponseFormatOrSource(opts), count, data)
	return cliproxyexecutor.Response{Payload: translated}, nil
}
