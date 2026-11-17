package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/opencodego"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// fakeGo stands in for opencode.ai: Chat Completions, the usage endpoint and
// the model catalog, under Go's real paths.
type fakeGo struct {
	t      *testing.T
	server *httptest.Server

	mu         sync.Mutex
	sessions   []string // x-opencode-session of each completion; "<none>" when absent
	models     []string
	usageCalls int
	completion int    // status the completion endpoint answers with
	refusal    string // error type of a non-200 completion
	usage      string // usage endpoint body
}

func newFakeGo(t *testing.T) *fakeGo {
	t.Helper()
	catalog, errRead := os.ReadFile("../../opencodego/testdata/models.json")
	if errRead != nil {
		t.Fatal(errRead)
	}
	fake := &fakeGo{t: t, completion: http.StatusOK, refusal: "GoUsageLimitError"}
	fake.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		switch r.URL.Path {
		case "/inference/go/v1/models":
			_, _ = w.Write(catalog)
		case "/zen/go/v1/usage":
			fake.usageCalls++
			if r.Header.Get("Authorization") != "Bearer go-key" || fake.usage == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(fake.usage))
		case "/inference/go/openai/v1/chat/completions":
			body, _ := io.ReadAll(r.Body)
			var request struct {
				Model  string `json:"model"`
				Stream bool   `json:"stream"`
			}
			_ = json.Unmarshal(body, &request)
			session := r.Header.Get("X-Opencode-Session")
			if values := r.Header.Values("X-Opencode-Session"); len(values) == 0 {
				session = "<none>"
			}
			fake.sessions = append(fake.sessions, session)
			fake.models = append(fake.models, request.Model)
			if fake.completion != http.StatusOK {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(fake.completion)
				_, _ = fmt.Fprintf(w, `{"type":"error","error":{"type":%q,"message":"limit exceeded"}}`, fake.refusal)
				return
			}
			if request.Stream || r.Header.Get("Accept") == "text/event-stream" {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = fmt.Fprintf(w, "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n", request.Model)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"id":"c1","object":"chat.completion","model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}`, request.Model)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.server.Close)
	return fake
}

func (f *fakeGo) baseURL() string { return f.server.URL + "/inference/go/openai/v1" }

func (f *fakeGo) set(apply func(*fakeGo)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	apply(f)
}

func (f *fakeGo) seen() (sessions, models []string, usageCalls int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sessions...), append([]string(nil), f.models...), f.usageCalls
}

// goAuth is a Go credential as the config synthesizer builds it, including the
// header the generic provider used to copy Claude Code's session into.
func (f *fakeGo) auth(id string) *cliproxyauth.Auth {
	return &cliproxyauth.Auth{ID: id, Provider: opencodego.ProviderKey, Attributes: map[string]string{
		"base_url":                  f.baseURL(),
		"api_key":                   "go-key",
		"compat_name":               opencodego.Name,
		"provider_key":              opencodego.ProviderKey,
		"header:x-opencode-session": "$X-Claude-Code-Session-Id",
	}}
}

func (f *fakeGo) executor(t *testing.T) (*OpenCodeGoExecutor, *opencodego.Tracker) {
	t.Helper()
	catalog := opencodego.NewCatalog()
	if _, errRefresh := catalog.Refresh(context.Background(), f.server.Client(), opencodego.ModelsURL(f.baseURL())); errRefresh != nil {
		t.Fatal(errRefresh)
	}
	tracker := opencodego.NewTracker()
	cfg := &config.Config{}
	return newOpenCodeGoExecutor(NewOpenAICompatExecutor(opencodego.ProviderKey, cfg), cfg, opencodego.ProviderKey, tracker, catalog), tracker
}

func goRequest(model, payload string) cliproxyexecutor.Request {
	return cliproxyexecutor.Request{Model: model, Payload: []byte(payload), Format: sdktranslator.FromString("openai")}
}

func goOptions(headers http.Header, stream bool) cliproxyexecutor.Options {
	return cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("openai"), Headers: headers, Stream: stream}
}

func usageJSON(rolling, weekly string, weeklyReset time.Time) string {
	return fmt.Sprintf(`{"usage":{"rolling":{"status":%q,"percent":10,"resetsAt":%q},"weekly":{"status":%q,"percent":60,"resetsAt":%q},"monthly":{"status":"ok","percent":30,"resetsAt":%q}}}`,
		rolling, time.Now().Add(3*time.Hour).UTC().Format(time.RFC3339), weekly, weeklyReset.UTC().Format(time.RFC3339), time.Now().Add(20*24*time.Hour).UTC().Format(time.RFC3339))
}

const (
	goChat   = `{"model":"kimi-k3","messages":[{"role":"user","content":"Fix the build"}]}`
	goNoUser = `{"model":"kimi-k3","messages":[{"role":"system","content":"You are terse."}]}`
)

// The session header on the wire follows opencodego.SessionID for both
// transports, and replaces the value the entry's configured header would copy.
func TestOpenCodeGoExecutorSendsSession(t *testing.T) {
	fake := newFakeGo(t)
	executor, _ := fake.executor(t)
	auth := fake.auth("go-1")
	claude := "5a0f6c1e-9b7d-4e2a-8c3f-1d2e3f4a5b6c"
	cases := []struct {
		name    string
		headers http.Header
		payload string
		want    string
	}{
		{"claude code subagent", http.Header{"X-Claude-Code-Session-Id": {claude}, "X-Claude-Code-Agent-Id": {"agent-1"}}, goChat, claude},
		{"codex", http.Header{"Session-Id": {"0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"}}, goChat, "0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"},
		{"client value", http.Header{"X-Opencode-Session": {"ses_parent"}, "X-Claude-Code-Session-Id": {claude}}, goChat, "ses_parent"},
		{"conversation hash", nil, goChat, opencodego.SessionID(nil, []byte(goChat), nil, sdktranslator.FromString("openai"))},
		{"no signal", nil, goNoUser, "<none>"},
	}
	for _, stream := range []bool{false, true} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("%s stream=%v", tc.name, stream), func(t *testing.T) {
				before, _, _ := fake.seen()
				var errExec error
				if stream {
					var result *cliproxyexecutor.StreamResult
					result, errExec = executor.ExecuteStream(context.Background(), auth, goRequest("kimi-k3", tc.payload), goOptions(tc.headers, true))
					if errExec == nil {
						for chunk := range result.Chunks {
							if chunk.Err != nil {
								t.Fatal(chunk.Err)
							}
						}
					}
				} else {
					_, errExec = executor.Execute(context.Background(), auth, goRequest("kimi-k3", tc.payload), goOptions(tc.headers, false))
				}
				if errExec != nil {
					t.Fatal(errExec)
				}
				sessions, _, _ := fake.seen()
				if len(sessions) != len(before)+1 || sessions[len(sessions)-1] != tc.want {
					t.Fatalf("x-opencode-session = %v, want %q", sessions[len(before):], tc.want)
				}
			})
		}
	}
	if derived := cases[3].want; derived == "" || derived == "<none>" {
		t.Fatal("the conversation hash case tested nothing")
	}
}

// An exhausted window refuses paid models locally with a cooldown until the
// reset; free models still reach Go.
func TestOpenCodeGoExecutorRefusesExhaustedCredential(t *testing.T) {
	fake := newFakeGo(t)
	executor, tracker := fake.executor(t)
	auth := fake.auth("go-1")
	weeklyReset := time.Now().Add(50 * time.Hour).Truncate(time.Second)
	fake.set(func(f *fakeGo) { f.usage = usageJSON("ok", "rate-limited", weeklyReset) })
	if _, errRefresh := tracker.Refresh(context.Background(), fake.server.Client(), auth.ID, opencodego.UsageURL(fake.baseURL()), "go-key"); errRefresh != nil {
		t.Fatal(errRefresh)
	}

	ctx := logging.WithFreshResponseHeadersHolder(context.Background())
	_, errExec := executor.Execute(ctx, auth, goRequest("kimi-k3", goChat), goOptions(nil, false))
	var limit *opencodego.LimitError
	if !errors.As(errExec, &limit) || limit.StatusCode() != http.StatusTooManyRequests {
		t.Fatalf("error = %v, want a usage-limit 429", errExec)
	}
	if retry := *limit.RetryAfter(); retry < 49*time.Hour || retry > 50*time.Hour {
		t.Fatalf("cooldown = %v, want until the weekly reset", retry)
	}
	if got := logging.GetResponseHeaders(ctx).Get(opencodego.WeeklyResetSignal); got != fmt.Sprint(weeklyReset.Unix()) {
		t.Fatalf("weekly reset signal = %q", got)
	}
	if _, errStream := executor.ExecuteStream(context.Background(), auth, goRequest("kimi-k3", goChat), goOptions(nil, true)); !errors.As(errStream, &limit) {
		t.Fatalf("stream error = %v, want a usage-limit 429", errStream)
	}
	if _, models, _ := fake.seen(); len(models) != 0 {
		t.Fatalf("refused requests reached Go: %v", models)
	}

	if _, errFree := executor.Execute(context.Background(), auth, goRequest("beam-free", strings.Replace(goChat, "kimi-k3", "beam-free", 1)), goOptions(nil, false)); errFree != nil {
		t.Fatalf("free model refused: %v", errFree)
	}
	if _, models, _ := fake.seen(); len(models) != 1 || models[0] != "beam-free" {
		t.Fatalf("Go saw %v, want the free model only", models)
	}
	// Another credential is not affected.
	if _, errOther := executor.Execute(context.Background(), fake.auth("go-2"), goRequest("kimi-k3", goChat), goOptions(nil, false)); errOther != nil {
		t.Fatalf("an unrelated credential was refused: %v", errOther)
	}
}

// Go's own 429 reads the windows at once, so the cooldown runs to the reset
// instead of the default backoff, and the reading reaches the quota record.
func TestOpenCodeGoExecutorUsageLimit429CoolsUntilReset(t *testing.T) {
	fake := newFakeGo(t)
	executor, _ := fake.executor(t)
	auth := fake.auth("go-1")
	rollingLimited := usageJSON("rate-limited", "ok", time.Now().Add(100*time.Hour))
	fake.set(func(f *fakeGo) {
		f.completion = http.StatusTooManyRequests
		f.usage = rollingLimited
	})
	ctx := logging.WithFreshResponseHeadersHolder(context.Background())
	_, errExec := executor.Execute(ctx, auth, goRequest("kimi-k3", goChat), goOptions(nil, false))
	var limit *opencodego.LimitError
	if !errors.As(errExec, &limit) {
		t.Fatalf("error = %v, want a usage-limit 429", errExec)
	}
	if retry := *limit.RetryAfter(); retry < 2*time.Hour || retry > 3*time.Hour {
		t.Fatalf("cooldown = %v, want until the 5-hour window resets", retry)
	}
	if !strings.Contains(errExec.Error(), "GoUsageLimitError") {
		t.Fatalf("Go's refusal was lost: %v", errExec)
	}
	if logging.GetResponseHeaders(ctx).Get("X-Opencode-Go-Rolling-Status") != "rate-limited" {
		t.Fatal("the reading after the 429 was not recorded")
	}

	// A 429 without an exhausted window keeps the generic handling.
	fake.set(func(f *fakeGo) { f.usage = usageJSON("ok", "ok", time.Now().Add(100*time.Hour)) })
	_, errExec = executor.Execute(context.Background(), fake.auth("go-2"), goRequest("kimi-k3", goChat), goOptions(nil, false))
	if errors.As(errExec, &limit) || openCodeGoStatusCode(errExec) != http.StatusTooManyRequests {
		t.Fatalf("plain 429 became %v", errExec)
	}
}

// Another 429, such as a free model's throttle, is not a usage limit even on a
// key whose window is exhausted: it neither reads the windows nor cools the
// model down until the reset.
func TestOpenCodeGoExecutorThrottleIsNotUsageLimit(t *testing.T) {
	fake := newFakeGo(t)
	executor, tracker := fake.executor(t)
	auth := fake.auth("go-1")
	fake.set(func(f *fakeGo) { f.usage = usageJSON("ok", "rate-limited", time.Now().Add(50*time.Hour)) })
	if _, errRefresh := tracker.Refresh(context.Background(), fake.server.Client(), auth.ID, opencodego.UsageURL(fake.baseURL()), "go-key"); errRefresh != nil {
		t.Fatal(errRefresh)
	}
	fake.set(func(f *fakeGo) {
		f.completion = http.StatusTooManyRequests
		f.refusal = "FreeUsageLimitError"
	})
	_, errExec := executor.Execute(context.Background(), auth, goRequest("beam-free", strings.Replace(goChat, "kimi-k3", "beam-free", 1)), goOptions(nil, false))
	var limit *opencodego.LimitError
	if errors.As(errExec, &limit) || openCodeGoStatusCode(errExec) != http.StatusTooManyRequests {
		t.Fatalf("throttle became %v", errExec)
	}
	if _, _, calls := fake.seen(); calls != 1 {
		t.Fatalf("a throttle read the usage windows (%d reads, want the 1 setup read)", calls)
	}
}

// Successful responses carry the last reading as quota signals, and a
// missing reading is fetched in the background.
func TestOpenCodeGoExecutorReportsUsage(t *testing.T) {
	fake := newFakeGo(t)
	executor, tracker := fake.executor(t)
	auth := fake.auth("go-1")
	weeklyReset := time.Now().Add(70 * time.Hour).Truncate(time.Second)
	fake.set(func(f *fakeGo) { f.usage = usageJSON("ok", "ok", weeklyReset) })

	if _, errExec := executor.Execute(context.Background(), auth, goRequest("kimi-k3", goChat), goOptions(nil, false)); errExec != nil {
		t.Fatal(errExec)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, known := tracker.Snapshot(auth.ID); known {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the usage reading was never fetched")
		}
		time.Sleep(10 * time.Millisecond)
	}

	ctx := logging.WithFreshResponseHeadersHolder(context.Background())
	if _, errExec := executor.Execute(ctx, auth, goRequest("kimi-k3", goChat), goOptions(nil, false)); errExec != nil {
		t.Fatal(errExec)
	}
	if got := logging.GetResponseHeaders(ctx).Get(opencodego.WeeklyResetSignal); got != fmt.Sprint(weeklyReset.Unix()) {
		t.Fatalf("weekly reset signal = %q, want %d", got, weeklyReset.Unix())
	}
	if _, _, calls := fake.seen(); calls != 1 {
		t.Fatalf("usage fetched %d times, want once while fresh", calls)
	}
}

func TestOpenCodeGoExecutorForAPIKeyKeepsWrapper(t *testing.T) {
	cfg := &config.Config{}
	executor := NewOpenCodeGoExecutor(opencodego.ProviderKey, cfg)
	scoped, ok := executor.ForAPIKey().(*OpenCodeGoExecutor)
	if !ok || scoped == executor || scoped.inner == executor.inner || scoped.Identifier() != opencodego.ProviderKey {
		t.Fatalf("ForAPIKey = %#v", executor.ForAPIKey())
	}
	if !IsOpenCodeGoExecutor(scoped) || IsOpenCodeGoExecutor(NewOpenAICompatExecutor(opencodego.ProviderKey, cfg)) {
		t.Fatal("IsOpenCodeGoExecutor is wrong")
	}
	if !executor.SupportsApplyPatch() {
		t.Fatal("the inner executor's apply_patch support was lost")
	}
}
