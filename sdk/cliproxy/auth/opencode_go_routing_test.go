package auth

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"

	internallogging "github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/opencodego"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// goKey is an OpenCode Go key as the config synthesizer builds it.
func goKey(id string, weeklyReset time.Time) *Auth {
	auth := &Auth{
		ID:         id,
		Provider:   opencodego.ProviderKey,
		Attributes: map[string]string{"api_key": "go-" + id, "compat_name": opencodego.Name},
	}
	if !weeklyReset.IsZero() {
		auth.Quota = QuotaState{ObservedAt: time.Now(), Signals: map[string]string{
			opencodego.WeeklyResetSignal: strconv.FormatInt(weeklyReset.Unix(), 10),
		}}
	}
	return auth
}

func TestOpenCodeGoQuotaObservation(t *testing.T) {
	if !ProviderSupportsQuotaObservation(opencodego.ProviderKey) {
		t.Fatal("Go keys do not record quota")
	}
	if ProviderSupportsQuotaObservation("openai-compatible-openrouter") {
		t.Fatal("other compatible providers record quota")
	}
	var quota QuotaState
	observed := quota.ObserveResponseHeadersForProvider(opencodego.ProviderKey, http.Header{
		"X-Opencode-Go-Weekly-Reset-At":        {"1794182400"},
		"X-Opencode-Go-Weekly-Status":          {"ok"},
		"Retry-After":                          {"5"},
		"X-Codex-Primary-Reset-At":             {"1"},
		"Anthropic-Ratelimit-Unified-7d-Reset": {"1"},
		"Content-Type":                         {"application/json"},
	}, time.Now())
	if !observed || len(quota.Signals) != 2 || quota.Signals[opencodego.WeeklyResetSignal] != "1794182400" {
		t.Fatalf("signals = %v", quota.Signals)
	}
	// A Go response without a usage reading keeps the last one.
	if quota.ObserveResponseHeadersForProvider(opencodego.ProviderKey, http.Header{"Content-Type": {"text/event-stream"}}, time.Now()) ||
		quota.Signals[opencodego.WeeklyResetSignal] == "" {
		t.Fatal("a response without signals erased the reading")
	}
}

// The executor's reading reaches the credential through MarkResult, the same
// path Claude's and Codex's rate-limit headers take.
func TestOpenCodeGoMarkResultRecordsUsage(t *testing.T) {
	manager := NewManager(nil, nil, nil)
	registered, errRegister := manager.Register(context.Background(), goKey("go-a", time.Time{}))
	if errRegister != nil {
		t.Fatal(errRegister)
	}
	ctx := internallogging.WithResponseHeadersHolder(context.Background())
	internallogging.SetResponseHeaders(ctx, http.Header{"Content-Type": {"application/json"}})
	internallogging.MergeResponseHeaders(ctx, http.Header{opencodego.WeeklyResetSignal: {"1794182400"}})
	manager.MarkResult(ctx, Result{AuthID: registered.ID, Provider: opencodego.ProviderKey, Model: "kimi-k3", Success: true})
	updated, _ := manager.GetByID(registered.ID)
	if updated.Quota.Signals[opencodego.WeeklyResetSignal] != "1794182400" {
		t.Fatalf("recorded signals = %v", updated.Quota.Signals)
	}
}

// Go keys pool like subscriptions: the key whose weekly window resets first
// takes the traffic, keys not yet read come first, and other API keys last.
func TestSoonestResetRanksOpenCodeGoKeys(t *testing.T) {
	now := time.Now()
	selector := &SoonestResetSelector{}
	later := goKey("go-a", now.Add(96*time.Hour))
	sooner := goKey("go-b", now.Add(20*time.Hour))
	other := &Auth{ID: "aaa-other", Provider: "openai-compatible-openrouter", Attributes: map[string]string{"api_key": "x"}}
	if got := pickSoonestReset(t, selector, "mixed", later, sooner, other); got != "go-b" {
		t.Fatalf("Pick() = %q, want go-b (weekly window resets first)", got)
	}
	unread := goKey("go-c", time.Time{})
	if got := pickSoonestReset(t, selector, "mixed", later, sooner, unread, other); got != "go-c" {
		t.Fatalf("Pick() = %q, want go-c (window not read yet)", got)
	}
}

// A key whose window is exhausted cools down until the reset, so its requests
// move to the next key, and it returns once the window has reset.
func TestOpenCodeGoExhaustedKeySitsOutUntilReset(t *testing.T) {
	manager := NewManager(nil, nil, nil)
	now := time.Now()
	soon, errA := manager.Register(context.Background(), goKey("go-a", now.Add(20*time.Hour)))
	later, errB := manager.Register(context.Background(), goKey("go-b", now.Add(90*time.Hour)))
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	retryAfter := 20 * time.Hour
	manager.MarkResult(context.Background(), Result{
		AuthID:     soon.ID,
		Provider:   opencodego.ProviderKey,
		Model:      "kimi-k3",
		Success:    false,
		Error:      &Error{HTTPStatus: http.StatusTooManyRequests, Message: "GoUsageLimitError"},
		RetryAfter: &retryAfter,
	})
	a, _ := manager.GetByID(soon.ID)
	b, _ := manager.GetByID(later.ID)
	selector := &SoonestResetSelector{}
	got, errPick := selector.Pick(context.Background(), opencodego.ProviderKey, "kimi-k3", cliproxyexecutor.Options{}, []*Auth{a, b})
	if errPick != nil || got.ID != later.ID {
		t.Fatalf("Pick() = %v, %v; want the key with quota left", got, errPick)
	}
	state := a.ModelStates["kimi-k3"]
	if state == nil || state.NextRetryAfter.Before(now.Add(19*time.Hour)) {
		t.Fatalf("cooldown = %+v, want until the window resets", state)
	}
	if _, errAvailable := getAvailableAuthsWithPriorityMode([]*Auth{a}, opencodego.ProviderKey, "kimi-k3", now.Add(21*time.Hour), false); errAvailable != nil {
		t.Fatalf("key still out after its reset: %v", errAvailable)
	}
	// Other models on the key, such as Go's free ones, are not cooled down.
	if _, errAvailable := getAvailableAuthsWithPriorityMode([]*Auth{a}, opencodego.ProviderKey, "beam-free", now, false); errAvailable != nil {
		t.Fatalf("free model blocked: %v", errAvailable)
	}
}
