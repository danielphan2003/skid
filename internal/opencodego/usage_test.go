package opencodego

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// usageSample is the shape GET /zen/go/v1/usage returns (as recorded for the
// dashboard's Go card), with the weekly window exhausted.
const usageSample = `{"usage":{
  "rolling":{"status":"ok","percent":40,"resetsAt":"2026-11-06T17:00:00.000Z"},
  "weekly":{"status":"rate-limited","percent":100,"resetsAt":"2026-11-09T00:00:00.000Z"},
  "monthly":{"status":"ok","percent":55.5,"resetsAt":"2026-12-03T20:30:29.000Z"}}}`

var usageNow = time.Date(2026, 11, 6, 15, 0, 0, 0, time.UTC)

func TestParseUsage(t *testing.T) {
	usage, errParse := ParseUsage([]byte(usageSample), usageNow)
	if errParse != nil {
		t.Fatal(errParse)
	}
	if len(usage.Windows) != 3 || usage.Windows[0].Name != "rolling" || usage.Windows[1].Name != "weekly" || usage.Windows[2].Name != "monthly" {
		t.Fatalf("windows = %+v", usage.Windows)
	}
	if !usage.Windows[1].Limited || usage.Windows[0].Limited || usage.Windows[2].Percent != 55.5 {
		t.Fatalf("windows = %+v", usage.Windows)
	}
	for name, body := range map[string]string{
		"not json":    `nope`,
		"error body":  `{"type":"error","error":{"type":"AuthError","message":"Unauthorized"}}`,
		"no windows":  `{"usage":{}}`,
		"bad windows": `{"usage":{"weekly":{"percent":"lots","resetsAt":"soon"}}}`,
	} {
		if _, errParse := ParseUsage([]byte(body), usageNow); errParse == nil {
			t.Errorf("%s: no error", name)
		}
	}
	clamped, _ := ParseUsage([]byte(`{"usage":{"rolling":{"status":"ok","percent":140,"resetsAt":"2026-11-06T17:00:00Z"}}}`), usageNow)
	if clamped.Windows[0].Percent != 100 || !clamped.Windows[0].Limited {
		t.Fatalf("a window past 100%% is %+v", clamped.Windows[0])
	}
}

func TestUsageLimitedUntil(t *testing.T) {
	usage, _ := ParseUsage([]byte(usageSample), usageNow)
	until, limited := usage.LimitedUntil(usageNow)
	if !limited || !until.Equal(time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("LimitedUntil = %v, %v", until, limited)
	}
	// Two exhausted windows: usable again only once both have reset.
	usage.Windows[0].Limited = true
	if until, _ = usage.LimitedUntil(usageNow); !until.Equal(time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("LimitedUntil with two windows = %v", until)
	}
	// After the weekly reset the reading no longer limits anything.
	if _, limited = usage.LimitedUntil(time.Date(2026, 11, 9, 0, 0, 1, 0, time.UTC)); limited {
		t.Fatal("a window that has reset still limits")
	}
	ok, _ := ParseUsage([]byte(`{"usage":{"weekly":{"status":"ok","percent":10,"resetsAt":"2026-11-09T00:00:00Z"}}}`), usageNow)
	if _, limited = ok.LimitedUntil(usageNow); limited {
		t.Fatal("an ok window limits")
	}
}

func TestUsageSignals(t *testing.T) {
	usage, _ := ParseUsage([]byte(usageSample), usageNow)
	signals := usage.Signals(usageNow)
	want := map[string]string{
		"X-Opencode-Go-Rolling-Status":       "ok",
		"X-Opencode-Go-Rolling-Used-Percent": "40",
		"X-Opencode-Go-Weekly-Status":        "rate-limited",
		"X-Opencode-Go-Weekly-Reset-At":      "1794182400",
		"X-Opencode-Go-Monthly-Used-Percent": "55.5",
	}
	for name, value := range want {
		if got := signals.Get(name); got != value {
			t.Errorf("%s = %q, want %q", name, got, value)
		}
	}
	if len(signals) != 9 {
		t.Errorf("got %d signals, want 9", len(signals))
	}
	for name := range signals {
		if !IsSignalHeader(name) {
			t.Errorf("%s is not recognised as a signal", name)
		}
	}
	if IsSignalHeader("X-Opencode-Session") || IsSignalHeader("X-Codex-Primary-Reset-At") {
		t.Error("IsSignalHeader matches other headers")
	}
	// A window past its reset is left out rather than reported stale.
	if late := usage.Signals(time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)); late.Get("X-Opencode-Go-Rolling-Status") != "" || late.Get(WeeklyResetSignal) == "" {
		t.Fatalf("signals after the rolling reset = %v", late)
	}
}

func TestUsageFresh(t *testing.T) {
	usage, _ := ParseUsage([]byte(usageSample), usageNow)
	if !usage.Fresh(usageNow.Add(UsageMaxAge - time.Second)) {
		t.Fatal("a new reading is stale")
	}
	if usage.Fresh(usageNow.Add(UsageMaxAge)) {
		t.Fatal("an old reading is fresh")
	}
	if usage.Fresh(time.Date(2026, 11, 6, 17, 0, 0, 0, time.UTC)) {
		t.Fatal("a reading whose window reset is fresh")
	}
}

func TestFetchUsage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/zen/go/v1/usage" || r.Header.Get("Authorization") != "Bearer go-key" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"AuthError","message":"Unauthorized"}}`))
			return
		}
		_, _ = w.Write([]byte(usageSample))
	}))
	defer server.Close()
	url := UsageURL(server.URL + "/inference/go/openai/v1")
	usage, errFetch := FetchUsage(context.Background(), server.Client(), url, "go-key", usageNow)
	if errFetch != nil || len(usage.Windows) != 3 || !usage.FetchedAt.Equal(usageNow) {
		t.Fatalf("FetchUsage = %+v, %v", usage, errFetch)
	}
	if _, errFetch = FetchUsage(context.Background(), server.Client(), url, "wrong", usageNow); errFetch == nil {
		t.Fatal("a 401 gave no error")
	}
}

func TestTrackerRefreshIfStale(t *testing.T) {
	now := usageNow
	var mu sync.Mutex
	var calls atomic.Int32
	fail := false
	release := make(chan struct{})
	tracker := NewTracker()
	tracker.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	tracker.fetch = func(_ context.Context, _ *http.Client, _, apiKey string, at time.Time) (Usage, error) {
		calls.Add(1)
		<-release
		mu.Lock()
		defer mu.Unlock()
		if fail {
			return Usage{}, context.DeadlineExceeded
		}
		return ParseUsage([]byte(usageSample), at)
	}
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	refresh := func() (bool, chan error) {
		done := make(chan error, 1)
		return tracker.RefreshIfStale(nil, "auth-1", "http://go.test/zen/go/v1/usage", "go-key", func(err error) { done <- err }), done
	}

	started, done := refresh()
	if !started {
		t.Fatal("a missing reading did not start a fetch")
	}
	if again, _ := refresh(); again {
		t.Fatal("a second fetch started while one was running")
	}
	release <- struct{}{}
	if errDone := <-done; errDone != nil {
		t.Fatal(errDone)
	}
	if _, known := tracker.Snapshot("auth-1"); !known {
		t.Fatal("the fetched reading was not stored")
	}
	if again, _ := refresh(); again {
		t.Fatal("a fresh reading was fetched again")
	}

	advance(UsageMaxAge)
	mu.Lock()
	fail = true
	mu.Unlock()
	started, done = refresh()
	if !started {
		t.Fatal("a stale reading did not start a fetch")
	}
	release <- struct{}{}
	if errDone := <-done; errDone == nil {
		t.Fatal("the failed fetch reported no error")
	}
	if usage, known := tracker.Snapshot("auth-1"); !known || !usage.FetchedAt.Equal(usageNow) {
		t.Fatal("a failed fetch dropped the last reading")
	}
	if again, _ := refresh(); again {
		t.Fatal("a failed fetch was retried at once")
	}
	advance(usageRetryDelay)
	if again, _ := refresh(); !again {
		t.Fatal("a failed fetch was never retried")
	}
	release <- struct{}{}
	if calls.Load() != 3 {
		t.Fatalf("fetched %d times, want 3", calls.Load())
	}
}

// A read that started before the stored one, but finished after it, does not
// replace it: the read after a 429 must not be undone by a slow background read.
func TestTrackerKeepsNewestReading(t *testing.T) {
	tracker := NewTracker()
	limited, _ := ParseUsage([]byte(usageSample), usageNow.Add(time.Minute))
	stale, _ := ParseUsage([]byte(`{"usage":{"weekly":{"status":"ok","percent":10,"resetsAt":"2026-11-09T00:00:00Z"}}}`), usageNow)
	readings := map[string]Usage{"new": limited, "old": stale}
	tracker.fetch = func(_ context.Context, _ *http.Client, url, _ string, _ time.Time) (Usage, error) {
		return readings[url], nil
	}
	if _, errRefresh := tracker.Refresh(context.Background(), nil, "auth-1", "new", "k"); errRefresh != nil {
		t.Fatal(errRefresh)
	}
	if _, errRefresh := tracker.Refresh(context.Background(), nil, "auth-1", "old", "k"); errRefresh != nil {
		t.Fatal(errRefresh)
	}
	got, _ := tracker.Snapshot("auth-1")
	if _, isLimited := got.LimitedUntil(usageNow); !isLimited || !got.FetchedAt.Equal(limited.FetchedAt) {
		t.Fatalf("snapshot = %+v, want the newer, limited reading", got)
	}
}
