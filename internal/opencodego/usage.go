package opencodego

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
)

const (
	// UsageMaxAge is how long a usage snapshot is trusted before it is fetched again.
	UsageMaxAge = 5 * time.Minute
	// usageRetryDelay spaces out fetch attempts for a key whose fetch failed.
	usageRetryDelay = 30 * time.Second
	// usageFetchTimeout bounds one usage request. It is a side request, never
	// the inference connection.
	usageFetchTimeout = 5 * time.Second
	// maxUsageBytes bounds the usage response.
	maxUsageBytes = 64 << 10

	// signalPrefix starts the quota signals a Go response carries (see Signals).
	signalPrefix = "X-Opencode-Go-"
	// WeeklyResetSignal holds the weekly window's reset as Unix seconds.
	WeeklyResetSignal = signalPrefix + "Weekly-Reset-At"
)

// Window is one of Go's usage windows.
type Window struct {
	// Name is "rolling" (5 hours), "weekly" or "monthly".
	Name string
	// Limited is set once Go refuses paid models until ResetsAt.
	Limited bool
	// Percent is the share of the window used, 0 to 100.
	Percent float64
	// ResetsAt is when the window starts over.
	ResetsAt time.Time
}

// Usage is one reading of a key's windows.
type Usage struct {
	Windows   []Window
	FetchedAt time.Time
}

var windowNames = []string{"rolling", "weekly", "monthly"}

// ParseUsage reads a GET /zen/go/v1/usage response:
//
//	{"usage":{"rolling":{"status":"ok","percent":12,"resetsAt":"…"},"weekly":{…},"monthly":{…}}}
//
// Status is "ok" or "rate-limited". A window that is missing or unreadable is
// left out.
func ParseUsage(body []byte, fetchedAt time.Time) (Usage, error) {
	var raw struct {
		Usage map[string]struct {
			Status   string   `json:"status"`
			Percent  *float64 `json:"percent"`
			ResetsAt string   `json:"resetsAt"`
		} `json:"usage"`
	}
	if errUnmarshal := json.Unmarshal(body, &raw); errUnmarshal != nil {
		return Usage{}, fmt.Errorf("opencode go: parse usage: %w", errUnmarshal)
	}
	usage := Usage{FetchedAt: fetchedAt}
	for _, name := range windowNames {
		window, ok := raw.Usage[name]
		if !ok || window.Percent == nil {
			continue
		}
		resetsAt, errTime := time.Parse(time.RFC3339, strings.TrimSpace(window.ResetsAt))
		if errTime != nil {
			continue
		}
		percent := min(max(*window.Percent, 0), 100)
		usage.Windows = append(usage.Windows, Window{
			Name:     name,
			Limited:  strings.EqualFold(strings.TrimSpace(window.Status), "rate-limited") || percent >= 100,
			Percent:  percent,
			ResetsAt: resetsAt,
		})
	}
	if len(usage.Windows) == 0 {
		return Usage{}, fmt.Errorf("opencode go: usage response has no windows")
	}
	return usage, nil
}

// Fresh reports whether the snapshot is recent and no window has rolled over since.
func (u Usage) Fresh(now time.Time) bool {
	if u.FetchedAt.IsZero() || now.Sub(u.FetchedAt) >= UsageMaxAge {
		return false
	}
	for _, window := range u.Windows {
		if !window.ResetsAt.After(now) {
			return false
		}
	}
	return true
}

// LimitedUntil returns when paid models become usable again, if a window is
// exhausted: the latest reset among the exhausted windows.
func (u Usage) LimitedUntil(now time.Time) (time.Time, bool) {
	var until time.Time
	for _, window := range u.Windows {
		if window.Limited && window.ResetsAt.After(now) && window.ResetsAt.After(until) {
			until = window.ResetsAt
		}
	}
	return until, !until.IsZero()
}

// Signals renders the snapshot as response headers, the form in which the
// proxy records a credential's quota (QuotaState.Signals):
// X-Opencode-Go-<Window>-Status, -Used-Percent and -Reset-At.
func (u Usage) Signals(now time.Time) http.Header {
	headers := make(http.Header, 3*len(u.Windows))
	for _, window := range u.Windows {
		if !window.ResetsAt.After(now) {
			continue
		}
		prefix := signalPrefix + strings.ToUpper(window.Name[:1]) + window.Name[1:] + "-"
		status := "ok"
		if window.Limited {
			status = "rate-limited"
		}
		headers.Set(prefix+"Status", status)
		headers.Set(prefix+"Used-Percent", strconv.FormatFloat(window.Percent, 'f', -1, 64))
		headers.Set(prefix+"Reset-At", strconv.FormatInt(window.ResetsAt.Unix(), 10))
	}
	return headers
}

// IsSignalHeader reports whether a response header is a Go quota signal.
func IsSignalHeader(name string) bool {
	return len(name) > len(signalPrefix) && strings.EqualFold(name[:len(signalPrefix)], signalPrefix)
}

// FetchUsage reads a key's windows from url.
func FetchUsage(ctx context.Context, client *http.Client, url, apiKey string, now time.Time) (Usage, error) {
	if url == "" {
		return Usage{}, fmt.Errorf("opencode go: no usage URL")
	}
	if client == nil {
		client = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(ctx, usageFetchTimeout)
	defer cancel()
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if errReq != nil {
		return Usage{}, errReq
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, errDo := client.Do(req)
	if errDo != nil {
		return Usage{}, fmt.Errorf("opencode go: fetch usage: %w", errDo)
	}
	defer func() { _ = resp.Body.Close() }()
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, maxUsageBytes))
	if errRead != nil {
		return Usage{}, fmt.Errorf("opencode go: read usage: %w", errRead)
	}
	if resp.StatusCode != http.StatusOK {
		return Usage{}, fmt.Errorf("opencode go: usage returned status %d", resp.StatusCode)
	}
	return ParseUsage(body, now)
}

type usageEntry struct {
	usage       Usage
	known       bool
	fetching    bool
	lastAttempt time.Time
}

// Tracker keeps each credential's latest usage snapshot.
type Tracker struct {
	mu      sync.Mutex
	entries map[string]*usageEntry
	now     func() time.Time
	fetch   func(ctx context.Context, client *http.Client, url, apiKey string, now time.Time) (Usage, error)
}

// DefaultTracker holds the snapshots of the proxy's Go credentials. It
// outlives executors, which are rebuilt on every config reload.
var DefaultTracker = NewTracker()

// NewTracker returns an empty tracker.
func NewTracker() *Tracker {
	return &Tracker{entries: make(map[string]*usageEntry), now: time.Now, fetch: FetchUsage}
}

// Now returns the tracker's clock.
func (t *Tracker) Now() time.Time { return t.now() }

// Snapshot returns the last snapshot of a credential, if any.
func (t *Tracker) Snapshot(authID string) (Usage, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry, ok := t.entries[authID]
	if !ok || !entry.known {
		return Usage{}, false
	}
	return entry.usage, true
}

// Refresh fetches a credential's windows now and stores them.
func (t *Tracker) Refresh(ctx context.Context, client *http.Client, authID, url, apiKey string) (Usage, error) {
	t.mu.Lock()
	entry := t.entry(authID)
	entry.lastAttempt = t.now()
	t.mu.Unlock()
	usage, errFetch := t.fetch(ctx, client, url, apiKey, t.now())
	t.mu.Lock()
	defer t.mu.Unlock()
	if errFetch != nil {
		return Usage{}, errFetch
	}
	// A slow read that started before the stored one must not replace it.
	if !entry.known || !usage.FetchedAt.Before(entry.usage.FetchedAt) {
		entry.usage, entry.known = usage, true
	}
	return usage, nil
}

// RefreshIfStale starts a background fetch when the snapshot is missing or
// stale, at most one per credential at a time and not more often than every
// usageRetryDelay. newClient builds the HTTP client only when a fetch starts;
// done, when set, runs after the fetch.
func (t *Tracker) RefreshIfStale(newClient func() *http.Client, authID, url, apiKey string, done func(error)) bool {
	now := t.now()
	t.mu.Lock()
	entry := t.entry(authID)
	if entry.fetching || (entry.known && entry.usage.Fresh(now)) || now.Sub(entry.lastAttempt) < usageRetryDelay {
		t.mu.Unlock()
		return false
	}
	entry.fetching = true
	t.mu.Unlock()
	var client *http.Client
	if newClient != nil {
		client = newClient()
	}
	go func() {
		_, errRefresh := t.Refresh(context.Background(), client, authID, url, apiKey)
		t.mu.Lock()
		entry.fetching = false
		t.mu.Unlock()
		if done != nil {
			done(errRefresh)
		}
	}()
	return true
}

// entry returns the credential's entry, creating it. Must be called with t.mu held.
func (t *Tracker) entry(authID string) *usageEntry {
	entry, ok := t.entries[authID]
	if !ok {
		entry = &usageEntry{}
		t.entries[authID] = entry
	}
	return entry
}
