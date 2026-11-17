package skidusers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

const (
	usageFile = "skid-usage.json"
	// Hourly buckets are kept long enough for a monthly window and a 30-day chart.
	usageRetention = 35 * 24 * time.Hour
)

// Bucket is the usage of one key on one model in one hour.
type Bucket struct {
	Requests   int64 `json:"r,omitempty"`
	Input      int64 `json:"in,omitempty"`
	CacheRead  int64 `json:"cr,omitempty"`
	CacheWrite int64 `json:"cw,omitempty"`
	Output     int64 `json:"out,omitempty"`
}

// Tokens are what a quota counts: everything but cache reads.
func (b Bucket) Tokens() int64 { return b.Input + b.CacheWrite + b.Output }

func (b *Bucket) add(o Bucket) {
	b.Requests += o.Requests
	b.Input += o.Input
	b.CacheRead += o.CacheRead
	b.CacheWrite += o.CacheWrite
	b.Output += o.Output
}

type usageData struct {
	// Hours maps key ID -> hour (Unix seconds) -> model -> usage.
	Hours map[string]map[int64]map[string]*Bucket `json:"hours"`
	// Owners maps key ID -> user ID, kept after a key is deleted so its usage
	// still counts toward the user's windows.
	Owners   map[string]string    `json:"owners"`
	LastUsed map[string]time.Time `json:"last_used,omitempty"`
}

type usageBook struct {
	path string
	now  func() time.Time

	mu      sync.Mutex
	writeMu sync.Mutex
	data    usageData
	dirty   bool
}

func openUsageBook(dir string, now func() time.Time) (*usageBook, error) {
	b := &usageBook{path: filepath.Join(dir, usageFile), now: now}
	raw, err := os.ReadFile(b.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("skid users: read %s: %w", usageFile, err)
	default:
		if errUnmarshal := json.Unmarshal(raw, &b.data); errUnmarshal != nil {
			return nil, fmt.Errorf("skid users: parse %s: %w", usageFile, errUnmarshal)
		}
	}
	if b.data.Hours == nil {
		b.data.Hours = map[string]map[int64]map[string]*Bucket{}
	}
	if b.data.Owners == nil {
		b.data.Owners = map[string]string{}
	}
	if b.data.LastUsed == nil {
		b.data.LastUsed = map[string]time.Time{}
	}
	return b, nil
}

func (b *usageBook) setOwner(keyID, userID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.data.Owners[keyID] != userID {
		b.data.Owners[keyID] = userID
		b.dirty = true
	}
}

func (b *usageBook) add(keyID, userID, model string, u Bucket, at time.Time) {
	hour := at.UTC().Truncate(time.Hour).Unix()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data.Owners[keyID] = userID
	if last := b.data.LastUsed[keyID]; at.After(last) {
		b.data.LastUsed[keyID] = at.UTC()
	}
	hours := b.data.Hours[keyID]
	if hours == nil {
		hours = map[int64]map[string]*Bucket{}
		b.data.Hours[keyID] = hours
	}
	models := hours[hour]
	if models == nil {
		models = map[string]*Bucket{}
		hours[hour] = models
	}
	if models[model] == nil {
		models[model] = &Bucket{}
	}
	models[model].add(u)
	b.dirty = true
}

// tokensSince sums the quota tokens of the keys matched by keep since start.
func (b *usageBook) tokensSince(keep func(keyID string) bool, start time.Time) int64 {
	from := start.UTC().Truncate(time.Hour).Unix()
	b.mu.Lock()
	defer b.mu.Unlock()
	var total int64
	for keyID, hours := range b.data.Hours {
		if !keep(keyID) {
			continue
		}
		for hour, models := range hours {
			if hour < from {
				continue
			}
			for _, u := range models {
				total += u.Tokens()
			}
		}
	}
	return total
}

func (b *usageBook) ownedBy(userID string) func(string) bool {
	return func(keyID string) bool { return b.data.Owners[keyID] == userID }
}

func (b *usageBook) lastUsed(keyID string) time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.LastUsed[keyID]
}

func (b *usageBook) flush() {
	// One flush at a time; the write happens outside b.mu, so quota checks
	// never wait on the disk.
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	b.mu.Lock()
	cutoff := b.now().Add(-usageRetention).UTC().Truncate(time.Hour).Unix()
	for keyID, hours := range b.data.Hours {
		for hour := range hours {
			if hour < cutoff {
				delete(hours, hour)
				b.dirty = true
			}
		}
		if len(hours) == 0 {
			delete(b.data.Hours, keyID)
		}
	}
	if !b.dirty {
		b.mu.Unlock()
		return
	}
	raw, err := json.Marshal(b.data)
	b.dirty = err != nil
	b.mu.Unlock()
	if err == nil {
		err = writeFileAtomic(b.path, raw)
	}
	if err != nil {
		log.WithError(err).Warn("skid users: save usage")
		b.mu.Lock()
		b.dirty = true
		b.mu.Unlock()
	}
}

// Point is the usage of a set of keys in one step of a series.
type Point struct {
	Start time.Time `json:"start"`
	Bucket
}

// ModelUsage is one model's total over a range.
type ModelUsage struct {
	Model string `json:"model"`
	Bucket
}

// Series is a usage chart: per-step totals and per-model totals.
type Series struct {
	From   time.Time    `json:"from"`
	Step   string       `json:"step"`
	Points []Point      `json:"points"`
	Models []ModelUsage `json:"models"`
	Total  Bucket       `json:"total"`
}

// series sums the keys matched by keep from `from` to now in steps of step.
func (b *usageBook) series(keep func(string) bool, from time.Time, step time.Duration, stepName string) Series {
	from = from.UTC().Truncate(time.Hour)
	now := b.now().UTC()
	n := int(now.Sub(from)/step) + 1
	out := Series{From: from, Step: stepName, Points: make([]Point, n)}
	for i := range out.Points {
		out.Points[i].Start = from.Add(time.Duration(i) * step)
	}
	byModel := map[string]*Bucket{}
	b.mu.Lock()
	for keyID, hours := range b.data.Hours {
		if !keep(keyID) {
			continue
		}
		for hour, models := range hours {
			at := time.Unix(hour, 0).UTC()
			if at.Before(from) {
				continue
			}
			i := int(at.Sub(from) / step)
			if i >= n {
				continue
			}
			for model, u := range models {
				out.Points[i].add(*u)
				out.Total.add(*u)
				if byModel[model] == nil {
					byModel[model] = &Bucket{}
				}
				byModel[model].add(*u)
			}
		}
	}
	b.mu.Unlock()
	for model, u := range byModel {
		out.Models = append(out.Models, ModelUsage{Model: model, Bucket: *u})
	}
	sort.Slice(out.Models, func(i, j int) bool { return out.Models[i].Tokens() > out.Models[j].Tokens() })
	return out
}

// Window names a quota window.
type Window string

const (
	Daily   Window = "daily"
	Weekly  Window = "weekly"
	Monthly Window = "monthly"
)

// Windows lists the quota windows in order.
var Windows = []Window{Daily, Weekly, Monthly}

func (l Limits) of(w Window) int64 {
	switch w {
	case Daily:
		return l.Daily
	case Weekly:
		return l.Weekly
	case Monthly:
		return l.Monthly
	}
	return 0
}

// WindowBounds returns the start of the window holding now and its reset, in
// skid's local time zone: midnight, Monday midnight, the first of the month.
func WindowBounds(w Window, now time.Time) (start, reset time.Time) {
	now = now.Local()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	switch w {
	case Weekly:
		start = day.AddDate(0, 0, -((int(day.Weekday()) + 6) % 7))
		return start, start.AddDate(0, 0, 7)
	case Monthly:
		start = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
		return start, start.AddDate(0, 1, 0)
	default:
		return day, day.AddDate(0, 0, 1)
	}
}

// WindowUsage is one quota window of a key or user.
type WindowUsage struct {
	Window  Window    `json:"window"`
	Used    int64     `json:"used"`
	Limit   int64     `json:"limit"`
	ResetAt time.Time `json:"reset_at"`
}

func (b *usageBook) windows(keep func(string) bool, limits Limits, now time.Time) []WindowUsage {
	out := make([]WindowUsage, 0, len(Windows))
	for _, w := range Windows {
		start, reset := WindowBounds(w, now)
		out = append(out, WindowUsage{Window: w, Used: b.tokensSince(keep, start), Limit: limits.of(w), ResetAt: reset})
	}
	return out
}

// KeyWindows returns a key's usage in each quota window.
func (s *Store) KeyWindows(keyID string, limits Limits) []WindowUsage {
	return s.usage.windows(func(id string) bool { return id == keyID }, limits, s.now())
}

// UserWindows returns a user's usage, all their keys together, in each window.
func (s *Store) UserWindows(userID string, limits Limits) []WindowUsage {
	return s.usage.windows(s.usage.ownedBy(userID), limits, s.now())
}

// KeyLastUsed returns when a key last made a request skid recorded.
func (s *Store) KeyLastUsed(keyID string) time.Time { return s.usage.lastUsed(keyID) }

// Exceeded is a refused quota: whose window is full and when it resets.
type Exceeded struct {
	Owner   string // "key" or "user"
	Window  Window
	Limit   int64
	ResetAt time.Time
}

// QuotaExceeded reports the first full window of the key or its user.
func (s *Store) QuotaExceeded(g Grant) (Exceeded, bool) {
	now := s.now()
	for _, w := range Windows {
		if limit := g.KeyLimits.of(w); limit > 0 {
			start, reset := WindowBounds(w, now)
			if s.usage.tokensSince(func(id string) bool { return id == g.KeyID }, start) >= limit {
				return Exceeded{Owner: "key", Window: w, Limit: limit, ResetAt: reset}, true
			}
		}
		if limit := g.UserLimits.of(w); limit > 0 {
			start, reset := WindowBounds(w, now)
			if s.usage.tokensSince(s.usage.ownedBy(g.UserID), start) >= limit {
				return Exceeded{Owner: "user", Window: w, Limit: limit, ResetAt: reset}, true
			}
		}
	}
	return Exceeded{}, false
}

// KeySeries returns a usage chart for some of a user's keys (all of them,
// deleted ones included, when keyID is empty).
func (s *Store) KeySeries(userID, keyID, rng string) (Series, error) {
	from, step, name, err := seriesRange(rng, s.now())
	if err != nil {
		return Series{}, err
	}
	keep := s.usage.ownedBy(userID)
	if keyID != "" {
		owner := keep
		keep = func(id string) bool { return id == keyID && owner(id) }
	}
	return s.usage.series(keep, from, step, name), nil
}

func seriesRange(rng string, now time.Time) (time.Time, time.Duration, string, error) {
	switch strings.TrimSpace(rng) {
	case "", "24h":
		return now.Add(-23 * time.Hour), time.Hour, "hour", nil
	case "7d":
		return now.Add(-7*24*time.Hour + time.Hour), 6 * time.Hour, "6h", nil
	case "30d":
		return now.Add(-30*24*time.Hour + time.Hour), 24 * time.Hour, "day", nil
	}
	return time.Time{}, 0, "", fmt.Errorf("%w: range must be 24h, 7d or 30d", ErrInvalid)
}

// HandleUsage records a finished request's tokens against its key when the
// key is a user's (a coreusage plugin). Failed and cancelled requests count
// whatever tokens they reported.
func (s *Store) HandleUsage(_ context.Context, record coreusage.Record) {
	if s == nil || record.APIKey == "" {
		return
	}
	grant, ok, _ := s.Lookup(record.APIKey)
	if !ok {
		// A key disabled mid-request still spent tokens.
		grant, ok = s.ownerOf(record.APIKey)
		if !ok {
			return
		}
	}
	detail := coreusage.EnsureTokenBreakdownForProvider(record.Detail, record.Provider, record.ExecutorType)
	tb := detail.TokenBreakdown
	u := Bucket{
		Requests:   1,
		Input:      tb.Input.UncachedTokens + tb.UnclassifiedTokens,
		CacheRead:  tb.Input.CacheReadTokens,
		CacheWrite: tb.Input.CacheWriteTokens,
		Output:     tb.Output.TotalTokens,
	}
	if record.Failed && u.Tokens() == 0 && u.CacheRead == 0 {
		return
	}
	model := record.Model
	at := record.RequestedAt
	if at.IsZero() {
		at = s.now()
	}
	s.usage.add(grant.KeyID, grant.UserID, model, u, at)
}

// ownerOf finds whose key it is, even after the key or its user was disabled
// or deleted, so a request that was running then still counts.
func (s *Store) ownerOf(key string) (Grant, bool) {
	h := Hash(key)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if idx, found := s.byHash[h]; found {
		return Grant{UserID: s.data.Users[idx[0]].ID, KeyID: s.data.Users[idx[0]].Keys[idx[1]].ID}, true
	}
	if t, deleted := s.tombstones[h]; deleted && t.KeyID != "" {
		return Grant{UserID: t.UserID, KeyID: t.KeyID}, true
	}
	return Grant{}, false
}
