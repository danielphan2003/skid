package auth

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/opencodego"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

const codexWeeklyWindowMinutes = 10080

// SoonestResetSelector drains the credential whose weekly quota window resets
// soonest, so subscription quota that is about to expire is spent before quota
// that still has days left.
//
// Credentials are ranked in three tiers:
//  1. Claude/Codex OAuth credentials and OpenCode Go keys whose weekly reset is
//     unknown, because they have not answered since startup or their last
//     known window rolled over before their latest answer. A completed request
//     teaches the selector the window.
//  2. Credentials with a known future weekly reset, soonest first.
//  3. Everything else: other API keys, providers without quota headers, and
//     credentials that answered without reporting a weekly window.
//
// Ties keep the candidate order, which is sorted by ID, so concurrent requests
// stick to one credential instead of fanning out across all of them. Exhausted
// credentials need no special handling: a quota rejection puts them in
// cooldown, and the shared availability filter removes them before ranking.
type SoonestResetSelector struct {
	mu        sync.Mutex
	lastReset map[string]time.Time
}

// Pick selects the available auth whose weekly quota resets soonest.
func (s *SoonestResetSelector) Pick(ctx context.Context, provider, model string, opts cliproxyexecutor.Options, auths []*Auth) (*Auth, error) {
	_ = opts
	now := time.Now()
	available, err := getSelectorAvailableAuths(ctx, auths, provider, model, now)
	if err != nil {
		return nil, err
	}
	available = preferCodexWebsocketAuths(ctx, provider, available)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastReset == nil {
		s.lastReset = make(map[string]time.Time)
	}
	var picked *Auth
	pickedTier, pickedReset := 0, time.Time{}
	for _, candidate := range available {
		tier, reset := s.rankLocked(candidate, now)
		if picked == nil || tier < pickedTier || (tier == pickedTier && reset.Before(pickedReset)) {
			picked, pickedTier, pickedReset = candidate, tier, reset
		}
	}
	return picked, nil
}

// rankLocked returns the tier and weekly reset used to order a candidate.
// Must be called with s.mu held.
func (s *SoonestResetSelector) rankLocked(auth *Auth, now time.Time) (int, time.Time) {
	provider := strings.ToLower(strings.TrimSpace(auth.Provider))
	subscription := (provider == "claude" || provider == "codex") && auth.AuthKind() == AuthKindOAuth
	if !subscription && !opencodego.IsProvider(provider) {
		return 3, time.Time{}
	}
	// A response can omit the window headers, so remember the last weekly reset
	// seen instead of treating a partial snapshot as unknown.
	if reset, ok := weeklyQuotaReset(provider, auth.Quota); ok {
		s.lastReset[auth.ID] = reset
	}
	reset, known := s.lastReset[auth.ID]
	switch {
	case known && reset.After(now):
		return 2, reset
	case known && auth.Quota.ObservedAt.After(reset):
		// Answered since its window rolled over without reporting the new one.
		return 3, time.Time{}
	case known || auth.Quota.ObservedAt.IsZero():
		return 1, time.Time{}
	default:
		return 3, time.Time{}
	}
}

// weeklyQuotaReset extracts the weekly window reset from a passive quota snapshot.
func weeklyQuotaReset(provider string, quota QuotaState) (time.Time, bool) {
	signals := quota.Signals
	if len(signals) == 0 {
		return time.Time{}, false
	}
	if opencodego.IsProvider(provider) {
		// Go reports its windows through the usage endpoint; the executor
		// records the reading with each response (opencodego.Usage.Signals).
		return unixSignal(signals[opencodego.WeeklyResetSignal])
	}
	switch provider {
	case "claude":
		if reset, ok := unixSignal(signals["Anthropic-Ratelimit-Unified-7d-Reset"]); ok {
			return reset, true
		}
		// The Fable bucket shares the weekly schedule and is sometimes the only
		// weekly window a response reports.
		return unixSignal(signals["Anthropic-Ratelimit-Unified-7d_oi-Reset"])
	case "codex":
		// Codex reports up to two windows. Which one is weekly depends on the
		// plan, so identify it by its length.
		for _, window := range []string{"Primary", "Secondary"} {
			prefix := "X-Codex-" + window + "-"
			if minutes, errParse := strconv.Atoi(signals[prefix+"Window-Minutes"]); errParse != nil || minutes != codexWeeklyWindowMinutes {
				continue
			}
			if reset, ok := unixSignal(signals[prefix+"Reset-At"]); ok {
				return reset, true
			}
			after, errParse := strconv.ParseInt(strings.TrimSpace(signals[prefix+"Reset-After-Seconds"]), 10, 64)
			if errParse == nil && after >= 0 && !quota.ObservedAt.IsZero() {
				return quota.ObservedAt.Add(time.Duration(after) * time.Second), true
			}
		}
	}
	return time.Time{}, false
}

// unixSignal parses a reset signal given as Unix seconds or an RFC 3339 timestamp.
func unixSignal(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if seconds, errParse := strconv.ParseInt(raw, 10, 64); errParse == nil {
		return time.Unix(seconds, 0), seconds > 0
	}
	parsed, errParse := time.Parse(time.RFC3339, raw)
	return parsed, errParse == nil
}
