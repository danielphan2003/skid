package auth

import (
	"context"
	"strconv"
	"testing"
	"time"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func soonestResetOAuth(id, provider string, signals map[string]string) *Auth {
	auth := &Auth{
		ID:       id,
		Provider: provider,
		Metadata: map[string]any{"email": id + "@example.com"},
	}
	if signals != nil {
		auth.Quota = QuotaState{ObservedAt: time.Now(), Signals: signals}
	}
	return auth
}

func claudeWeeklyReset(at time.Time) map[string]string {
	return map[string]string{"Anthropic-Ratelimit-Unified-7d-Reset": strconv.FormatInt(at.Unix(), 10)}
}

func pickSoonestReset(t *testing.T, selector *SoonestResetSelector, provider string, auths ...*Auth) string {
	t.Helper()
	got, err := selector.Pick(context.Background(), provider, "", cliproxyexecutor.Options{}, auths)
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	return got.ID
}

func TestSoonestResetSelectorPrefersSoonestWeeklyReset(t *testing.T) {
	t.Parallel()

	now := time.Now()
	selector := &SoonestResetSelector{}
	got := pickSoonestReset(t, selector, "claude",
		soonestResetOAuth("a", "claude", claudeWeeklyReset(now.Add(96*time.Hour))),
		soonestResetOAuth("b", "claude", claudeWeeklyReset(now.Add(13*time.Hour))),
		soonestResetOAuth("c", "claude", claudeWeeklyReset(now.Add(48*time.Hour))),
	)
	if got != "b" {
		t.Fatalf("Pick() = %q, want b (resets soonest)", got)
	}
}

func TestSoonestResetSelectorProbesUnknownCredentialsInOrder(t *testing.T) {
	t.Parallel()

	now := time.Now()
	selector := &SoonestResetSelector{}
	known := soonestResetOAuth("a", "claude", claudeWeeklyReset(now.Add(time.Hour)))
	unknownC := soonestResetOAuth("c", "claude", nil)
	unknownB := soonestResetOAuth("b", "claude", nil)
	for i := 0; i < 3; i++ {
		if got := pickSoonestReset(t, selector, "claude", known, unknownB, unknownC); got != "b" {
			t.Fatalf("Pick() #%d = %q, want b (first unknown credential, sticky)", i, got)
		}
	}

	unknownB.Quota = QuotaState{ObservedAt: now, Signals: claudeWeeklyReset(now.Add(72 * time.Hour))}
	if got := pickSoonestReset(t, selector, "claude", known, unknownB, unknownC); got != "c" {
		t.Fatalf("Pick() = %q, want c (next unknown credential)", got)
	}
}

func TestSoonestResetSelectorRemembersResetAcrossPartialSnapshots(t *testing.T) {
	t.Parallel()

	now := time.Now()
	selector := &SoonestResetSelector{}
	soon := soonestResetOAuth("a", "claude", claudeWeeklyReset(now.Add(2*time.Hour)))
	later := soonestResetOAuth("b", "claude", claudeWeeklyReset(now.Add(50*time.Hour)))
	if got := pickSoonestReset(t, selector, "claude", soon, later); got != "a" {
		t.Fatalf("Pick() = %q, want a", got)
	}

	// A later response omitted the weekly headers.
	soon.Quota = QuotaState{ObservedAt: now, Signals: map[string]string{"Anthropic-Ratelimit-Unified-5h-Utilization": "0.4"}}
	if got := pickSoonestReset(t, selector, "claude", soon, later); got != "a" {
		t.Fatalf("Pick() = %q, want a (remembered weekly reset)", got)
	}
}

func TestSoonestResetSelectorProbesCredentialAfterWindowRolls(t *testing.T) {
	t.Parallel()

	now := time.Now()
	selector := &SoonestResetSelector{}
	rolled := soonestResetOAuth("b", "claude", claudeWeeklyReset(now.Add(-time.Minute)))
	rolled.Quota.ObservedAt = now.Add(-time.Hour)
	pending := soonestResetOAuth("a", "claude", claudeWeeklyReset(now.Add(time.Hour)))
	if got := pickSoonestReset(t, selector, "claude", pending, rolled); got != "b" {
		t.Fatalf("Pick() = %q, want b (window rolled over, reset unknown)", got)
	}
}

func TestSoonestResetSelectorStopsProbingWhenNewWindowIsNotReported(t *testing.T) {
	t.Parallel()

	now := time.Now()
	selector := &SoonestResetSelector{}
	rolled := soonestResetOAuth("a", "claude", claudeWeeklyReset(now.Add(-time.Hour)))
	rolled.Quota.ObservedAt = now.Add(-2 * time.Hour)
	other := soonestResetOAuth("b", "claude", claudeWeeklyReset(now.Add(90*time.Hour)))
	if got := pickSoonestReset(t, selector, "claude", rolled, other); got != "a" {
		t.Fatalf("Pick() = %q, want a (probe after rollover)", got)
	}

	// The probe answered, but without weekly headers.
	rolled.Quota = QuotaState{ObservedAt: now, Signals: map[string]string{"Anthropic-Ratelimit-Unified-5h-Utilization": "0.1"}}
	if got := pickSoonestReset(t, selector, "claude", rolled, other); got != "b" {
		t.Fatalf("Pick() = %q, want b (known reset ranks above a credential that stopped reporting)", got)
	}
}

func TestSoonestResetSelectorFindsCodexWeeklyWindowByLength(t *testing.T) {
	t.Parallel()

	now := time.Now()
	selector := &SoonestResetSelector{}
	// Weekly window reported as primary, with a short secondary resetting sooner.
	primaryWeekly := soonestResetOAuth("a", "codex", map[string]string{
		"X-Codex-Primary-Window-Minutes":   "10080",
		"X-Codex-Primary-Reset-At":         strconv.FormatInt(now.Add(30*time.Hour).Unix(), 10),
		"X-Codex-Secondary-Window-Minutes": "300",
		"X-Codex-Secondary-Reset-At":       strconv.FormatInt(now.Add(time.Hour).Unix(), 10),
	})
	// Weekly window reported as secondary, relative to the observation time.
	secondaryWeekly := soonestResetOAuth("b", "codex", map[string]string{
		"X-Codex-Primary-Window-Minutes":            "300",
		"X-Codex-Primary-Reset-After-Seconds":       "60",
		"X-Codex-Secondary-Window-Minutes":          "10080",
		"X-Codex-Secondary-Reset-After-Seconds":     strconv.Itoa(int((20 * time.Hour).Seconds())),
		"X-Codex-Additional-Spark-Primary-Reset-At": strconv.FormatInt(now.Add(time.Minute).Unix(), 10),
	})
	if got := pickSoonestReset(t, selector, "codex", primaryWeekly, secondaryWeekly); got != "b" {
		t.Fatalf("Pick() = %q, want b (weekly window resets in 20h vs 30h)", got)
	}
}

// The manager's scheduler fast path only implements the built-in strategies, so
// soonest-reset must reach Pick through the manager with and without affinity.
func pickSoonestResetThroughManager(t *testing.T, selector Selector, mixed bool) []string {
	t.Helper()
	now := time.Now()
	manager := NewManager(nil, selector, nil)
	manager.executors["claude"] = schedulerTestExecutor{provider: "claude"}
	for _, auth := range []*Auth{
		soonestResetOAuth("a", "claude", claudeWeeklyReset(now.Add(96*time.Hour))),
		soonestResetOAuth("b", "claude", claudeWeeklyReset(now.Add(13*time.Hour))),
		soonestResetOAuth("c", "claude", claudeWeeklyReset(now.Add(48*time.Hour))),
	} {
		if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
			t.Fatalf("Register() error = %v", errRegister)
		}
	}
	var picks []string
	for i := 0; i < 4; i++ {
		var picked *Auth
		var errPick error
		if mixed {
			picked, _, _, errPick = manager.pickNextMixed(context.Background(), []string{"claude"}, "", cliproxyexecutor.Options{}, nil)
		} else {
			picked, _, errPick = manager.pickNext(context.Background(), "claude", "", cliproxyexecutor.Options{}, nil)
		}
		if errPick != nil {
			t.Fatalf("pick error = %v", errPick)
		}
		picks = append(picks, picked.ID)
	}
	return picks
}

func TestSoonestResetSelectorThroughManager(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		selector func() Selector
		mixed    bool
	}{
		"single":          {selector: func() Selector { return &SoonestResetSelector{} }},
		"mixed":           {selector: func() Selector { return &SoonestResetSelector{} }, mixed: true},
		"single affinity": {selector: func() Selector { return NewSessionAffinitySelector(&SoonestResetSelector{}) }},
	}
	for name, tc := range cases {
		picks := pickSoonestResetThroughManager(t, tc.selector(), tc.mixed)
		for _, id := range picks {
			if id != "b" {
				t.Fatalf("%s: picks = %v, want all b (resets soonest)", name, picks)
			}
		}
	}
}

func TestSoonestResetSelectorRanksAPIKeysLast(t *testing.T) {
	t.Parallel()

	now := time.Now()
	selector := &SoonestResetSelector{}
	apiKey := &Auth{ID: "a", Provider: "claude", Attributes: map[string]string{"api_key": "sk-test"}}
	oauth := soonestResetOAuth("b", "claude", claudeWeeklyReset(now.Add(100*time.Hour)))
	if got := pickSoonestReset(t, selector, "claude", apiKey, oauth); got != "b" {
		t.Fatalf("Pick() = %q, want b (subscription before API key)", got)
	}
	if got := pickSoonestReset(t, selector, "claude", apiKey); got != "a" {
		t.Fatalf("Pick() = %q, want a (API key as overflow)", got)
	}
}
