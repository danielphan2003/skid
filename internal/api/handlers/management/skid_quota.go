package management

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/opencodego"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/skidusers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

const (
	quotaUpstreamTimeout    = 6 * time.Second
	quotaAntigravityTimeout = 15 * time.Second
	quotaAntigravityMaxOut  = 256 * 1024
)

type quotaWindow struct {
	ID          string  `json:"id"`
	Kind        string  `json:"kind"`
	Label       string  `json:"label"`
	UsedPercent float64 `json:"usedPercent"`
	ResetsAt    string  `json:"resetsAt,omitempty"`
	UsedTokens  *int64  `json:"usedTokens,omitempty"`
	LimitTokens *int64  `json:"limitTokens,omitempty"`
}

type quotaAccount struct {
	ID      string        `json:"id"`
	Label   string        `json:"label"`
	Windows []quotaWindow `json:"windows"`
}

// UserQuota is T3 Code's HTTP usage source (GET /quota). It accepts a skid
// user's client key or OIDC bearer token and returns version 1 quota JSON
// containing the caller's own token usage/limits plus one account per upstream
// subscription allowed by the caller's effective scope.
func (h *Handler) UserQuota(c *gin.Context) {
	store := skidusers.Default()
	if store == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "user store is not ready"})
		return
	}
	token := quotaBearer(c.GetHeader("Authorization"))
	var grant skidusers.Grant
	var ok, refused bool
	if token != "" && !strings.HasPrefix(token, skidusers.OIDCPrincipalPrefix) {
		grant, ok, refused = store.Lookup(token)
		if !ok && !refused {
			if principal, oidcOK, oidcRefused := skidusers.VerifyOIDCBearer(c.Request.Context(), token); oidcOK && !oidcRefused && strings.HasPrefix(principal, skidusers.OIDCPrincipalPrefix) {
				grant, ok, _ = store.Lookup(principal)
			}
		}
	}
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid API key"})
		return
	}
	c.Header("Cache-Control", "no-store")

	accounts := []quotaAccount{
		buildUserTokenQuotaAccount(store, grant),
	}
	accounts = append(accounts, h.subscriptionQuotaAccounts(grant)...)
	c.JSON(http.StatusOK, gin.H{"version": 1, "accounts": accounts})
}

func quotaBearer(header string) string {
	scheme, token, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

func buildUserTokenQuotaAccount(store *skidusers.Store, grant skidusers.Grant) quotaAccount {
	keyWindows := store.KeyWindows(grant.KeyID, grant.KeyLimits)
	userWindows := store.UserWindows(grant.UserID, grant.UserLimits)
	windows := make([]quotaWindow, 0, len(keyWindows))
	for i, keyWindow := range keyWindows {
		best := keyWindow
		if i < len(userWindows) {
			userWindow := userWindows[i]
			if userWindow.Limit > 0 && (best.Limit == 0 || fraction(userWindow) > fraction(best)) {
				best = userWindow
			} else if best.Limit <= 0 && userWindow.Limit <= 0 {
				// Without either limit, report the user's aggregate usage rather
				// than only the key used to authenticate this request.
				best = userWindow
			}
		}
		id := string(best.Window)
		kind := id
		if kind != "session" && kind != "weekly" && kind != "monthly" {
			kind = "other"
		}
		used := best.Used
		w := quotaWindow{
			ID:         id,
			Kind:       kind,
			Label:      strings.ToUpper(id[:1]) + id[1:],
			UsedTokens: &used,
			ResetsAt:   best.ResetAt.UTC().Format(time.RFC3339),
		}
		if best.Limit > 0 {
			limit := best.Limit
			w.UsedPercent = clampQuotaPercent(100 * float64(best.Used) / float64(best.Limit))
			w.LimitTokens = &limit
		}
		windows = append(windows, w)
	}
	return quotaAccount{
		ID:      grant.KeyID,
		Label:   "Token usage",
		Windows: windows,
	}
}

type quotaSubTarget struct {
	provider string
	auth     *coreauth.Auth
}

func quotaProviderOrder(provider string) int {
	switch provider {
	case "claude":
		return 0
	case "codex":
		return 1
	case "antigravity":
		return 2
	case "xai":
		return 3
	case opencodego.ProviderKey:
		return 4
	default:
		return 99
	}
}

func quotaProviderLabel(provider string, ordinal int) string {
	base := provider
	switch provider {
	case "claude":
		base = "Claude"
	case "codex":
		base = "Codex"
	case "antigravity":
		base = "Antigravity"
	case "xai":
		base = "Grok"
	case opencodego.ProviderKey:
		base = "OpenCode Go"
	}
	if ordinal <= 1 {
		return base
	}
	return fmt.Sprintf("%s %d", base, ordinal)
}

func antigravityUsageBinary() string {
	return strings.TrimSpace(os.Getenv("SKID_AGY_BIN"))
}

// quotaSubID returns a stable account ID that never exposes account emails or
// auth filenames to other skid users.
func quotaSubID(provider, authID string) string {
	sum := sha256.Sum256([]byte(provider + "\x00" + authID))
	return provider + "-" + hex.EncodeToString(sum[:6])
}

func (h *Handler) subscriptionQuotaAccounts(grant skidusers.Grant) []quotaAccount {
	if h == nil || h.authManager == nil {
		return nil
	}
	scopes := h.hubScopes(grant)
	goAllowed := skidusers.ProviderAllowed(opencodego.ProviderKey, scopes...)
	antigravityAllowed := antigravityUsageBinary() != "" && skidusers.ProviderAllowed("antigravity", scopes...)

	var targets []quotaSubTarget
	for _, auth := range h.authManager.List() {
		if auth == nil || auth.Disabled || auth.Status == coreauth.StatusDisabled {
			continue
		}
		if opencodego.IsProvider(auth.Provider) {
			if goAllowed {
				targets = append(targets, quotaSubTarget{provider: opencodego.ProviderKey, auth: auth})
			}
			continue
		}
		if strings.EqualFold(strings.TrimSpace(auth.Provider), "antigravity") {
			if antigravityAllowed && auth.AuthKind() != coreauth.AuthKindAPIKey {
				targets = append(targets, quotaSubTarget{provider: "antigravity", auth: auth})
			}
			continue
		}
		if h.hubAccount(auth, grant) != nil {
			targets = append(targets, quotaSubTarget{provider: hubProvider(auth), auth: auth})
		}
	}
	if len(targets) == 0 {
		return nil
	}

	sort.Slice(targets, func(i, j int) bool {
		oi, oj := quotaProviderOrder(targets[i].provider), quotaProviderOrder(targets[j].provider)
		if oi != oj {
			return oi < oj
		}
		return targets[i].auth.ID < targets[j].auth.ID
	})

	results := make([][]quotaWindow, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(idx int, t quotaSubTarget) {
			defer wg.Done()
			windows, err := h.fetchSubscriptionQuotaWindows(t.provider, t.auth)
			if err != nil {
				log.WithError(err).WithField("provider", t.provider).Debug("skid quota: subscription usage unavailable")
				return
			}
			results[idx] = windows
		}(i, target)
	}
	wg.Wait()

	ordinals := map[string]int{}
	accounts := make([]quotaAccount, 0, len(targets))
	for i, target := range targets {
		if len(results[i]) == 0 {
			continue
		}
		h.reconcileQuotaCooldowns(context.Background(), target.auth, target.provider, results[i])
		ordinals[target.provider]++
		accounts = append(accounts, quotaAccount{
			ID:      quotaSubID(target.provider, target.auth.ID),
			Label:   quotaProviderLabel(target.provider, ordinals[target.provider]),
			Windows: results[i],
		})
	}
	return accounts
}

const quotaCooldownRevalidateInterval = 5 * time.Minute

func quotaCooldownProvider(auth *coreauth.Auth) string {
	if auth == nil {
		return ""
	}
	if opencodego.IsProvider(auth.Provider) {
		return opencodego.ProviderKey
	}
	provider := strings.ToLower(strings.TrimSpace(auth.Provider))
	// Codex is left out until usage parsing covers additional model limits and
	// SIWC token partitions; manual reset and verify paths remain available.
	switch provider {
	case "antigravity", "claude", "xai":
		return provider
	default:
		return ""
	}
}

func hasActiveQuotaCooldown(auth *coreauth.Auth, now time.Time) bool {
	for _, view := range coreauth.CooldownSnapshotForAuth(auth, now) {
		if view.Reason == "quota" || view.Reason == "credential_quota" {
			return true
		}
	}
	return false
}

func quotaWindowsAvailable(windows []quotaWindow) bool {
	if len(windows) == 0 {
		return false
	}
	for _, window := range windows {
		if window.UsedPercent >= 100 {
			return false
		}
	}
	return true
}

func antigravityFamilyAvailable(windows []quotaWindow, prefix string) bool {
	found := false
	for _, window := range windows {
		if !strings.HasPrefix(window.ID, prefix) {
			continue
		}
		found = true
		if window.UsedPercent >= 100 {
			return false
		}
	}
	return found
}

func antigravityModelFamily(model string) string {
	model = strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.HasPrefix(model, "gemini-"):
		return "gemini-"
	case strings.HasPrefix(model, "claude-"), strings.HasPrefix(model, "gpt-"):
		return "3p-"
	default:
		return ""
	}
}

func (h *Handler) reconcileQuotaCooldowns(ctx context.Context, auth *coreauth.Auth, provider string, windows []quotaWindow) bool {
	if h == nil || h.authManager == nil || auth == nil || len(windows) == 0 {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(provider), "codex") {
		return false
	}
	now := time.Now()
	var credentialQuota bool
	var modelModels []string
	for _, view := range coreauth.CooldownSnapshotForAuth(auth, now) {
		switch {
		case view.Scope == "credential" && (view.Reason == "quota" || view.Reason == "credential_quota"):
			credentialQuota = true
		case view.Scope == "model" && view.Reason == "quota" && strings.TrimSpace(view.ModelKey) != "":
			modelModels = append(modelModels, view.ModelKey)
		}
	}
	if !credentialQuota && len(modelModels) == 0 {
		return false
	}

	if credentialQuota {
		if !quotaWindowsAvailable(windows) {
			return false
		}
		updated, _, err := h.authManager.ResetQuotaIfCurrent(ctx, auth)
		if err != nil {
			log.WithError(err).WithField("provider", provider).Warn("skid quota: failed to release quota cooldown")
			return false
		}
		if updated == nil {
			return false
		}
		log.WithField("provider", provider).WithField("auth_index", auth.Index).Info("skid quota: released quota cooldown after quota observation")
		return true
	}

	var models []string
	if strings.EqualFold(provider, "antigravity") {
		geminiAvailable := antigravityFamilyAvailable(windows, "gemini-")
		threePAvailable := antigravityFamilyAvailable(windows, "3p-")
		for _, model := range modelModels {
			switch antigravityModelFamily(model) {
			case "gemini-":
				if geminiAvailable {
					models = append(models, model)
				}
			case "3p-":
				if threePAvailable {
					models = append(models, model)
				}
			default:
				if geminiAvailable && threePAvailable {
					models = append(models, model)
				}
			}
		}
	} else if quotaWindowsAvailable(windows) {
		models = append(models, modelModels...)
	}
	if len(models) == 0 {
		return false
	}
	updated, _, err := h.authManager.ResetQuotaModels(ctx, auth, models)
	if err != nil {
		log.WithError(err).WithField("provider", provider).Warn("skid quota: failed to release model quota cooldowns")
		return false
	}
	if updated == nil {
		return false
	}
	log.WithField("provider", provider).WithField("auth_index", auth.Index).WithField("models", models).Info("skid quota: released model quota cooldowns after quota observation")
	return true
}

func (h *Handler) startQuotaCooldownRevalidation() {
	go func() {
		ticker := time.NewTicker(quotaCooldownRevalidateInterval)
		defer ticker.Stop()
		for range ticker.C {
			h.revalidateQuotaCooldowns(context.Background())
		}
	}()
}

func (h *Handler) revalidateQuotaCooldowns(ctx context.Context) {
	if h == nil || h.authManager == nil {
		return
	}
	now := time.Now()
	for _, auth := range h.authManager.List() {
		if auth == nil || auth.Disabled || auth.Status == coreauth.StatusDisabled || !hasActiveQuotaCooldown(auth, now) {
			continue
		}
		provider := quotaCooldownProvider(auth)
		if provider == "" {
			continue
		}
		windows, err := h.fetchSubscriptionQuotaWindows(provider, auth)
		if err != nil || len(windows) == 0 {
			continue
		}
		h.reconcileQuotaCooldowns(ctx, auth, provider, windows)
	}
}

func (h *Handler) fetchSubscriptionQuotaWindows(provider string, auth *coreauth.Auth) ([]quotaWindow, error) {
	switch provider {
	case opencodego.ProviderKey:
		return h.fetchOpenCodeGoQuotaWindows(auth)
	case "antigravity":
		return h.fetchAntigravityQuotaWindows(auth)
	case "claude":
		body, err := h.fetchCachedHubUsage(provider, auth, "https://api.anthropic.com/api/oauth/usage")
		if err != nil {
			return nil, err
		}
		return parseClaudeQuotaWindows(body), nil
	case "codex":
		body, err := h.fetchCachedHubUsage(provider, auth, "https://chatgpt.com/backend-api/wham/usage")
		if err != nil {
			return nil, err
		}
		return parseCodexQuotaWindows(body), nil
	case "xai":
		body, err := h.fetchCachedHubUsage(provider, auth, "https://"+grokUsageHost+grokUsagePath+"?format=credits")
		if err != nil {
			return nil, err
		}
		return parseGrokQuotaWindows(body), nil
	default:
		return nil, nil
	}
}

func (h *Handler) fetchCachedHubUsage(provider string, auth *coreauth.Auth, rawURL string) (string, error) {
	target, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	cacheKey := auth.ID + "\x00" + http.MethodGet + "\x00" + strings.ToLower(target.Hostname()) + target.EscapedPath() + "?" + target.RawQuery
	if status, cached, ok := hubCacheGet(cacheKey); ok {
		if status >= 200 && status < 300 {
			return cached, nil
		}
		return "", fmt.Errorf("cached upstream status %d", status)
	}
	result, errDo, _ := hubFlight.Do(cacheKey, func() (any, error) {
		ctx, cancel := context.WithTimeout(context.Background(), quotaUpstreamTimeout)
		defer cancel()
		token, errToken := h.resolveTokenForAuth(ctx, auth, "")
		if errToken != nil || token == "" {
			return hubAnswer{status: http.StatusBadGateway}, fmt.Errorf("account token unavailable")
		}
		header := hubHeaders(provider, auth)
		header.Set("Authorization", "Bearer "+token)
		status, respBody, err := h.hubDo(ctx, auth, http.MethodGet, target, header, "")
		if err != nil {
			return nil, err
		}
		if status >= 200 && status < 300 {
			hubCachePut(cacheKey, status, respBody)
		}
		return hubAnswer{status: status, body: respBody}, nil
	})
	if errDo != nil {
		return "", errDo
	}
	answer := result.(hubAnswer)
	if answer.status < 200 || answer.status >= 300 {
		return "", fmt.Errorf("upstream status %d", answer.status)
	}
	return answer.body, nil
}

func (h *Handler) fetchOpenCodeGoQuotaWindows(auth *coreauth.Auth) ([]quotaWindow, error) {
	cacheKey := auth.ID + "\x00GET\x00opencode-go/usage"
	if status, cached, ok := hubCacheGet(cacheKey); ok && status == http.StatusOK {
		var windows []quotaWindow
		if err := json.Unmarshal([]byte(cached), &windows); err == nil {
			return windows, nil
		}
	}
	result, errDo, _ := hubFlight.Do(cacheKey, func() (any, error) {
		ctx, cancel := context.WithTimeout(context.Background(), quotaUpstreamTimeout)
		defer cancel()
		transport := h.apiCallTransport(auth, "")
		if hubTestTransport != nil {
			transport = hubTestTransport
		}
		client := &http.Client{
			Timeout:       quotaUpstreamTimeout,
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		baseURL := strings.TrimSpace(authAttribute(auth, "base_url"))
		usage, err := opencodego.FetchUsage(ctx, client, opencodego.UsageURL(baseURL), tokenValueForAuth(auth), time.Now())
		if err != nil {
			return nil, err
		}
		windows := openCodeGoQuotaWindows(usage)
		if raw, err := json.Marshal(windows); err == nil && len(windows) > 0 {
			hubCachePut(cacheKey, http.StatusOK, string(raw))
		}
		return windows, nil
	})
	if errDo != nil {
		return nil, errDo
	}
	return result.([]quotaWindow), nil
}

func (h *Handler) fetchAntigravityQuotaWindows(auth *coreauth.Auth) ([]quotaWindow, error) {
	bin := antigravityUsageBinary()
	if bin == "" {
		return nil, nil
	}
	cacheKey := auth.ID + "\x00EXEC\x00antigravity/usage"
	if status, cached, ok := hubCacheGet(cacheKey); ok && status == http.StatusOK {
		var windows []quotaWindow
		if err := json.Unmarshal([]byte(cached), &windows); err == nil {
			return windows, nil
		}
	}
	result, errDo, _ := hubFlight.Do(cacheKey, func() (any, error) {
		ctx, cancel := context.WithTimeout(context.Background(), quotaAntigravityTimeout)
		defer cancel()
		token, errToken := h.resolveTokenForAuth(ctx, auth, "")
		if errToken != nil || strings.TrimSpace(token) == "" {
			return nil, fmt.Errorf("antigravity account token unavailable")
		}
		stdout, err := runAntigravityUsageCLI(ctx, bin, token)
		if err != nil {
			return nil, err
		}
		windows := parseAntigravityQuotaWindows(stdout)
		if len(windows) == 0 {
			return nil, fmt.Errorf("antigravity usage returned no windows")
		}
		if raw, err := json.Marshal(windows); err == nil {
			hubCachePut(cacheKey, http.StatusOK, string(raw))
		}
		return windows, nil
	})
	if errDo != nil {
		return nil, errDo
	}
	return result.([]quotaWindow), nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	remaining := b.limit - b.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			b.buf.Write(p[:remaining])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func runAntigravityUsageCLI(ctx context.Context, bin, accessToken string) (string, error) {
	tmpDir, err := os.MkdirTemp("", "skid-agy-usage-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)

	cliDir := filepath.Join(tmpDir, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(cliDir, 0o700); err != nil {
		return "", err
	}
	stored := struct {
		Token struct {
			AccessToken string `json:"access_token"`
			TokenType   string `json:"token_type"`
			Expiry      string `json:"expiry"`
		} `json:"token"`
		AuthMethod string `json:"auth_method"`
	}{
		AuthMethod: "consumer",
	}
	stored.Token.AccessToken = accessToken
	stored.Token.TokenType = "Bearer"
	// Keep the token valid for the duration of this one-shot read so agy never
	// tries to refresh or mutate skid's OAuth credentials.
	stored.Token.Expiry = time.Now().Add(30 * time.Minute).UTC().Format(time.RFC3339)
	payload, err := json.Marshal(stored)
	if err != nil {
		return "", err
	}
	tokenPath := filepath.Join(cliDir, "antigravity-oauth-token")
	if err := os.WriteFile(tokenPath, payload, 0o600); err != nil {
		return "", err
	}

	logFile := filepath.Join(tmpDir, "usage.log")
	cmd := exec.CommandContext(ctx, bin, "--log-file", logFile, "usage", "--json")
	cmd.Dir = tmpDir
	env := []string{
		"HOME=" + tmpDir,
		"USERPROFILE=" + tmpDir,
		"AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1",
		"AGY_ACP_FORCE_FILE_STORAGE=1",
		"AGY_CLI_DISABLE_AUTO_UPDATE=true",
		"SSH_CONNECTION=127.0.0.1 0 127.0.0.1 0",
	}
	for _, key := range []string{"PATH", "SSL_CERT_FILE", "SSL_CERT_DIR", "TZ"} {
		if val := os.Getenv(key); val != "" {
			env = append(env, key+"="+val)
		}
	}
	cmd.Env = env
	var stdout, stderr limitedBuffer
	stdout.limit = quotaAntigravityMaxOut
	stderr.limit = 16 * 1024
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.buf.String())
		if msg != "" {
			return "", fmt.Errorf("agy usage failed: %w (%s)", err, msg)
		}
		return "", fmt.Errorf("agy usage failed: %w", err)
	}
	return stdout.buf.String(), nil
}

func parseAntigravityQuotaWindows(body string) []quotaWindow {
	var raw struct {
		Status  string `json:"status"`
		Command struct {
			Name string `json:"name"`
			Data struct {
				Groups []struct {
					Name    string `json:"name"`
					Buckets []struct {
						ID                string   `json:"id"`
						Name              string   `json:"name"`
						Window            string   `json:"window"`
						RemainingFraction *float64 `json:"remaining_fraction"`
						ResetTime         string   `json:"reset_time"`
					} `json:"buckets"`
				} `json:"groups"`
			} `json:"data"`
		} `json:"command"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(body)), &raw); err != nil {
		return nil
	}
	if raw.Status != "SUCCESS" || raw.Command.Name != "usage" {
		return nil
	}
	var windows []quotaWindow
	for _, group := range raw.Command.Data.Groups {
		groupName := strings.TrimSpace(group.Name)
		lower := strings.ToLower(groupName)
		if lower == "gemini models" {
			groupName = "Gemini"
		} else if lower == "claude and gpt models" {
			groupName = "Claude and GPT"
		}
		groupWindows := make([]quotaWindow, 0, len(group.Buckets))
		for _, bucket := range group.Buckets {
			if bucket.RemainingFraction == nil || math.IsNaN(*bucket.RemainingFraction) || math.IsInf(*bucket.RemainingFraction, 0) {
				continue
			}
			family := groupName
			if family == "" {
				switch {
				case strings.HasPrefix(bucket.ID, "gemini-"):
					family = "Gemini"
				case strings.HasPrefix(bucket.ID, "3p-"):
					family = "Claude and GPT"
				default:
					family = "Antigravity"
				}
			}
			kind, baseLabel := "other", ""
			switch bucket.Window {
			case "5h":
				kind, baseLabel = "session", "Session"
			case "weekly":
				kind, baseLabel = "weekly", "Weekly"
			}
			label := baseLabel
			if baseLabel == "" || !strings.EqualFold(family, "gemini") {
				suffix := kind
				if baseLabel == "" {
					if trimmed := strings.TrimSpace(bucket.Name); trimmed != "" {
						suffix = trimmed
					} else {
						suffix = "quota"
					}
				}
				label = family + " " + suffix
			}
			resetsAt := ""
			if s := strings.TrimSpace(bucket.ResetTime); s != "" {
				if t, err := time.Parse(time.RFC3339Nano, s); err == nil && t.Unix() > 0 {
					resetsAt = t.UTC().Format(time.RFC3339)
				}
			}
			groupWindows = append(groupWindows, quotaWindow{
				ID:          bucket.ID,
				Kind:        kind,
				Label:       label,
				UsedPercent: clampQuotaPercent((1 - *bucket.RemainingFraction) * 100),
				ResetsAt:    resetsAt,
			})
		}
		sort.SliceStable(groupWindows, func(i, j int) bool {
			return antigravityWindowOrder(groupWindows[i].Kind) < antigravityWindowOrder(groupWindows[j].Kind)
		})
		windows = append(windows, groupWindows...)
	}
	return windows
}

func antigravityWindowOrder(kind string) int {
	switch kind {
	case "session":
		return 0
	case "weekly":
		return 1
	default:
		return 2
	}
}

func openCodeGoQuotaWindows(usage opencodego.Usage) []quotaWindow {
	type spec struct {
		name, kind, label string
	}
	order := []spec{
		{"rolling", "session", "Session (5h)"},
		{"weekly", "weekly", "Weekly"},
		{"monthly", "monthly", "Monthly"},
	}
	byName := make(map[string]opencodego.Window, len(usage.Windows))
	for _, w := range usage.Windows {
		byName[w.Name] = w
	}
	windows := make([]quotaWindow, 0, len(order))
	for _, s := range order {
		w, ok := byName[s.name]
		if !ok {
			continue
		}
		entry := quotaWindow{
			ID:          s.name,
			Kind:        s.kind,
			Label:       s.label,
			UsedPercent: clampQuotaPercent(w.Percent),
		}
		if !w.ResetsAt.IsZero() {
			entry.ResetsAt = w.ResetsAt.UTC().Format(time.RFC3339)
		}
		windows = append(windows, entry)
	}
	return windows
}

func parseClaudeQuotaWindows(body string) []quotaWindow {
	var raw struct {
		FiveHour *struct {
			Utilization *float64 `json:"utilization"`
			ResetsAt    *string  `json:"resets_at"`
		} `json:"five_hour"`
		SevenDay *struct {
			Utilization *float64 `json:"utilization"`
			ResetsAt    *string  `json:"resets_at"`
		} `json:"seven_day"`
		ExtraUsage *struct {
			IsEnabled   bool     `json:"is_enabled"`
			Utilization *float64 `json:"utilization"`
		} `json:"extra_usage"`
		Limits []struct {
			Kind     string   `json:"kind"`
			Percent  *float64 `json:"percent"`
			ResetsAt *string  `json:"resets_at"`
			Scope    *struct {
				Model *struct {
					DisplayName string `json:"display_name"`
				} `json:"model"`
			} `json:"scope"`
		} `json:"limits"`
	}
	if err := json.Unmarshal([]byte(body), &raw); err != nil {
		return nil
	}
	var windows []quotaWindow
	if raw.FiveHour != nil && raw.FiveHour.Utilization != nil {
		windows = append(windows, quotaWindow{
			ID:          "five_hour",
			Kind:        "session",
			Label:       "Session",
			UsedPercent: clampQuotaPercent(*raw.FiveHour.Utilization),
			ResetsAt:    normalizeRFC3339Ptr(raw.FiveHour.ResetsAt),
		})
	}
	if raw.SevenDay != nil && raw.SevenDay.Utilization != nil {
		windows = append(windows, quotaWindow{
			ID:          "seven_day",
			Kind:        "weekly",
			Label:       "Weekly",
			UsedPercent: clampQuotaPercent(*raw.SevenDay.Utilization),
			ResetsAt:    normalizeRFC3339Ptr(raw.SevenDay.ResetsAt),
		})
	}
	for _, limit := range raw.Limits {
		if limit.Percent == nil || limit.Scope == nil || limit.Scope.Model == nil {
			continue
		}
		name := strings.TrimSpace(limit.Scope.Model.DisplayName)
		if name == "" {
			continue
		}
		windows = append(windows, quotaWindow{
			ID:          "seven_day_" + quotaScopeSlug(name),
			Kind:        "weekly",
			Label:       name,
			UsedPercent: clampQuotaPercent(*limit.Percent),
			ResetsAt:    normalizeRFC3339Ptr(limit.ResetsAt),
		})
	}
	if raw.ExtraUsage != nil && raw.ExtraUsage.IsEnabled && raw.ExtraUsage.Utilization != nil {
		windows = append(windows, quotaWindow{
			ID:          "monthly_spend",
			Kind:        "monthly",
			Label:       "Extra usage",
			UsedPercent: clampQuotaPercent(*raw.ExtraUsage.Utilization),
		})
	}
	return windows
}

func parseCodexQuotaWindows(body string) []quotaWindow {
	type codexWindow struct {
		UsedPercent        *float64 `json:"used_percent"`
		ResetAt            *float64 `json:"reset_at"`
		LimitWindowSeconds *float64 `json:"limit_window_seconds"`
	}
	var raw struct {
		PlanType  string `json:"plan_type"`
		RateLimit *struct {
			PrimaryWindow   *codexWindow `json:"primary_window"`
			SecondaryWindow *codexWindow `json:"secondary_window"`
		} `json:"rate_limit"`
	}
	if err := json.Unmarshal([]byte(body), &raw); err != nil || raw.RateLimit == nil {
		return nil
	}
	const (
		sessionMins = 5 * 60
		weekMins    = 7 * 24 * 60
		monthMins   = 30 * 24 * 60
	)
	isMonthly := raw.PlanType == "free" || raw.PlanType == "go"
	positions := []struct {
		id           string
		window       *codexWindow
		fallbackMins int
	}{
		{"primary", raw.RateLimit.PrimaryWindow, func() int {
			if isMonthly {
				return monthMins
			}
			return sessionMins
		}()},
		{"secondary", raw.RateLimit.SecondaryWindow, weekMins},
	}
	var windows []quotaWindow
	for _, pos := range positions {
		if pos.window == nil || pos.window.UsedPercent == nil {
			continue
		}
		mins := pos.fallbackMins
		if pos.window.LimitWindowSeconds != nil && *pos.window.LimitWindowSeconds > 0 {
			mins = int(math.Round(*pos.window.LimitWindowSeconds / 60))
		}
		kind, label := "session", "Session"
		if mins >= monthMins {
			kind, label = "monthly", "Monthly"
		} else if mins >= weekMins {
			kind, label = "weekly", "Weekly"
		}
		entry := quotaWindow{
			ID:          pos.id,
			Kind:        kind,
			Label:       label,
			UsedPercent: clampQuotaPercent(*pos.window.UsedPercent),
		}
		if pos.window.ResetAt != nil && !math.IsNaN(*pos.window.ResetAt) && !math.IsInf(*pos.window.ResetAt, 0) && *pos.window.ResetAt > 0 {
			entry.ResetsAt = time.Unix(int64(*pos.window.ResetAt), 0).UTC().Format(time.RFC3339)
		}
		windows = append(windows, entry)
	}
	return windows
}

func parseGrokQuotaWindows(body string) []quotaWindow {
	var raw struct {
		Config *struct {
			CreditUsagePercent *float64 `json:"creditUsagePercent"`
			CurrentPeriod      *struct {
				Type  string `json:"type"`
				Start string `json:"start"`
				End   string `json:"end"`
			} `json:"currentPeriod"`
		} `json:"config"`
	}
	if err := json.Unmarshal([]byte(body), &raw); err != nil || raw.Config == nil {
		return nil
	}
	periodType := ""
	resetsAt := ""
	validPeriod := false
	if raw.Config.CurrentPeriod != nil {
		periodType = strings.TrimPrefix(raw.Config.CurrentPeriod.Type, "USAGE_PERIOD_TYPE_")
		resetsAt = normalizeRFC3339(raw.Config.CurrentPeriod.End)
		startT, errS := time.Parse(time.RFC3339Nano, strings.TrimSpace(raw.Config.CurrentPeriod.Start))
		endT, errE := time.Parse(time.RFC3339Nano, strings.TrimSpace(raw.Config.CurrentPeriod.End))
		validPeriod = errS == nil && errE == nil && startT.Before(endT)
	}
	kind, label := "other", "Subscription"
	switch periodType {
	case "WEEKLY":
		kind, label = "weekly", "Weekly"
	case "MONTHLY":
		kind, label = "monthly", "Monthly"
	}
	var usedPercent float64
	if raw.Config.CreditUsagePercent != nil {
		usedPercent = *raw.Config.CreditUsagePercent
	} else if (kind == "weekly" || kind == "monthly") && validPeriod {
		usedPercent = 0
	} else {
		return nil
	}
	return []quotaWindow{{
		ID:          "subscription",
		Kind:        kind,
		Label:       label,
		UsedPercent: clampQuotaPercent(usedPercent),
		ResetsAt:    resetsAt,
	}}
}

func clampQuotaPercent(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func normalizeRFC3339Ptr(s *string) string {
	if s == nil {
		return ""
	}
	return normalizeRFC3339(*s)
}

func normalizeRFC3339(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func quotaScopeSlug(name string) string {
	var b strings.Builder
	prevUnderscore := false
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevUnderscore = false
		} else if !prevUnderscore && b.Len() > 0 {
			b.WriteByte('_')
			prevUnderscore = true
		}
	}
	return strings.TrimRight(b.String(), "_")
}
