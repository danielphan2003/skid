package skidusers

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
)

const (
	// AdminSessionPrefix starts every management session minted by OIDC.
	AdminSessionPrefix = "skid-admin-session-"
	// OIDCPrincipalPrefix prefixes Principals for OIDC-authenticated skid users.
	OIDCPrincipalPrefix = "oidc:"
	// OIDCAdminPrincipalPrefix prefixes Principals for OIDC admins without a skid-users.json entry.
	OIDCAdminPrincipalPrefix = "oidc-admin:"

	oidcIssuerEnv       = "SKID_OIDC_ISSUER"
	oidcClientIDEnv     = "SKID_OIDC_CLIENT_ID"
	oidcClientSecretEnv = "SKID_OIDC_CLIENT_SECRET"
	oidcAdminGroupEnv   = "SKID_OIDC_ADMIN_GROUP"
	oidcNameEnv         = "SKID_OIDC_NAME"
	oidcCLIIssuerEnv    = "SKID_OIDC_CLI_ISSUER"
	oidcCLIClientIDEnv  = "SKID_OIDC_CLI_CLIENT_ID"

	oidcStateCookie = "skid_oidc_state"
	oidcFlowTTL     = 10 * time.Minute
	oidcCodeTTL     = 60 * time.Second
	adminSessionTTL = 24 * time.Hour
	oidcDiscoveryTTL = time.Hour
	oidcBearerPosTTL = 60 * time.Second
	oidcBearerNegTTL = 5 * time.Second
)

type oidcConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	AdminGroup   string
	Name         string
	CLIIssuer    string
	CLIClientID  string
}

func loadOIDCConfig() oidcConfig {
	name := strings.TrimSpace(os.Getenv(oidcNameEnv))
	if name == "" {
		name = "SSO"
	}
	return oidcConfig{
		Issuer:       strings.TrimRight(strings.TrimSpace(os.Getenv(oidcIssuerEnv)), "/"),
		ClientID:     strings.TrimSpace(os.Getenv(oidcClientIDEnv)),
		ClientSecret: strings.TrimSpace(os.Getenv(oidcClientSecretEnv)),
		AdminGroup:   strings.TrimSpace(os.Getenv(oidcAdminGroupEnv)),
		Name:         name,
		CLIIssuer:    strings.TrimRight(strings.TrimSpace(os.Getenv(oidcCLIIssuerEnv)), "/"),
		CLIClientID:  strings.TrimSpace(os.Getenv(oidcCLIClientIDEnv)),
	}
}

func (c oidcConfig) webEnabled() bool {
	return c.Issuer != "" && c.ClientID != "" && c.ClientSecret != ""
}

func (c oidcConfig) cliEnabled() bool {
	return c.CLIIssuer != "" && c.CLIClientID != ""
}

type oidcDiscoveryDoc struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

type cachedDiscovery struct {
	doc     oidcDiscoveryDoc
	expires time.Time
}

type oidcPendingFlow struct {
	verifier    string
	mode        string
	redirectURI string
	expires     time.Time
}

type oidcExchangeEntry struct {
	mode    string
	token   string
	session string
	user    *User
	expires time.Time
}

type cachedBearerResult struct {
	email   string
	groups  []string
	ok      bool
	expires time.Time
}

var (
	oidcHTTPClient = &http.Client{Timeout: 10 * time.Second}

	oidcDiscoveryMu sync.Mutex
	oidcDiscoveries = map[string]cachedDiscovery{}

	oidcFlowMu    sync.Mutex
	oidcPending   = map[string]oidcPendingFlow{}
	oidcExchanges = map[string]oidcExchangeEntry{}

	adminSessionMu sync.RWMutex
	adminSessions  = map[string]time.Time{}

	oidcBearerMu    sync.Mutex
	oidcBearerCache = map[string]cachedBearerResult{}
)

// ValidAdminSession reports whether token is a live OIDC-minted admin session.
func ValidAdminSession(token string) bool {
	if !strings.HasPrefix(token, AdminSessionPrefix) {
		return false
	}
	h := Hash(token)
	now := time.Now()
	adminSessionMu.RLock()
	exp, ok := adminSessions[h]
	adminSessionMu.RUnlock()
	if !ok || !exp.After(now) {
		if ok {
			adminSessionMu.Lock()
			delete(adminSessions, h)
			adminSessionMu.Unlock()
		}
		return false
	}
	return true
}

// RevokeAdminSession ends an OIDC-minted admin session.
func RevokeAdminSession(token string) {
	if !strings.HasPrefix(token, AdminSessionPrefix) {
		return
	}
	adminSessionMu.Lock()
	delete(adminSessions, Hash(token))
	adminSessionMu.Unlock()
}

func mintAdminSession() string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	plain := AdminSessionPrefix + hex.EncodeToString(raw)
	now := time.Now()
	adminSessionMu.Lock()
	for k, exp := range adminSessions {
		if !exp.After(now) {
			delete(adminSessions, k)
		}
	}
	adminSessions[Hash(plain)] = now.Add(adminSessionTTL)
	adminSessionMu.Unlock()
	return plain
}

func randomURLSafe(nBytes int) string {
	raw := make([]byte, nBytes)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func discoverOIDC(ctx context.Context, issuer string) (oidcDiscoveryDoc, error) {
	now := time.Now()
	oidcDiscoveryMu.Lock()
	if cached, ok := oidcDiscoveries[issuer]; ok && cached.expires.After(now) {
		oidcDiscoveryMu.Unlock()
		return cached.doc, nil
	}
	oidcDiscoveryMu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return oidcDiscoveryDoc{}, err
	}
	resp, err := oidcHTTPClient.Do(req)
	if err != nil {
		return oidcDiscoveryDoc{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return oidcDiscoveryDoc{}, fmt.Errorf("oidc discovery status %d", resp.StatusCode)
	}
	var doc oidcDiscoveryDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&doc); err != nil {
		return oidcDiscoveryDoc{}, err
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.UserinfoEndpoint == "" {
		return oidcDiscoveryDoc{}, errors.New("oidc discovery missing required endpoints")
	}
	oidcDiscoveryMu.Lock()
	oidcDiscoveries[issuer] = cachedDiscovery{doc: doc, expires: now.Add(oidcDiscoveryTTL)}
	oidcDiscoveryMu.Unlock()
	return doc, nil
}

type oidcUserinfo struct {
	Sub               string   `json:"sub"`
	Email             string   `json:"email"`
	PreferredUsername string   `json:"preferred_username"`
	Name              string   `json:"name"`
	Groups            []string `json:"groups"`
}

func fetchOIDCUserinfo(ctx context.Context, endpoint, accessToken string) (oidcUserinfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return oidcUserinfo{}, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := oidcHTTPClient.Do(req)
	if err != nil {
		return oidcUserinfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return oidcUserinfo{}, fmt.Errorf("userinfo status %d", resp.StatusCode)
	}
	var info oidcUserinfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&info); err != nil {
		return oidcUserinfo{}, err
	}
	return info, nil
}

func requestOrigin(r *http.Request) string {
	scheme := "https"
	if proto := r.Header.Get("X-Forwarded-Proto"); proto == "http" || proto == "https" {
		scheme = proto
	} else if r.TLS == nil {
		scheme = "http"
	}
	if host := strings.TrimSpace(r.Host); host != "" {
		return scheme + "://" + host
	}
	return strings.TrimRight(strings.TrimSpace(os.Getenv(PanelURLEnv)), "/")
}

func oidcConfigHandler(c *gin.Context) {
	cfg := loadOIDCConfig()
	resp := gin.H{
		"enabled":       cfg.webEnabled(),
		"name":          cfg.Name,
		"admin_enabled": cfg.webEnabled() && cfg.AdminGroup != "",
		"cli_enabled":   cfg.cliEnabled(),
	}
	if cfg.cliEnabled() {
		resp["cli_issuer"] = cfg.CLIIssuer
		resp["cli_client_id"] = cfg.CLIClientID
	}
	c.JSON(http.StatusOK, resp)
}

func oidcStartHandler(c *gin.Context) {
	cfg := loadOIDCConfig()
	if !cfg.webEnabled() {
		c.JSON(http.StatusNotFound, gin.H{"error": "OIDC sign-in is not enabled"})
		return
	}
	mode := strings.ToLower(strings.TrimSpace(c.DefaultQuery("mode", "account")))
	if mode != "account" && mode != "admin" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid mode"})
		return
	}
	if mode == "admin" && cfg.AdminGroup == "" {
		c.JSON(http.StatusForbidden, gin.H{"error": "admin OIDC sign-in is not configured"})
		return
	}
	doc, err := discoverOIDC(c.Request.Context(), cfg.Issuer)
	if err != nil {
		log.WithError(err).Warn("skid oidc: discovery failed")
		c.JSON(http.StatusBadGateway, gin.H{"error": "identity provider unavailable"})
		return
	}

	state := randomURLSafe(24)
	verifier := randomURLSafe(32)
	origin := requestOrigin(c.Request)
	redirectURI := origin + "/v1/skid/auth/oidc/callback"

	now := time.Now()
	oidcFlowMu.Lock()
	for k, v := range oidcPending {
		if !v.expires.After(now) {
			delete(oidcPending, k)
		}
	}
	oidcPending[state] = oidcPendingFlow{
		verifier:    verifier,
		mode:        mode,
		redirectURI: redirectURI,
		expires:     now.Add(oidcFlowTTL),
	}
	oidcFlowMu.Unlock()

	secure := strings.HasPrefix(origin, "https://")
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     oidcStateCookie,
		Value:    state,
		Path:     "/v1/skid/auth/oidc",
		MaxAge:   int(oidcFlowTTL.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})

	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", "openid profile email groups_name")
	q.Set("state", state)
	q.Set("code_challenge", pkceChallenge(verifier))
	q.Set("code_challenge_method", "S256")
	c.Redirect(http.StatusFound, doc.AuthorizationEndpoint+"?"+q.Encode())
}

func oidcErrorRedirect(c *gin.Context, mode, code string) {
	route := "#/account"
	if mode == "admin" {
		route = "#/login"
	}
	c.Redirect(http.StatusFound, "/management.html"+route+"?oidc_error="+url.QueryEscape(code))
}

func oidcCallbackHandler(c *gin.Context) {
	cfg := loadOIDCConfig()
	if !cfg.webEnabled() {
		c.JSON(http.StatusNotFound, gin.H{"error": "OIDC sign-in is not enabled"})
		return
	}
	state := strings.TrimSpace(c.Query("state"))
	cookie, err := c.Cookie(oidcStateCookie)
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     oidcStateCookie,
		Value:    "",
		Path:     "/v1/skid/auth/oidc",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})

	oidcFlowMu.Lock()
	flow, ok := oidcPending[state]
	delete(oidcPending, state)
	oidcFlowMu.Unlock()

	if err != nil || state == "" || cookie != state || !ok || !flow.expires.After(time.Now()) {
		oidcErrorRedirect(c, "account", "invalid_state")
		return
	}
	if errParam := strings.TrimSpace(c.Query("error")); errParam != "" {
		oidcErrorRedirect(c, flow.mode, errParam)
		return
	}
	code := strings.TrimSpace(c.Query("code"))
	if code == "" {
		oidcErrorRedirect(c, flow.mode, "missing_code")
		return
	}

	doc, err := discoverOIDC(c.Request.Context(), cfg.Issuer)
	if err != nil {
		log.WithError(err).Warn("skid oidc: discovery failed in callback")
		oidcErrorRedirect(c, flow.mode, "provider_unavailable")
		return
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", flow.redirectURI)
	form.Set("code_verifier", flow.verifier)
	tokenReq, err := http.NewRequestWithContext(c.Request.Context(), http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		oidcErrorRedirect(c, flow.mode, "token_exchange_failed")
		return
	}
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenReq.SetBasicAuth(cfg.ClientID, cfg.ClientSecret)

	tokenResp, err := oidcHTTPClient.Do(tokenReq)
	if err != nil {
		log.WithError(err).Warn("skid oidc: token exchange failed")
		oidcErrorRedirect(c, flow.mode, "token_exchange_failed")
		return
	}
	defer tokenResp.Body.Close()
	if tokenResp.StatusCode != http.StatusOK {
		log.WithField("status", tokenResp.StatusCode).Warn("skid oidc: token endpoint rejected code")
		oidcErrorRedirect(c, flow.mode, "token_exchange_failed")
		return
	}
	var tokenBody struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(tokenResp.Body, 64<<10)).Decode(&tokenBody); err != nil || tokenBody.AccessToken == "" {
		oidcErrorRedirect(c, flow.mode, "token_exchange_failed")
		return
	}

	info, err := fetchOIDCUserinfo(c.Request.Context(), doc.UserinfoEndpoint, tokenBody.AccessToken)
	if err != nil {
		log.WithError(err).Warn("skid oidc: userinfo failed")
		oidcErrorRedirect(c, flow.mode, "userinfo_failed")
		return
	}

	exchangeCode := randomURLSafe(24)
	now := time.Now()
	if flow.mode == "admin" {
		if cfg.AdminGroup == "" || !slices.Contains(info.Groups, cfg.AdminGroup) {
			oidcErrorRedirect(c, "admin", "forbidden")
			return
		}
		adminToken := mintAdminSession()
		oidcFlowMu.Lock()
		pruneExchangesLocked(now)
		oidcExchanges[exchangeCode] = oidcExchangeEntry{
			mode:    "admin",
			token:   adminToken,
			expires: now.Add(oidcCodeTTL),
		}
		oidcFlowMu.Unlock()
		c.Redirect(http.StatusFound, "/management.html#/login?oidc_code="+url.QueryEscape(exchangeCode))
		return
	}

	s := Default()
	if s == nil {
		oidcErrorRedirect(c, "account", "store_unavailable")
		return
	}
	email, err := NormalizeEmail(info.Email)
	if err != nil {
		oidcErrorRedirect(c, "account", "missing_email")
		return
	}
	u, found := s.UserByEmail(email)
	if !found || u.Disabled {
		oidcErrorRedirect(c, "account", "no_account")
		return
	}
	sess, userCopy, err := s.NewSessionForUser(u.ID)
	if err != nil {
		log.WithError(err).Warn("skid oidc: create user session failed")
		oidcErrorRedirect(c, "account", "session_failed")
		return
	}
	oidcFlowMu.Lock()
	pruneExchangesLocked(now)
	oidcExchanges[exchangeCode] = oidcExchangeEntry{
		mode:    "account",
		session: sess,
		user:    &userCopy,
		expires: now.Add(oidcCodeTTL),
	}
	oidcFlowMu.Unlock()
	c.Redirect(http.StatusFound, "/management.html#/account?oidc_code="+url.QueryEscape(exchangeCode))
}

func pruneExchangesLocked(now time.Time) {
	for k, v := range oidcExchanges {
		if !v.expires.After(now) {
			delete(oidcExchanges, k)
		}
	}
}

func oidcExchangeHandler(c *gin.Context) {
	var body struct {
		Code string `json:"code"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Code) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	now := time.Now()
	oidcFlowMu.Lock()
	entry, ok := oidcExchanges[body.Code]
	delete(oidcExchanges, body.Code)
	oidcFlowMu.Unlock()
	if !ok || !entry.expires.After(now) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "sign-in code expired or already used"})
		return
	}
	if entry.mode == "admin" {
		c.JSON(http.StatusOK, gin.H{"mode": "admin", "token": entry.token})
		return
	}
	s := storeOr503(c)
	if s == nil {
		return
	}
	c.JSON(http.StatusOK, gin.H{"mode": "account", "session": entry.session, "user": s.userView(*entry.user)})
}

var cliKeysPerIPHour = newLimiter(20, time.Hour)

func isLoopbackCallbackURI(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Path != "/callback" {
		return false
	}
	host := u.Hostname()
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

// oidcCreateCLIKey completes a fresh OIDC PKCE authorization-code exchange on
// the server and issues a persistent, revocable per-machine user API key.
// Requiring the unconsumed code + code_verifier prevents replaying cached
// bearer tokens or minting keys through loopback proxies.
func oidcCreateCLIKey(c *gin.Context) {
	cfg := loadOIDCConfig()
	if !cfg.cliEnabled() {
		c.JSON(http.StatusForbidden, gin.H{"error": "OIDC CLI login is not configured"})
		return
	}
	if !cliKeysPerIPHour.allow(c.ClientIP(), time.Now()) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many key exchange requests, try again later"})
		return
	}
	s := storeOr503(c)
	if s == nil {
		return
	}
	var body struct {
		Code         string `json:"code"`
		CodeVerifier string `json:"code_verifier"`
		RedirectURI  string `json:"redirect_uri"`
		ID           string `json:"id"`
		Label        string `json:"label"`
		Kind         string `json:"kind"`
		OS           string `json:"os"`
	}
	if errBind := c.ShouldBindJSON(&body); errBind != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	code := strings.TrimSpace(body.Code)
	verifier := strings.TrimSpace(body.CodeVerifier)
	redirectURI := strings.TrimSpace(body.RedirectURI)
	if code == "" || verifier == "" || !isLoopbackCallbackURI(redirectURI) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "code, code_verifier, and loopback redirect_uri are required"})
		return
	}

	doc, err := discoverOIDC(c.Request.Context(), cfg.CLIIssuer)
	if err != nil {
		log.WithError(err).Warn("skid oidc: discovery failed in cli-key")
		c.JSON(http.StatusBadGateway, gin.H{"error": "OIDC provider unavailable"})
		return
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", cfg.CLIClientID)
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("code_verifier", verifier)
	tokenReq, err := http.NewRequestWithContext(c.Request.Context(), http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
		return
	}
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenResp, err := oidcHTTPClient.Do(tokenReq)
	if err != nil {
		log.WithError(err).Warn("skid oidc: cli-key token exchange failed")
		c.JSON(http.StatusBadGateway, gin.H{"error": "OIDC token exchange failed"})
		return
	}
	defer tokenResp.Body.Close()
	if tokenResp.StatusCode != http.StatusOK {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid OIDC authorization code"})
		return
	}
	var tokenBody struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(tokenResp.Body, 64<<10)).Decode(&tokenBody); err != nil || tokenBody.AccessToken == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid OIDC token response"})
		return
	}

	// Always validate directly against userinfo (never use the inference cache).
	info, err := fetchOIDCUserinfo(c.Request.Context(), doc.UserinfoEndpoint, tokenBody.AccessToken)
	if err != nil || (info.Sub == "" && info.Email == "") {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid OIDC token"})
		return
	}
	email, err := NormalizeEmail(info.Email)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "OIDC account did not provide a valid email"})
		return
	}
	u, found := s.UserByEmail(email)
	if !found {
		c.JSON(http.StatusForbidden, gin.H{"error": "no skid user account found for this email; ask an admin to add you in skid"})
		return
	}
	if u.Disabled {
		c.JSON(http.StatusForbidden, gin.H{"error": "account is disabled"})
		return
	}
	if !keysPerUserHour.allow(u.ID, time.Now()) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many new keys, try again later"})
		return
	}

	label := cleanText(body.Label, maxLabelLength)
	if label == "" {
		label = "CLI device"
	}
	kind := strings.TrimSpace(body.Kind)
	if !slices.Contains(MachineKinds, kind) {
		kind = ""
	}
	ip := requestClientIP(c.Request)
	ua := strings.TrimSpace(c.Request.UserAgent())
	osName := strings.TrimSpace(body.OS)
	if osName == "" {
		osName = inferOSFromUA(ua)
	}
	clientID := cleanText(body.ID, maxLabelLength)
	if clientID == "" {
		clientID = "oidc-" + Hash(label+"|"+osName+"|"+ip)[:12]
	}
	if s.RecordOIDCClient(u.ID, clientID, label, kind, osName, ip, ua) {
		c.JSON(http.StatusForbidden, gin.H{"error": "OIDC client disabled"})
		return
	}

	k, secret, err := s.CreateKeyWithDetectedMachine(u.ID, KeyPatch{Name: &label}, Machine{Label: label, Kind: kind}, clientID)
	if err != nil {
		writeErr(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{
		"key":     s.keyView(k),
		"secret":  secret,
		"user_id": u.ID,
	})
}

// VerifyOIDCBearer validates an OIDC access token presented on an LLM API route
// against the configured CLI OIDC issuer's userinfo endpoint (with short TTL caching).
func VerifyOIDCBearer(ctx context.Context, token string) (principal string, ok, refused bool) {
	cfg := loadOIDCConfig()
	issuer := cfg.CLIIssuer
	if issuer == "" {
		return "", false, false
	}
	// Fast path: static skid/config API keys and dashboard sessions are never OIDC tokens.
	if token == "" || strings.HasPrefix(token, "sk-") || strings.HasPrefix(token, SessionPrefix) || strings.HasPrefix(token, AdminSessionPrefix) {
		return "", false, false
	}
	res := lookupOIDCBearer(ctx, issuer, token)
	if !res.ok {
		return "", false, false
	}
	isAdmin := cfg.AdminGroup != "" && slices.Contains(res.groups, cfg.AdminGroup)
	s := Default()
	if s != nil && res.email != "" {
		if email, err := NormalizeEmail(res.email); err == nil {
			if u, found := s.UserByEmail(email); found {
				if u.Disabled {
					return "", false, true
				}
				return OIDCPrincipalPrefix + u.ID, true, false
			}
		}
	}
	if isAdmin {
		return OIDCAdminPrincipalPrefix + res.email, true, false
	}
	return "", false, true
}

func lookupOIDCBearer(ctx context.Context, issuer, token string) cachedBearerResult {
	h := Hash(token)
	now := time.Now()
	oidcBearerMu.Lock()
	if cached, found := oidcBearerCache[h]; found && cached.expires.After(now) {
		oidcBearerMu.Unlock()
		return cached
	}
	oidcBearerMu.Unlock()

	doc, err := discoverOIDC(ctx, issuer)
	if err != nil {
		return cachedBearerResult{ok: false}
	}
	info, err := fetchOIDCUserinfo(ctx, doc.UserinfoEndpoint, token)
	res := cachedBearerResult{expires: now.Add(oidcBearerNegTTL)}
	if err == nil && (info.Sub != "" || info.Email != "") {
		res = cachedBearerResult{
			email:   info.Email,
			groups:  info.Groups,
			ok:      true,
			expires: now.Add(oidcBearerPosTTL),
		}
	}

	oidcBearerMu.Lock()
	if len(oidcBearerCache) > 4096 {
		for k, v := range oidcBearerCache {
			if !v.expires.After(now) {
				delete(oidcBearerCache, k)
			}
		}
	}
	oidcBearerCache[h] = res
	oidcBearerMu.Unlock()
	return res
}
