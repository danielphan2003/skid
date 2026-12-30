package skidusers

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	log "github.com/sirupsen/logrus"
)

// KeyView is a key as the dashboard shows it: never its hash.
type KeyView struct {
	ID         string     `json:"id"`
	Name       string     `json:"name,omitempty"`
	Last4      string     `json:"last4"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Disabled   bool       `json:"disabled"`
	// AdminDisabled: skid's admin turned the key off; its user cannot.
	AdminDisabled bool          `json:"admin_disabled"`
	Scope         *Scope        `json:"scope,omitempty"`
	Limits        Limits        `json:"limits"`
	Machine       *Machine      `json:"machine,omitempty"`
	Windows       []WindowUsage `json:"windows"`
}

// UserView is a user as the dashboard shows them.
type UserView struct {
	ID          string        `json:"id"`
	Email       string        `json:"email"`
	Name        string        `json:"name,omitempty"`
	CreatedAt   time.Time     `json:"created_at"`
	Disabled    bool          `json:"disabled"`
	Scope       *Scope        `json:"scope,omitempty"`
	Limits      Limits        `json:"limits"`
	Windows     []WindowUsage `json:"windows"`
	Keys        []KeyView     `json:"keys"`
	OIDCClients []OIDCClient  `json:"oidc_clients"`
}

func (s *Store) keyView(k Key) KeyView {
	v := KeyView{ID: k.ID, Name: k.Name, Last4: k.Last4, CreatedAt: k.CreatedAt, Disabled: k.Disabled, AdminDisabled: k.AdminDisabled,
		Scope: k.Scope, Limits: k.Limits, Machine: k.Machine, Windows: s.KeyWindows(k.ID, k.Limits)}
	if last := s.KeyLastUsed(k.ID); !last.IsZero() {
		v.LastUsedAt = &last
	}
	return v
}

func (s *Store) userView(u User) UserView {
	clients := slices.Clone(u.OIDCClients)
	if clients == nil {
		clients = []OIDCClient{}
	}
	sort.Slice(clients, func(i, j int) bool { return clients[i].LastSeen.After(clients[j].LastSeen) })
	v := UserView{ID: u.ID, Email: u.Email, Name: u.Name, CreatedAt: u.CreatedAt, Disabled: u.Disabled,
		Scope: u.Scope, Limits: u.Limits,
		Windows: s.UserWindows(u.ID, u.Limits), Keys: []KeyView{}, OIDCClients: clients}
	for _, k := range u.Keys {
		v.Keys = append(v.Keys, s.keyView(k))
	}
	return v
}

// ModelView is a model a user may give their keys.
type ModelView struct {
	ID        string   `json:"id"`
	OwnedBy   string   `json:"owned_by,omitempty"`
	Providers []string `json:"providers"`
}

// AllowedModels lists the registered models the scopes allow.
func AllowedModels(scopes ...*internalconfig.APIKeyModelScope) []ModelView {
	reg := registry.GetGlobalRegistry()
	var scope *internalconfig.APIKeyModelScope
	scope = scope.And(scopes...)
	seen := map[string]*ModelView{}
	for _, info := range reg.GetAvailableModelInfos() {
		if info == nil || info.ID == "" {
			continue
		}
		for _, provider := range reg.GetModelProviders(info.ID) {
			ownedBy := info.OwnedBy
			if pi := reg.GetModelInfo(info.ID, provider); pi != nil {
				ownedBy = pi.OwnedBy
			}
			if !scope.Allows(provider, ownedBy, info.ID) {
				continue
			}
			v := seen[info.ID]
			if v == nil {
				v = &ModelView{ID: info.ID, OwnedBy: ownedBy}
				seen[info.ID] = v
			}
			if !slices.Contains(v.Providers, provider) {
				v.Providers = append(v.Providers, provider)
			}
		}
	}
	out := make([]ModelView, 0, len(seen))
	for _, v := range seen {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ProviderAllowed reports whether the scopes allow any model provider serves.
func ProviderAllowed(provider string, scopes ...*internalconfig.APIKeyModelScope) bool {
	reg := registry.GetGlobalRegistry()
	var scope *internalconfig.APIKeyModelScope
	scope = scope.And(scopes...)
	for _, info := range reg.GetAvailableModelsByProvider(provider) {
		if info != nil && scope.Allows(provider, info.OwnedBy, info.ID) {
			return true
		}
	}
	return false
}

func writeErr(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
	case errors.Is(err, ErrConflict), errors.Is(err, ErrInvalid):
		status := http.StatusBadRequest
		if errors.Is(err, ErrConflict) {
			status = http.StatusConflict
		}
		c.JSON(status, gin.H{"error": err.Error()})
	default:
		log.WithError(err).Error("skid users")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
	}
}

func storeOr503(c *gin.Context) *Store {
	s := Default()
	if s == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "skid users are unavailable"})
	}
	return s
}

// limiter allows n events per key per window.
type limiter struct {
	mu     sync.Mutex
	n      int
	window time.Duration
	events map[string][]time.Time
}

func newLimiter(n int, window time.Duration) *limiter {
	return &limiter{n: n, window: window, events: map[string][]time.Time{}}
}

func (l *limiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.events[key][:0]
	for _, t := range l.events[key] {
		if now.Sub(t) < l.window {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.n {
		l.events[key] = kept
		return false
	}
	l.events[key] = append(kept, now)
	if len(l.events) > 10000 {
		for k, ts := range l.events {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= l.window {
				delete(l.events, k)
			}
		}
	}
	return true
}

var (
	perEmailMinute = newLimiter(1, time.Minute)
	perEmailDay    = newLimiter(10, 24*time.Hour)
	perIPHour      = newLimiter(20, time.Hour)
	// keysPerUserHour bounds how fast a user can create keys (each deleted
	// one leaves a hash behind).
	keysPerUserHour = newLimiter(20, time.Hour)
	// sendMail is replaced in tests.
	sendMail = func(to, link string) error {
		m, err := mailerFromEnv()
		if err != nil {
			return err
		}
		if m == nil {
			return errors.New(SMTPURLEnv + " is not set")
		}
		return m.sendSignIn(to, link)
	}
)

// RegisterRoutes adds the user routes under /v1/skid. They take a session
// from a magic link, never a client key, except the machine report, which
// takes the key it identifies.
func RegisterRoutes(engine *gin.Engine) {
	g := engine.Group("/v1/skid", func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
		c.Next()
	})
	g.POST("/auth/email", requestSignIn)
	g.POST("/auth/verify", verifySignIn)
	g.GET("/auth/oidc/config", oidcConfigHandler)
	g.GET("/auth/oidc/start", oidcStartHandler)
	g.GET("/auth/oidc/callback", oidcCallbackHandler)
	g.POST("/auth/oidc/exchange", oidcExchangeHandler)
	g.POST("/auth/oidc/cli-key", oidcCreateCLIKey)
	g.PUT("/key/machine", reportMachine)
	g.PUT("/oidc/machine", reportOIDCMachine)

	authed := g.Group("", sessionAuth)
	authed.POST("/auth/logout", logout)
	authed.GET("/me", me)
	authed.GET("/models", myModels)
	authed.POST("/keys", createMyKey)
	authed.PATCH("/keys/:id", updateMyKey)
	authed.DELETE("/keys/:id", deleteMyKey)
	authed.PATCH("/oidc/clients/:id", updateMyOIDCClient)
	authed.DELETE("/oidc/clients/:id", deleteMyOIDCClient)
	authed.GET("/usage", myUsage)
}

func requestSignIn(c *gin.Context) {
	var body struct {
		Email string `json:"email"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	email, err := NormalizeEmail(body.Email)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid email"})
		return
	}
	s := storeOr503(c)
	if s == nil {
		return
	}
	now := time.Now()
	if !perIPHour.allow(c.ClientIP(), now) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many sign-in requests, try again later"})
		return
	}
	// The same answer whether or not the address belongs to a user.
	accepted := gin.H{"status": "if this address belongs to a skid user, a sign-in link is on its way"}
	if !perEmailMinute.allow(email, now) || !perEmailDay.allow(email, now) {
		c.JSON(http.StatusAccepted, accepted)
		return
	}
	if u, ok := s.UserByEmail(email); ok {
		token := s.NewMagicToken(u.ID)
		if link := SignInLink(token); link != "" {
			go func() {
				if errSend := sendMail(u.Email, link); errSend != nil {
					log.WithError(errSend).Warn("skid users: send sign-in mail")
				}
			}()
		} else {
			log.Warnf("skid users: %s is not set, no sign-in mail sent", PanelURLEnv)
		}
	}
	c.JSON(http.StatusAccepted, accepted)
}

func verifySignIn(c *gin.Context) {
	var body struct {
		Token string `json:"token"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Token == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	s := storeOr503(c)
	if s == nil {
		return
	}
	session, u, err := s.Redeem(body.Token)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "this sign-in link is used or expired"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"session": session, "user": s.userView(u)})
}

const userContextKey = "skid-user"

func sessionAuth(c *gin.Context) {
	s := storeOr503(c)
	if s == nil {
		return
	}
	u, ok := s.SessionUser(bearer(c.GetHeader("Authorization")))
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "sign in again"})
		return
	}
	c.Set(userContextKey, u)
	c.Next()
}

func sessionUser(c *gin.Context) User {
	u, _ := c.Get(userContextKey)
	user, _ := u.(User)
	return user
}

func logout(c *gin.Context) {
	if err := Default().EndSession(bearer(c.GetHeader("Authorization"))); err != nil {
		writeErr(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func me(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"user": Default().userView(sessionUser(c))})
}

func myModels(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"models": AllowedModels(sessionUser(c).Scope.ModelScope())})
}

func createMyKey(c *gin.Context) {
	var p KeyPatch
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	s := Default()
	if !keysPerUserHour.allow(sessionUser(c).ID, time.Now()) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many new keys, try again later"})
		return
	}
	k, secret, err := s.CreateKey(sessionUser(c).ID, p)
	if err != nil {
		writeErr(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"key": s.keyView(k), "secret": secret})
}

func updateMyKey(c *gin.Context) {
	var p KeyPatch
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	s := Default()
	k, err := s.UpdateKey(sessionUser(c).ID, c.Param("id"), p)
	if err != nil {
		writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"key": s.keyView(k)})
}

func deleteMyKey(c *gin.Context) {
	if err := Default().DeleteKey(sessionUser(c).ID, c.Param("id")); err != nil {
		writeErr(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func myUsage(c *gin.Context) {
	series, err := Default().KeySeries(sessionUser(c).ID, c.Query("key"), c.Query("range"))
	if err != nil {
		writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, series)
}

// reportMachine records the machine the setup script detected, with the key
// it labels as the credential.
func reportMachine(c *gin.Context) {
	s := storeOr503(c)
	if s == nil {
		return
	}
	key := bearer(c.GetHeader("Authorization"))
	if _, ok, _ := s.Lookup(key); !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid key"})
		return
	}
	var m Machine
	if err := c.ShouldBindJSON(&m); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	if err := s.ReportMachine(key, m); err != nil {
		writeErr(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func reportOIDCMachine(c *gin.Context) {
	s := storeOr503(c)
	if s == nil {
		return
	}
	token := bearer(c.GetHeader("Authorization"))
	principal, ok, _ := VerifyOIDCBearer(c.Request.Context(), token)
	if !ok || !strings.HasPrefix(principal, OIDCPrincipalPrefix) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid OIDC token"})
		return
	}
	var body struct {
		ID    string `json:"id"`
		Label string `json:"label"`
		Kind  string `json:"kind"`
		OS    string `json:"os"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	userID := strings.TrimPrefix(principal, OIDCPrincipalPrefix)
	ip := requestClientIP(c.Request)
	ua := strings.TrimSpace(c.Request.UserAgent())
	id := strings.TrimSpace(body.ID)
	if id == "" {
		id = "oidc-" + Hash(body.Label+"|"+body.OS+"|"+ip)[:12]
	}
	osName := strings.TrimSpace(body.OS)
	if osName == "" {
		osName = inferOSFromUA(ua)
	}
	if s.RecordOIDCClient(userID, id, body.Label, body.Kind, osName, ip, ua) {
		c.JSON(http.StatusForbidden, gin.H{"error": "OIDC client disabled"})
		return
	}
	c.Status(http.StatusNoContent)
}

func updateMyOIDCClient(c *gin.Context) {
	var p OIDCClientPatch
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	client, err := Default().UpdateOIDCClient(sessionUser(c).ID, c.Param("id"), p)
	if err != nil {
		writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"oidc_client": client})
}

func deleteMyOIDCClient(c *gin.Context) {
	if err := Default().DeleteOIDCClient(sessionUser(c).ID, c.Param("id")); err != nil {
		writeErr(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// ConfigKeys is what importing needs from the management handler.
type ConfigKeys interface {
	HasClientAPIKey(key string) bool
	RemoveClientAPIKey(ctx context.Context, key string) error
}

// RegisterAdminRoutes adds the admin routes under a group the management
// key already guards.
func RegisterAdminRoutes(g gin.IRoutes, keys ConfigKeys) {
	g.GET("/skid/users", adminUsers)
	g.POST("/skid/users", adminCreateUser)
	g.PATCH("/skid/users/:id", adminUpdateUser)
	g.DELETE("/skid/users/:id", adminDeleteUser)
	g.POST("/skid/users/:id/sign-in-link", adminSignInLink)
	g.POST("/skid/users/:id/keys", func(c *gin.Context) { adminCreateKey(c, keys) })
	g.PATCH("/skid/users/:id/keys/:keyId", adminUpdateKey)
	g.DELETE("/skid/users/:id/keys/:keyId", adminDeleteKey)
	g.PATCH("/skid/users/:id/oidc-clients/:clientId", adminUpdateOIDCClient)
	g.DELETE("/skid/users/:id/oidc-clients/:clientId", adminDeleteOIDCClient)
	g.GET("/skid/users/:id/usage", adminUsage)
	g.GET("/skid/models", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"models": AllowedModels()}) })
}

func adminUsers(c *gin.Context) {
	s := storeOr503(c)
	if s == nil {
		return
	}
	out := []UserView{}
	for _, u := range s.Users() {
		out = append(out, s.userView(u))
	}
	c.JSON(http.StatusOK, gin.H{"users": out})
}

func adminCreateUser(c *gin.Context) {
	s := storeOr503(c)
	if s == nil {
		return
	}
	var p UserPatch
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	u, err := s.CreateUser(p)
	if err != nil {
		writeErr(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"user": s.userView(u)})
}

func adminUpdateUser(c *gin.Context) {
	s := storeOr503(c)
	if s == nil {
		return
	}
	var p UserPatch
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	u, err := s.UpdateUser(c.Param("id"), p)
	if err != nil {
		writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": s.userView(u)})
}

func adminDeleteUser(c *gin.Context) {
	s := storeOr503(c)
	if s == nil {
		return
	}
	if err := s.DeleteUser(c.Param("id")); err != nil {
		writeErr(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// adminSignInLink returns a sign-in link for the admin to pass on, for when
// mail is not configured or did not arrive.
func adminSignInLink(c *gin.Context) {
	s := storeOr503(c)
	if s == nil {
		return
	}
	u, err := s.User(c.Param("id"))
	if err != nil {
		writeErr(c, err)
		return
	}
	if u.Disabled {
		c.JSON(http.StatusConflict, gin.H{"error": "the user is disabled"})
		return
	}
	link := SignInLink(s.NewMagicToken(u.ID))
	if link == "" {
		c.JSON(http.StatusConflict, gin.H{"error": PanelURLEnv + " is not set"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"url": link, "expires_at": time.Now().Add(magicLinkTTL)})
}

func adminCreateKey(c *gin.Context, keys ConfigKeys) {
	s := storeOr503(c)
	if s == nil {
		return
	}
	var body struct {
		KeyPatch
		// Import is an existing client key from config.yaml's api-keys to
		// give the user. It moves out of config.yaml.
		Import string `json:"import"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	userID := c.Param("id")
	if body.Import == "" {
		k, secret, err := s.CreateKey(userID, body.KeyPatch)
		if err != nil {
			writeErr(c, err)
			return
		}
		c.JSON(http.StatusCreated, gin.H{"key": s.keyView(k), "secret": secret})
		return
	}
	plain := strings.TrimSpace(body.Import)
	if keys == nil || !keys.HasClientAPIKey(plain) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "that key is not in config.yaml's api-keys"})
		return
	}
	// The store first: if removing it from config.yaml then fails, the key
	// works as the user's key and can be imported again.
	k, err := s.ImportKey(userID, plain, body.KeyPatch)
	if err != nil {
		writeErr(c, err)
		return
	}
	if errRemove := keys.RemoveClientAPIKey(c.Request.Context(), plain); errRemove != nil {
		log.WithError(errRemove).Error("skid users: imported key still in config.yaml")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "the key is the user's now, but removing it from config.yaml failed; remove it by hand", "key": s.keyView(k)})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"key": s.keyView(k)})
}

func adminUpdateKey(c *gin.Context) {
	s := storeOr503(c)
	if s == nil {
		return
	}
	var p KeyPatch
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	k, err := s.UpdateKeyAsAdmin(c.Param("id"), c.Param("keyId"), p)
	if err != nil {
		writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"key": s.keyView(k)})
}

func adminDeleteKey(c *gin.Context) {
	s := storeOr503(c)
	if s == nil {
		return
	}
	if err := s.DeleteKey(c.Param("id"), c.Param("keyId")); err != nil {
		writeErr(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func adminUpdateOIDCClient(c *gin.Context) {
	s := storeOr503(c)
	if s == nil {
		return
	}
	var p OIDCClientPatch
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	client, err := s.UpdateOIDCClient(c.Param("id"), c.Param("clientId"), p)
	if err != nil {
		writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"oidc_client": client})
}

func adminDeleteOIDCClient(c *gin.Context) {
	s := storeOr503(c)
	if s == nil {
		return
	}
	if err := s.DeleteOIDCClient(c.Param("id"), c.Param("clientId")); err != nil {
		writeErr(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func adminUsage(c *gin.Context) {
	s := storeOr503(c)
	if s == nil {
		return
	}
	if _, err := s.User(c.Param("id")); err != nil {
		writeErr(c, err)
		return
	}
	series, err := s.KeySeries(c.Param("id"), c.Query("key"), c.Query("range"))
	if err != nil {
		writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, series)
}
