package vercel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
)

const maxReplayBodyBytes = 16 << 20

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

// Service coordinates Vercel OAuth authentication and proxying for fx.
type Service struct {
	Store     *Store
	Endpoints Endpoints
	Client    *http.Client
	Transport http.RoundTripper
}

// NewService constructs a Service using production Vercel endpoints.
func NewService(authDirFunc func() string) *Service {
	return &Service{
		Store:     NewStore(authDirFunc),
		Endpoints: DefaultEndpoints(),
		Client:    &http.Client{Timeout: 30 * time.Second},
	}
}

// AuthResult holds the upstream bearer token and team ID for one request.
type AuthResult struct {
	Token    string
	TeamID   string
	TeamSlug string
	IsOAuth  bool
}

// ResolveAuth returns a valid Vercel bearer token (refreshing proactively when
// near expiry or when forceRefresh is true).
func (sv *Service) ResolveAuth(ctx context.Context, forceRefresh bool) (AuthResult, error) {
	sv.Store.mu.Lock()
	defer sv.Store.mu.Unlock()

	cred, err := sv.Store.Load()
	if err == nil && cred != nil && strings.TrimSpace(cred.AccessToken) != "" {
		nowMS := sv.Store.now().UnixMilli()
		needsRefresh := forceRefresh || (cred.ExpiresAtMS > 0 && nowMS >= cred.ExpiresAtMS-refreshSkew.Milliseconds())
		if needsRefresh {
			if strings.TrimSpace(cred.RefreshToken) != "" {
				refreshed, errRef := Refresh(ctx, sv.httpClient(), sv.Endpoints, cred, sv.Store.now)
				if errRef != nil {
					if forceRefresh || (cred.ExpiresAtMS > 0 && nowMS >= cred.ExpiresAtMS) {
						return AuthResult{}, errRef
					}
					log.WithError(errRef).Warn("vercel: proactive token refresh failed; using current token")
				} else {
					if errSave := sv.Store.Save(refreshed); errSave != nil {
						return AuthResult{}, errSave
					}
					cred = refreshed
				}
			} else if forceRefresh {
				return AuthResult{}, ErrNoRefreshToken
			}
		}
		return AuthResult{
			Token:    cred.AccessToken,
			TeamID:   cred.TeamID,
			TeamSlug: cred.TeamSlug,
			IsOAuth:  true,
		}, nil
	}

	if apiKey := strings.TrimSpace(os.Getenv(APIKeyEnv)); apiKey != "" {
		return AuthResult{Token: apiKey, IsOAuth: false}, nil
	}
	if err != nil {
		return AuthResult{}, err
	}
	return AuthResult{}, ErrNotConfigured
}

func (sv *Service) httpClient() *http.Client {
	if sv.Client != nil {
		return sv.Client
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// RegisterRoutes mounts fx's Vercel AI Gateway endpoints behind skid's AuthMiddleware.
func (sv *Service) RegisterRoutes(engine *gin.Engine, authMiddleware gin.HandlerFunc) {
	h := sv.proxyHandler()
	if authMiddleware != nil {
		engine.GET("/coding-agent/v1/models", authMiddleware, h)
		engine.GET("/coding-agent/v1/credits", authMiddleware, h)
		engine.POST("/v4/ai/language-model", authMiddleware, h)
		return
	}
	engine.GET("/coding-agent/v1/models", h)
	engine.GET("/coding-agent/v1/credits", h)
	engine.POST("/v4/ai/language-model", h)
}

// RegisterAdminRoutes mounts Vercel OAuth device-flow login routes under v8 management.
func (sv *Service) RegisterAdminRoutes(v8 gin.IRoutes) {
	v8.GET("/skid/vercel/status", sv.handleStatus)
	v8.POST("/skid/vercel/login", sv.handleStartLogin)
	v8.POST("/skid/vercel/team", sv.handleSetTeam)
	v8.DELETE("/skid/vercel/login", sv.handleLogout)
}

func (sv *Service) handleStatus(c *gin.Context) {
	credStatus, login := sv.Store.Status()
	c.JSON(http.StatusOK, gin.H{
		"credential": credStatus,
		"login":      login,
	})
}

func (sv *Service) handleStartLogin(c *gin.Context) {
	state, err := randomState()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate login state"})
		return
	}
	device, err := StartDeviceFlow(c.Request.Context(), sv.httpClient(), sv.Endpoints)
	if err != nil {
		log.WithError(err).Error("vercel: failed to start device flow")
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to start Vercel device login"})
		return
	}
	expiresAt := sv.Store.now().Add(time.Duration(device.ExpiresIn) * time.Second).UTC().Format(time.RFC3339)
	ls := &LoginState{
		State:                   state,
		Status:                  "pending",
		UserCode:                device.UserCode,
		VerificationURI:         device.VerificationURI,
		VerificationURIComplete: device.VerificationURIComplete,
		ExpiresAt:               expiresAt,
	}
	pollCtx, cancel := context.WithCancel(context.Background())
	sv.Store.setLogin(ls, cancel)

	go func() {
		defer cancel()
		cred, errPoll := PollDeviceToken(pollCtx, sv.httpClient(), sv.Endpoints, device, sv.Store.now)
		if errPoll != nil {
			if errors.Is(errPoll, context.Canceled) {
				return
			}
			log.WithError(errPoll).Warn("vercel: device login failed")
			sv.Store.updateLogin(state, func(s *LoginState) {
				s.Status = "error"
				s.Error = errPoll.Error()
			})
			return
		}
		if sub, errSub := FetchUserID(pollCtx, sv.httpClient(), sv.Endpoints, cred.AccessToken); errSub == nil {
			cred.AccountID = sub
		}
		if teams, errTeams := FetchTeams(pollCtx, sv.httpClient(), sv.Endpoints, cred.AccessToken); errTeams == nil && len(teams) > 0 {
			cred.TeamID = teams[0].ID
			cred.TeamSlug = teams[0].Slug
		}
		sv.Store.mu.Lock()
		errSave := sv.Store.Save(cred)
		sv.Store.mu.Unlock()
		if errSave != nil {
			log.WithError(errSave).Error("vercel: save credential failed")
			sv.Store.updateLogin(state, func(s *LoginState) {
				s.Status = "error"
				s.Error = "failed to save Vercel credential"
			})
			return
		}
		sv.Store.updateLogin(state, func(s *LoginState) {
			s.Status = "ok"
			s.UserCode = ""
			s.VerificationURIComplete = ""
		})
	}()

	c.JSON(http.StatusOK, gin.H{
		"status":                    "pending",
		"state":                     state,
		"user_code":                 device.UserCode,
		"verification_uri":          device.VerificationURI,
		"verification_uri_complete": device.VerificationURIComplete,
		"expires_in":                device.ExpiresIn,
	})
}

func (sv *Service) handleSetTeam(c *gin.Context) {
	var body struct {
		TeamID   string `json:"team_id"`
		TeamSlug string `json:"team_slug"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	want := strings.TrimSpace(firstNonEmpty(body.TeamID, body.TeamSlug))
	if want == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "team_id or team_slug is required"})
		return
	}
	auth, err := sv.ResolveAuth(c.Request.Context(), false)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}
	teams, err := FetchTeams(c.Request.Context(), sv.httpClient(), sv.Endpoints, auth.Token)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to list Vercel teams"})
		return
	}
	var chosen *Team
	for i := range teams {
		if teams[i].ID == want || teams[i].Slug == want {
			chosen = &teams[i]
			break
		}
	}
	if chosen == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "team not found on this Vercel account"})
		return
	}
	sv.Store.mu.Lock()
	cred, errLoad := sv.Store.Load()
	if errLoad == nil && cred != nil {
		cred.TeamID = chosen.ID
		cred.TeamSlug = chosen.Slug
		errLoad = sv.Store.Save(cred)
	}
	sv.Store.mu.Unlock()
	if errLoad != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update team"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"team_id": chosen.ID, "team_slug": chosen.Slug})
}

func (sv *Service) handleLogout(c *gin.Context) {
	sv.Store.cancelLogin()
	sv.Store.mu.Lock()
	err := sv.Store.Delete()
	sv.Store.mu.Unlock()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to remove Vercel credential"})
		return
	}
	c.Status(http.StatusNoContent)
}

func (sv *Service) proxyHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		target, err := url.Parse(strings.TrimRight(sv.Endpoints.GatewayURL, "/"))
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "invalid Vercel gateway URL"})
			return
		}
		auth, err := sv.ResolveAuth(c.Request.Context(), false)
		if err != nil {
			if errors.Is(err, ErrNotConfigured) {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{
					"message": "vercel oauth is not configured on skid; sign in via /v8/management/skid/vercel/login",
				}})
				return
			}
			log.WithError(err).Error("vercel: resolve auth failed")
			c.JSON(http.StatusBadGateway, gin.H{"error": gin.H{"message": "vercel auth unavailable"}})
			return
		}

		// Buffer body up to maxReplayBodyBytes so an OAuth 401 can refresh once and retry.
		var bodyBytes []byte
		if c.Request.Body != nil && c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
			bodyBytes, err = io.ReadAll(io.LimitReader(c.Request.Body, maxReplayBodyBytes+1))
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"message": "failed to read request body"}})
				return
			}
			if len(bodyBytes) > maxReplayBodyBytes {
				c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": gin.H{"message": "request body too large"}})
				return
			}
		}

		doProxy := func(a AuthResult, retryOn401 bool) bool {
			retried := false
			proxy := &httputil.ReverseProxy{
				FlushInterval: -1,
				Transport:     sv.Transport,
				Director: func(req *http.Request) {
					req.URL.Scheme = target.Scheme
					req.URL.Host = target.Host
					req.Host = target.Host
					for _, h := range hopByHopHeaders {
						req.Header.Del(h)
					}
					req.Header.Del("Authorization")
					req.Header.Del("X-Api-Key")
					req.Header.Del("X-Goog-Api-Key")
					req.Header.Del("X-Vercel-Ai-Gateway-Team")
					req.Header.Set("Authorization", "Bearer "+a.Token)
					q := req.URL.Query()
					q.Del("teamId")
					if a.TeamID != "" {
						q.Set("teamId", a.TeamID)
						req.Header.Set("X-Vercel-Ai-Gateway-Team", a.TeamID)
					}
					req.URL.RawQuery = q.Encode()
					if bodyBytes != nil {
						req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
						req.ContentLength = int64(len(bodyBytes))
					}
				},
				ModifyResponse: func(resp *http.Response) error {
					if retryOn401 && a.IsOAuth && resp.StatusCode == http.StatusUnauthorized {
						retried = true
						return errRetry401
					}
					return nil
				},
				ErrorHandler: func(w http.ResponseWriter, r *http.Request, e error) {
					if errors.Is(e, errRetry401) {
						return
					}
					log.WithError(e).Error("vercel: upstream proxy error")
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadGateway)
					_, _ = w.Write([]byte(`{"error":{"message":"vercel gateway unreachable"}}`))
				},
			}
			proxy.ServeHTTP(c.Writer, c.Request)
			return retried
		}

		if doProxy(auth, true) {
			refreshed, errRef := sv.ResolveAuth(c.Request.Context(), true)
			if errRef != nil {
				log.WithError(errRef).Warn("vercel: 401 retry refresh failed")
				c.JSON(http.StatusBadGateway, gin.H{"error": gin.H{"message": "vercel oauth refresh failed"}})
				return
			}
			doProxy(refreshed, false)
		}
	}
}

var errRetry401 = errors.New("vercel: retry after 401")
