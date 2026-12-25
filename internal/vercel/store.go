// Package vercel provides Vercel OAuth device-flow login, automatic token
// refresh, and an authenticated reverse proxy for the fx CLI's Vercel AI
// Gateway routes (/coding-agent/v1/models, /coding-agent/v1/credits, and
// /v4/ai/language-model).
package vercel

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultIssuer is Vercel's OIDC issuer.
	DefaultIssuer = "https://vercel.com"
	// DefaultClientID is the public OAuth client ID used by fx login.
	DefaultClientID = "cl_zzh5hiOZbwJ9bfqEcYqPIJv3TaPaEYL0"
	// DefaultScope matches fx login's requested scopes.
	DefaultScope = "openid offline_access"
	// DefaultGatewayURL is Vercel AI Gateway's origin.
	DefaultGatewayURL = "https://ai-gateway.vercel.sh"
	// DefaultDeviceAuthURL is Vercel's OAuth device authorization endpoint.
	DefaultDeviceAuthURL = "https://api.vercel.com/login/oauth/device-authorization"
	// DefaultTokenURL is Vercel's OAuth token endpoint.
	DefaultTokenURL = "https://api.vercel.com/login/oauth/token"
	// DefaultTeamsURL lists Vercel teams for the signed-in account.
	DefaultTeamsURL = "https://api.vercel.com/v2/teams"
	// DefaultUserInfoURL returns the signed-in Vercel account's subject ID.
	DefaultUserInfoURL = "https://api.vercel.com/login/oauth/userinfo"

	// CredentialFileName is stored inside skid's auth-dir (mode 0600).
	CredentialFileName = "vercel.json"
	// APIKeyEnv is an optional static fallback if no OAuth login file exists.
	APIKeyEnv = "SKID_VERCEL_API_KEY"
	// ClientIDEnv overrides DefaultClientID when needed.
	ClientIDEnv = "SKID_VERCEL_CLIENT_ID"

	refreshSkew = 2 * time.Minute
)

var (
	// ErrNotConfigured indicates neither an OAuth login nor a static key exists.
	ErrNotConfigured = errors.New("vercel: not configured")
	// ErrNoRefreshToken indicates the stored OAuth login cannot be refreshed.
	ErrNoRefreshToken = errors.New("vercel: no refresh token stored")
)

// Credential mirrors fx's OAuth credential JSON schema with team metadata.
type Credential struct {
	Version      int    `json:"version"`
	Issuer       string `json:"issuer"`
	ClientID     string `json:"client_id"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresAtMS  int64  `json:"expires_at_ms,omitempty"`
	Scope        string `json:"scope,omitempty"`
	TokenType    string `json:"token_type,omitempty"`
	AccountID    string `json:"account_id,omitempty"`
	TeamID       string `json:"team_id,omitempty"`
	TeamSlug     string `json:"team_slug,omitempty"`
}

// CredentialStatus is the non-secret view exposed by the management API.
type CredentialStatus struct {
	Configured      bool   `json:"configured"`
	AuthMode        string `json:"auth_mode,omitempty"`
	AccountID       string `json:"account_id,omitempty"`
	TeamID          string `json:"team_id,omitempty"`
	TeamSlug        string `json:"team_slug,omitempty"`
	ExpiresAtMS     int64  `json:"expires_at_ms,omitempty"`
	Expired         bool   `json:"expired,omitempty"`
	HasRefreshToken bool   `json:"has_refresh_token,omitempty"`
}

// LoginState describes an in-progress or completed device-flow login.
type LoginState struct {
	State                   string `json:"state"`
	Status                  string `json:"status"` // pending, ok, error
	UserCode                string `json:"user_code,omitempty"`
	VerificationURI         string `json:"verification_uri,omitempty"`
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`
	ExpiresAt               string `json:"expires_at,omitempty"`
	Error                   string `json:"error,omitempty"`
}

// Store persists and refreshes the Vercel OAuth credential inside authDir.
type Store struct {
	authDirFunc func() string
	mu          sync.Mutex
	now         func() time.Time

	loginMu sync.Mutex
	login   *LoginState
	cancel  func()
}

// NewStore creates a Store that resolves skid's auth-dir dynamically.
func NewStore(authDirFunc func() string) *Store {
	return &Store{
		authDirFunc: authDirFunc,
		now:         time.Now,
	}
}

func (s *Store) path() (string, error) {
	dir := ""
	if s.authDirFunc != nil {
		dir = strings.TrimSpace(s.authDirFunc())
	}
	if dir == "" {
		return "", errors.New("vercel: auth-dir is not configured")
	}
	return filepath.Join(dir, CredentialFileName), nil
}

// Load reads the persisted Vercel OAuth credential, or returns nil, nil if absent.
func (s *Store) Load() (*Credential, error) {
	p, err := s.path()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("vercel: read credential: %w", err)
	}
	var cred Credential
	if err = json.Unmarshal(raw, &cred); err != nil {
		return nil, fmt.Errorf("vercel: parse credential: %w", err)
	}
	return &cred, nil
}

// Save atomically writes the credential file with mode 0600.
func (s *Store) Save(cred *Credential) error {
	if cred == nil {
		return errors.New("vercel: nil credential")
	}
	p, err := s.path()
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("vercel: create auth-dir: %w", err)
	}
	data, err := json.MarshalIndent(cred, "", "  ")
	if err != nil {
		return fmt.Errorf("vercel: marshal credential: %w", err)
	}
	data = append(data, '\n')
	tmp := p + ".tmp"
	if err = os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("vercel: write temp credential: %w", err)
	}
	if err = os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("vercel: chmod temp credential: %w", err)
	}
	if err = os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("vercel: commit credential: %w", err)
	}
	return nil
}

// Delete removes the persisted Vercel OAuth credential file.
func (s *Store) Delete() error {
	p, err := s.path()
	if err != nil {
		return err
	}
	if err = os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("vercel: delete credential: %w", err)
	}
	return nil
}

// Status returns a non-secret summary of the active Vercel auth configuration.
func (s *Store) Status() (CredentialStatus, *LoginState) {
	s.mu.Lock()
	cred, err := s.Load()
	s.mu.Unlock()
	nowMS := s.now().UnixMilli()

	var st CredentialStatus
	if err == nil && cred != nil && strings.TrimSpace(cred.AccessToken) != "" {
		st = CredentialStatus{
			Configured:      true,
			AuthMode:        "oauth",
			AccountID:       cred.AccountID,
			TeamID:          cred.TeamID,
			TeamSlug:        cred.TeamSlug,
			ExpiresAtMS:     cred.ExpiresAtMS,
			Expired:         cred.ExpiresAtMS > 0 && nowMS >= cred.ExpiresAtMS,
			HasRefreshToken: strings.TrimSpace(cred.RefreshToken) != "",
		}
	} else if strings.TrimSpace(os.Getenv(APIKeyEnv)) != "" {
		st = CredentialStatus{
			Configured: true,
			AuthMode:   "api_key",
		}
	}

	s.loginMu.Lock()
	var loginCopy *LoginState
	if s.login != nil {
		c := *s.login
		loginCopy = &c
	}
	s.loginMu.Unlock()
	return st, loginCopy
}

func (s *Store) setLogin(state *LoginState, cancel func()) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	s.login = state
	s.cancel = cancel
}

func (s *Store) updateLogin(expectedState string, fn func(*LoginState)) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.login == nil || s.login.State != expectedState {
		return
	}
	fn(s.login)
}

func (s *Store) cancelLogin() {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	s.login = nil
}

func randomState() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
