// Package skidusers adds users and their own client keys to skid (skid; see
// FORK.md). An admin creates a user by email; the user signs in with a magic
// link and creates keys, each with its own model scope, token quota and
// machine label. Keys are stored only as SHA-256 hashes in skid-users.json
// next to config.yaml, and their usage in skid-usage.json.
package skidusers

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	log "github.com/sirupsen/logrus"
)

const (
	// KeyPrefix starts every key skid issues to a user.
	KeyPrefix = "sk-skid-u-"
	// SessionPrefix starts every dashboard session token. A session never
	// authenticates a model request.
	SessionPrefix = "skid-session-"

	usersFile        = "skid-users.json"
	sessionTTL       = 30 * 24 * time.Hour
	magicLinkTTL     = 15 * time.Minute
	maxKeysPerUser        = 50
	maxOIDCClientsPerUser = 50
	maxScopePatterns      = 100
	maxNameLength         = 80
	maxLabelLength        = 80
	maxOSLength           = 80
	maxIPLength           = 64
	maxUserAgentLength    = 200
	oidcClientSaveWindow  = 60 * time.Second
)

// MachineKinds are the machine icons T3 Code knows.
var MachineKinds = []string{"server", "cloud", "linux", "desktop", "laptop", "mac-mini", "mac-studio"}

// Scope limits the models a user or key can list and call. It takes the same
// fields and matching rules as access.model-scopes, without its selectors.
type Scope struct {
	Providers         []string `json:"providers,omitempty"`
	Models            []string `json:"models,omitempty"`
	ExcludedProviders []string `json:"excluded-providers,omitempty"`
	ExcludedModels    []string `json:"excluded-models,omitempty"`
}

// ModelScope returns the scope in access.model-scopes form, or nil when it
// allows every model.
func (s *Scope) ModelScope() *internalconfig.APIKeyModelScope {
	if s == nil || (len(s.Providers) == 0 && len(s.Models) == 0 && len(s.ExcludedProviders) == 0 && len(s.ExcludedModels) == 0) {
		return nil
	}
	return &internalconfig.APIKeyModelScope{Providers: s.Providers, Models: s.Models,
		ExcludedProviders: s.ExcludedProviders, ExcludedModels: s.ExcludedModels}
}

// Limits caps the tokens spent per calendar window, in skid's time zone. Zero
// means no limit. Tokens are input, cache writes and output; cache reads are
// free.
type Limits struct {
	Daily   int64 `json:"daily,omitempty"`
	Weekly  int64 `json:"weekly,omitempty"`
	Monthly int64 `json:"monthly,omitempty"`
}

// Machine labels a key with the machine that uses it, as T3 Code labels
// machines: a friendly name and a kind icon. Source is "detected" when the
// setup script reported it and "user" when the user set it; a detected value
// never replaces the user's.
type Machine struct {
	Label  string `json:"label,omitempty"`
	Kind   string `json:"kind,omitempty"`
	Source string `json:"source,omitempty"`
}

// Key is one client key of a user.
type Key struct {
	ID        string    `json:"id"`
	Name      string    `json:"name,omitempty"`
	Hash      string    `json:"sha256"`
	Last4     string    `json:"last4"`
	CreatedAt time.Time `json:"created_at"`
	Disabled  bool      `json:"disabled,omitempty"`
	// AdminDisabled is set by skid's admin; the key's user cannot clear it.
	AdminDisabled bool     `json:"admin_disabled,omitempty"`
	Scope         *Scope   `json:"scope,omitempty"`
	Limits        Limits   `json:"limits"`
	Machine       *Machine `json:"machine,omitempty"`
	OIDCClientID  string   `json:"oidc_client_id,omitempty"`
}

// OIDCClient is a machine or harness that authenticated via an OIDC Bearer token.
type OIDCClient struct {
	ID        string    `json:"id"`
	Label     string    `json:"label,omitempty"`
	Kind      string    `json:"kind,omitempty"`
	OS        string    `json:"os,omitempty"`
	IP        string    `json:"ip,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Disabled  bool      `json:"disabled,omitempty"`
}

// User is someone skid's admin let in. Scope and Limits are the admin's
// ceiling over all the user's keys.
type User struct {
	ID          string       `json:"id"`
	Email       string       `json:"email"`
	Name        string       `json:"name,omitempty"`
	CreatedAt   time.Time    `json:"created_at"`
	Disabled    bool         `json:"disabled,omitempty"`
	Scope       *Scope       `json:"scope,omitempty"`
	Limits      Limits       `json:"limits"`
	Keys        []Key        `json:"keys"`
	OIDCClients []OIDCClient `json:"oidc_clients,omitempty"`
}

type session struct {
	Hash    string    `json:"sha256"`
	UserID  string    `json:"user_id"`
	Expires time.Time `json:"expires"`
}

// tombstone is a deleted key: refused even when a copy of the key is still in
// config.yaml's api-keys, and still its user's for requests that were running
// when it was deleted.
type tombstone struct {
	Hash   string `json:"sha256"`
	UserID string `json:"user_id,omitempty"`
	KeyID  string `json:"key_id,omitempty"`
}

type usersData struct {
	Users      []User      `json:"users"`
	Tombstones []tombstone `json:"tombstones,omitempty"`
	Sessions   []session   `json:"sessions,omitempty"`
}

type magicToken struct {
	userID  string
	expires time.Time
}

// Store holds the users, their keys and sessions. It is safe for concurrent use.
type Store struct {
	dir string
	now func() time.Time

	mu         sync.RWMutex
	data       usersData
	byHash     map[string][2]int // key hash -> user index, key index
	tombstones map[string]tombstone
	sessions   map[string]*session
	magic      map[string]magicToken
	saved      []byte // skid-users.json as last read or written

	usage *usageBook
}

// Errors the HTTP layer maps to status codes.
var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("already exists")
	ErrInvalid  = errors.New("invalid")
)

// Open loads the store from dir, creating nothing until the first change.
func Open(dir string) (*Store, error) {
	s := &Store{dir: dir, now: time.Now, magic: map[string]magicToken{}}
	raw, err := os.ReadFile(filepath.Join(dir, usersFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("skid users: read %s: %w", usersFile, err)
	default:
		if errUnmarshal := json.Unmarshal(raw, &s.data); errUnmarshal != nil {
			return nil, fmt.Errorf("skid users: parse %s: %w", usersFile, errUnmarshal)
		}
		s.saved = raw
	}
	s.reindexLocked()
	usage, errUsage := openUsageBook(dir, s.now)
	if errUsage != nil {
		return nil, errUsage
	}
	s.usage = usage
	return s, nil
}

func (s *Store) reindexLocked() {
	s.byHash = map[string][2]int{}
	for ui := range s.data.Users {
		for ki := range s.data.Users[ui].Keys {
			s.byHash[s.data.Users[ui].Keys[ki].Hash] = [2]int{ui, ki}
		}
	}
	s.tombstones = map[string]tombstone{}
	for _, t := range s.data.Tombstones {
		s.tombstones[t.Hash] = t
	}
	s.sessions = map[string]*session{}
	for i := range s.data.Sessions {
		s.sessions[s.data.Sessions[i].Hash] = &s.data.Sessions[i]
	}
}

// saveLocked writes skid-users.json atomically, readable by skid's user only.
// When the write fails, the change is undone in memory too, back to the state
// last read or written.
func (s *Store) saveLocked() error {
	now := s.now()
	kept := s.data.Sessions[:0]
	for _, sess := range s.data.Sessions {
		if sess.Expires.After(now) {
			kept = append(kept, sess)
		}
	}
	s.data.Sessions = kept
	s.reindexLocked()
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	if err = writeFileAtomic(filepath.Join(s.dir, usersFile), raw); err != nil {
		s.revertLocked()
		return fmt.Errorf("skid users: save: %w", err)
	}
	s.saved = raw
	return nil
}

func (s *Store) revertLocked() {
	var saved usersData
	if len(s.saved) > 0 {
		if err := json.Unmarshal(s.saved, &saved); err != nil {
			log.WithError(err).Error("skid users: restore after a failed save")
			return
		}
	}
	s.data = saved
	s.reindexLocked()
}

func writeFileAtomic(path string, raw []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		if errRemove := os.Remove(name); errRemove != nil && !errors.Is(errRemove, os.ErrNotExist) {
			log.WithError(errRemove).Debug("skid users: remove temp file")
		}
	}()
	if _, err = tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Chmod(name, 0o600); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// Hash returns the hex SHA-256 of a key or token.
func Hash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func randomHex(n int) string {
	b := make([]byte, n)
	// crypto/rand.Read never fails (Go 1.24+).
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func newID(prefix string) string { return prefix + randomHex(8) }

// NormalizeEmail lowercases and validates an email address.
func NormalizeEmail(email string) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || len(email) > 254 {
		return "", fmt.Errorf("%w: email", ErrInvalid)
	}
	return email, nil
}

func cleanText(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return s
}

func cleanScope(scope *Scope) (*Scope, error) {
	if scope == nil {
		return nil, nil
	}
	var err error
	clean := func(name string, in []string) []string {
		var out []string
		for _, p := range in {
			p = strings.TrimSpace(p)
			if p == "" || slices.Contains(out, p) {
				continue
			}
			if len(p) > 200 || len(out) >= maxScopePatterns {
				// Never drop a pattern quietly: dropping an exclusion widens the scope.
				err = fmt.Errorf("%w: %s takes at most %d patterns of up to 200 characters", ErrInvalid, name, maxScopePatterns)
				return nil
			}
			out = append(out, p)
		}
		return out
	}
	out := &Scope{Providers: clean("providers", scope.Providers), Models: clean("models", scope.Models),
		ExcludedProviders: clean("excluded-providers", scope.ExcludedProviders), ExcludedModels: clean("excluded-models", scope.ExcludedModels)}
	if err != nil {
		return nil, err
	}
	if out.ModelScope() == nil {
		return nil, nil
	}
	return out, nil
}

func cleanLimits(l Limits) (Limits, error) {
	if l.Daily < 0 || l.Weekly < 0 || l.Monthly < 0 {
		return Limits{}, fmt.Errorf("%w: limits must not be negative", ErrInvalid)
	}
	return l, nil
}

func cleanMachine(m *Machine, source string) (*Machine, error) {
	if m == nil {
		return nil, nil
	}
	out := &Machine{Label: cleanText(m.Label, maxLabelLength), Kind: strings.TrimSpace(m.Kind), Source: source}
	if out.Kind != "" && !slices.Contains(MachineKinds, out.Kind) {
		return nil, fmt.Errorf("%w: machine kind must be one of %s", ErrInvalid, strings.Join(MachineKinds, ", "))
	}
	if out.Label == "" && out.Kind == "" {
		return nil, nil
	}
	return out, nil
}

// Grant is what a presented key may do.
type Grant struct {
	// Key is the presented key itself, kept in memory only.
	Key           string
	UserID, KeyID string
	// Scopes are the user's ceiling and the key's own scope; nil allows all.
	UserScope, KeyScope   *internalconfig.APIKeyModelScope
	UserLimits, KeyLimits Limits
}

// Lookup reports what a presented key is: ok with a grant for an enabled
// user key, refused for a disabled or deleted key (or a key of a disabled
// user), and neither for a key skid's users do not own.
func (s *Store) Lookup(key string) (grant Grant, ok, refused bool) {
	if s == nil || key == "" {
		return Grant{}, false, false
	}
	if strings.HasPrefix(key, OIDCPrincipalPrefix) {
		userID := strings.TrimPrefix(key, OIDCPrincipalPrefix)
		s.mu.RLock()
		defer s.mu.RUnlock()
		ui := s.userIndexLocked(userID)
		if ui < 0 {
			return Grant{}, false, true
		}
		u := &s.data.Users[ui]
		if u.Disabled {
			return Grant{}, false, true
		}
		return Grant{Key: key, UserID: u.ID, KeyID: "oidc", UserScope: u.Scope.ModelScope(),
			UserLimits: u.Limits}, true, false
	}
	h := Hash(key)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, deleted := s.tombstones[h]; deleted {
		return Grant{}, false, true
	}
	idx, found := s.byHash[h]
	if !found {
		return Grant{}, false, false
	}
	u := &s.data.Users[idx[0]]
	k := &u.Keys[idx[1]]
	if u.Disabled || k.Disabled || k.AdminDisabled {
		return Grant{}, false, true
	}
	if k.OIDCClientID != "" {
		if ci := slices.IndexFunc(u.OIDCClients, func(c OIDCClient) bool { return c.ID == k.OIDCClientID }); ci >= 0 && u.OIDCClients[ci].Disabled {
			return Grant{}, false, true
		}
	}
	return Grant{Key: key, UserID: u.ID, KeyID: k.ID, UserScope: u.Scope.ModelScope(), KeyScope: k.Scope.ModelScope(),
		UserLimits: u.Limits, KeyLimits: k.Limits}, true, false
}

// HasUsers reports whether any user exists or any user key was ever deleted.
func (s *Store) HasUsers() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.data.Users) > 0 || len(s.data.Tombstones) > 0
}

// Users returns a copy of every user.
func (s *Store) Users() []User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]User, len(s.data.Users))
	for i := range s.data.Users {
		out[i] = copyUser(s.data.Users[i])
	}
	return out
}

func copyUser(u User) User {
	u.Keys = slices.Clone(u.Keys)
	u.OIDCClients = slices.Clone(u.OIDCClients)
	return u
}

// User returns a copy of one user.
func (s *Store) User(id string) (User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ui := s.userIndexLocked(id)
	if ui < 0 {
		return User{}, ErrNotFound
	}
	return copyUser(s.data.Users[ui]), nil
}

func (s *Store) userIndexLocked(id string) int {
	return slices.IndexFunc(s.data.Users, func(u User) bool { return u.ID == id })
}

// UserPatch changes a user; nil fields stay as they are.
type UserPatch struct {
	Email    *string `json:"email"`
	Name     *string `json:"name"`
	Disabled *bool   `json:"disabled"`
	Scope    *Scope  `json:"scope"`
	Limits   *Limits `json:"limits"`
	// ClearScope removes the user's ceiling scope.
	ClearScope bool `json:"clear_scope"`
}

// CreateUser adds a user.
func (s *Store) CreateUser(p UserPatch) (User, error) {
	if p.Email == nil {
		return User{}, fmt.Errorf("%w: email is required", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u := User{ID: newID("u_"), CreatedAt: s.now().UTC(), Keys: []Key{}}
	if err := s.applyUserPatchLocked(&u, p); err != nil {
		return User{}, err
	}
	s.data.Users = append(s.data.Users, u)
	if err := s.saveLocked(); err != nil {
		return User{}, err
	}
	return copyUser(u), nil
}

// UpdateUser changes a user. Disabling a user ends their sessions.
func (s *Store) UpdateUser(id string, p UserPatch) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ui := s.userIndexLocked(id)
	if ui < 0 {
		return User{}, ErrNotFound
	}
	before := copyUser(s.data.Users[ui])
	u := &s.data.Users[ui]
	if err := s.applyUserPatchLocked(u, p); err != nil {
		*u = before
		return User{}, err
	}
	if u.Disabled {
		s.dropSessionsLocked(u.ID)
	}
	if err := s.saveLocked(); err != nil {
		return User{}, err
	}
	return copyUser(*u), nil
}

func (s *Store) applyUserPatchLocked(u *User, p UserPatch) error {
	if p.Email != nil {
		email, err := NormalizeEmail(*p.Email)
		if err != nil {
			return err
		}
		for i := range s.data.Users {
			if s.data.Users[i].ID != u.ID && s.data.Users[i].Email == email {
				return fmt.Errorf("%w: a user with that email", ErrConflict)
			}
		}
		u.Email = email
	}
	if p.Name != nil {
		u.Name = cleanText(*p.Name, maxNameLength)
	}
	if p.Disabled != nil {
		u.Disabled = *p.Disabled
	}
	if p.ClearScope {
		u.Scope = nil
	} else if p.Scope != nil {
		scope, err := cleanScope(p.Scope)
		if err != nil {
			return err
		}
		u.Scope = scope
	}
	if p.Limits != nil {
		limits, err := cleanLimits(*p.Limits)
		if err != nil {
			return err
		}
		u.Limits = limits
	}
	return nil
}

// DeleteUser removes a user and tombstones all their keys.
func (s *Store) DeleteUser(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ui := s.userIndexLocked(id)
	if ui < 0 {
		return ErrNotFound
	}
	for _, k := range s.data.Users[ui].Keys {
		s.data.Tombstones = append(s.data.Tombstones, tombstone{Hash: k.Hash, UserID: id, KeyID: k.ID})
	}
	s.dropSessionsLocked(id)
	s.data.Users = slices.Delete(s.data.Users, ui, ui+1)
	return s.saveLocked()
}

// KeyPatch changes a key; nil fields stay as they are.
type KeyPatch struct {
	Name       *string  `json:"name"`
	Disabled   *bool    `json:"disabled"`
	Scope      *Scope   `json:"scope"`
	ClearScope bool     `json:"clear_scope"`
	Limits     *Limits  `json:"limits"`
	Machine    *Machine `json:"machine"`
	// ClearMachine removes the user's machine label, so a detected one can
	// take its place again.
	ClearMachine bool `json:"clear_machine"`
}

// CreateKey issues a new key for a user. The plaintext key is returned once
// and never stored.
func (s *Store) CreateKey(userID string, p KeyPatch) (Key, string, error) {
	plain := KeyPrefix + randomHex(24)
	k, err := s.addKey(userID, plain, p, nil, "")
	return k, plain, err
}

// CreateKeyWithDetectedMachine issues a new key for a user and persists
// detected machine metadata and optional OIDC client association atomically.
func (s *Store) CreateKeyWithDetectedMachine(userID string, p KeyPatch, m Machine, oidcClientID string) (Key, string, error) {
	clean, err := cleanMachine(&m, "detected")
	if err != nil {
		return Key{}, "", err
	}
	plain := KeyPrefix + randomHex(24)
	k, err := s.addKey(userID, plain, p, clean, cleanText(oidcClientID, maxLabelLength))
	return k, plain, err
}

// ImportKey makes an existing client key one of a user's keys.
func (s *Store) ImportKey(userID, plain string, p KeyPatch) (Key, error) {
	plain = strings.TrimSpace(plain)
	if len(plain) < 16 {
		return Key{}, fmt.Errorf("%w: the key is too short to be a client key", ErrInvalid)
	}
	return s.addKey(userID, plain, p, nil, "")
}

func (s *Store) addKey(userID, plain string, p KeyPatch, detected *Machine, oidcClientID string) (Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ui := s.userIndexLocked(userID)
	if ui < 0 {
		return Key{}, ErrNotFound
	}
	if len(s.data.Users[ui].Keys) >= maxKeysPerUser {
		return Key{}, fmt.Errorf("%w: a user has at most %d keys", ErrInvalid, maxKeysPerUser)
	}
	h := Hash(plain)
	if _, deleted := s.tombstones[h]; deleted {
		return Key{}, fmt.Errorf("%w: that key was deleted", ErrConflict)
	}
	if _, exists := s.byHash[h]; exists {
		return Key{}, fmt.Errorf("%w: that key is already a user's key or was deleted", ErrConflict)
	}
	k := Key{ID: newID("k_"), Hash: h, Last4: plain[len(plain)-4:], CreatedAt: s.now().UTC(), OIDCClientID: oidcClientID}
	if err := applyKeyPatch(&k, p); err != nil {
		return Key{}, err
	}
	if k.Machine == nil && detected != nil {
		k.Machine = detected
	}
	s.data.Users[ui].Keys = append(s.data.Users[ui].Keys, k)
	if err := s.saveLocked(); err != nil {
		return Key{}, err
	}
	s.usage.setOwner(k.ID, userID)
	return k, nil
}

func applyKeyPatch(k *Key, p KeyPatch) error {
	if p.Name != nil {
		k.Name = cleanText(*p.Name, maxNameLength)
	}
	if p.Disabled != nil {
		k.Disabled = *p.Disabled
	}
	if p.ClearScope {
		k.Scope = nil
	} else if p.Scope != nil {
		scope, err := cleanScope(p.Scope)
		if err != nil {
			return err
		}
		k.Scope = scope
	}
	if p.Limits != nil {
		limits, err := cleanLimits(*p.Limits)
		if err != nil {
			return err
		}
		k.Limits = limits
	}
	if p.ClearMachine {
		k.Machine = nil
	} else if p.Machine != nil {
		m, err := cleanMachine(p.Machine, "user")
		if err != nil {
			return err
		}
		k.Machine = m
	}
	return nil
}

// UpdateKey changes one of a user's keys.
func (s *Store) UpdateKey(userID, keyID string, p KeyPatch) (Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ui, ki := s.keyIndexLocked(userID, keyID)
	if ki < 0 {
		return Key{}, ErrNotFound
	}
	k := &s.data.Users[ui].Keys[ki]
	before := *k
	if err := applyKeyPatch(k, p); err != nil {
		*k = before
		return Key{}, err
	}
	if err := s.saveLocked(); err != nil {
		return Key{}, err
	}
	return *k, nil
}

// UpdateKeyAsAdmin changes one of a user's keys for skid's admin. Disabling
// sets the admin's flag, which the key's user cannot clear.
func (s *Store) UpdateKeyAsAdmin(userID, keyID string, p KeyPatch) (Key, error) {
	disabled := p.Disabled
	p.Disabled = nil
	s.mu.Lock()
	defer s.mu.Unlock()
	ui, ki := s.keyIndexLocked(userID, keyID)
	if ki < 0 {
		return Key{}, ErrNotFound
	}
	k := &s.data.Users[ui].Keys[ki]
	before := *k
	if err := applyKeyPatch(k, p); err != nil {
		*k = before
		return Key{}, err
	}
	if disabled != nil {
		k.AdminDisabled = *disabled
	}
	if err := s.saveLocked(); err != nil {
		return Key{}, err
	}
	return *k, nil
}

// DeleteKey removes one of a user's keys and tombstones its hash.
func (s *Store) DeleteKey(userID, keyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ui, ki := s.keyIndexLocked(userID, keyID)
	if ki < 0 {
		return ErrNotFound
	}
	k := s.data.Users[ui].Keys[ki]
	s.data.Tombstones = append(s.data.Tombstones, tombstone{Hash: k.Hash, UserID: userID, KeyID: k.ID})
	s.data.Users[ui].Keys = slices.Delete(s.data.Users[ui].Keys, ki, ki+1)
	return s.saveLocked()
}

// ReportMachine records the machine the setup script detected for a key,
// unless its user labelled the key themselves.
func (s *Store) ReportMachine(key string, m Machine) error {
	clean, err := cleanMachine(&m, "detected")
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, found := s.byHash[Hash(key)]
	if !found {
		return ErrNotFound
	}
	k := &s.data.Users[idx[0]].Keys[idx[1]]
	if k.Machine != nil && k.Machine.Source == "user" {
		return nil
	}
	if (k.Machine == nil && clean == nil) || (k.Machine != nil && clean != nil && *k.Machine == *clean) {
		return nil
	}
	k.Machine = clean
	return s.saveLocked()
}

// RecordOIDCClient records or updates an OIDC machine/client for a user and
// reports whether that client has been disabled.
func (s *Store) RecordOIDCClient(userID, clientID, label, kind, osName, ip, userAgent string) bool {
	if s == nil || userID == "" {
		return false
	}
	clientID = cleanText(clientID, maxLabelLength)
	if clientID == "" {
		return false
	}
	label = cleanText(label, maxLabelLength)
	kind = strings.TrimSpace(kind)
	if kind != "" && !slices.Contains(MachineKinds, kind) {
		kind = ""
	}
	osName = cleanText(osName, maxOSLength)
	ip = cleanText(ip, maxIPLength)
	userAgent = cleanText(userAgent, maxUserAgentLength)

	s.mu.Lock()
	defer s.mu.Unlock()
	ui := s.userIndexLocked(userID)
	if ui < 0 {
		return false
	}
	u := &s.data.Users[ui]
	now := s.now().UTC()
	idx := slices.IndexFunc(u.OIDCClients, func(c OIDCClient) bool { return c.ID == clientID })
	if idx >= 0 {
		c := &u.OIDCClients[idx]
		if c.Disabled {
			return true
		}
		changed := false
		if label != "" && c.Label == "" {
			c.Label = label
			changed = true
		}
		if kind != "" && c.Kind != kind {
			c.Kind = kind
			changed = true
		}
		if osName != "" && c.OS != osName {
			c.OS = osName
			changed = true
		}
		if ip != "" && c.IP != ip {
			c.IP = ip
			changed = true
		}
		if userAgent != "" && c.UserAgent != userAgent {
			c.UserAgent = userAgent
			changed = true
		}
		needSave := changed || now.Sub(c.LastSeen) >= oidcClientSaveWindow
		c.LastSeen = now
		if needSave {
			if err := s.saveLocked(); err != nil {
				log.WithError(err).Warn("skid users: save oidc client")
			}
		}
		return false
	}
	entry := OIDCClient{
		ID:        clientID,
		Label:     label,
		Kind:      kind,
		OS:        osName,
		IP:        ip,
		UserAgent: userAgent,
		FirstSeen: now,
		LastSeen:  now,
	}
	u.OIDCClients = append(u.OIDCClients, entry)
	if len(u.OIDCClients) > maxOIDCClientsPerUser {
		dropIdx := -1
		for i, c := range u.OIDCClients {
			if c.Disabled {
				continue
			}
			if dropIdx < 0 || c.LastSeen.Before(u.OIDCClients[dropIdx].LastSeen) {
				dropIdx = i
			}
		}
		if dropIdx >= 0 {
			u.OIDCClients = slices.Delete(u.OIDCClients, dropIdx, dropIdx+1)
		}
	}
	if err := s.saveLocked(); err != nil {
		log.WithError(err).Warn("skid users: save new oidc client")
	}
	return false
}

// OIDCClientPatch updates an OIDC client's label or disabled state.
type OIDCClientPatch struct {
	Label    *string `json:"label"`
	Disabled *bool   `json:"disabled"`
}

// UpdateOIDCClient updates one OIDC client of a user.
func (s *Store) UpdateOIDCClient(userID, clientID string, p OIDCClientPatch) (OIDCClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ui := s.userIndexLocked(userID)
	if ui < 0 {
		return OIDCClient{}, ErrNotFound
	}
	ci := slices.IndexFunc(s.data.Users[ui].OIDCClients, func(c OIDCClient) bool { return c.ID == clientID })
	if ci < 0 {
		return OIDCClient{}, ErrNotFound
	}
	c := &s.data.Users[ui].OIDCClients[ci]
	if p.Label != nil {
		c.Label = cleanText(*p.Label, maxLabelLength)
	}
	if p.Disabled != nil {
		c.Disabled = *p.Disabled
	}
	if err := s.saveLocked(); err != nil {
		return OIDCClient{}, err
	}
	return *c, nil
}

// DeleteOIDCClient removes one OIDC client from a user and revokes any
// persistent device keys associated with that client atomically.
func (s *Store) DeleteOIDCClient(userID, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ui := s.userIndexLocked(userID)
	if ui < 0 {
		return ErrNotFound
	}
	u := &s.data.Users[ui]
	ci := slices.IndexFunc(u.OIDCClients, func(c OIDCClient) bool { return c.ID == clientID })
	if ci < 0 {
		return ErrNotFound
	}
	u.OIDCClients = slices.Delete(u.OIDCClients, ci, ci+1)
	kept := u.Keys[:0]
	for _, k := range u.Keys {
		if k.OIDCClientID == clientID {
			s.data.Tombstones = append(s.data.Tombstones, tombstone{Hash: k.Hash, UserID: userID, KeyID: k.ID})
			continue
		}
		kept = append(kept, k)
	}
	u.Keys = kept
	return s.saveLocked()
}

func (s *Store) keyIndexLocked(userID, keyID string) (int, int) {
	ui := s.userIndexLocked(userID)
	if ui < 0 {
		return -1, -1
	}
	return ui, slices.IndexFunc(s.data.Users[ui].Keys, func(k Key) bool { return k.ID == keyID })
}

// UserByEmail returns the enabled user with that email.
func (s *Store) UserByEmail(email string) (User, bool) {
	email, err := NormalizeEmail(email)
	if err != nil {
		return User{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range s.data.Users {
		if s.data.Users[i].Email == email && !s.data.Users[i].Disabled {
			return copyUser(s.data.Users[i]), true
		}
	}
	return User{}, false
}

// NewMagicToken returns a single-use sign-in token for a user.
func (s *Store) NewMagicToken(userID string) string {
	token := randomHex(32)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for h, t := range s.magic {
		if !t.expires.After(now) {
			delete(s.magic, h)
		}
	}
	s.magic[Hash(token)] = magicToken{userID: userID, expires: now.Add(magicLinkTTL)}
	return token
}

// Redeem spends a magic token and returns a new session token.
func (s *Store) Redeem(token string) (string, User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := Hash(strings.TrimSpace(token))
	t, found := s.magic[h]
	delete(s.magic, h)
	if !found || !t.expires.After(s.now()) {
		return "", User{}, ErrNotFound
	}
	ui := s.userIndexLocked(t.userID)
	if ui < 0 || s.data.Users[ui].Disabled {
		return "", User{}, ErrNotFound
	}
	plain := SessionPrefix + randomHex(32)
	s.data.Sessions = append(s.data.Sessions, session{Hash: Hash(plain), UserID: t.userID, Expires: s.now().Add(sessionTTL)})
	if err := s.saveLocked(); err != nil {
		return "", User{}, err
	}
	return plain, copyUser(s.data.Users[ui]), nil
}

// NewSessionForUser mints a dashboard session directly for an already-verified
// user (used by OIDC sign-in).
func (s *Store) NewSessionForUser(userID string) (string, User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ui := s.userIndexLocked(userID)
	if ui < 0 || s.data.Users[ui].Disabled {
		return "", User{}, ErrNotFound
	}
	plain := SessionPrefix + randomHex(32)
	s.data.Sessions = append(s.data.Sessions, session{Hash: Hash(plain), UserID: userID, Expires: s.now().Add(sessionTTL)})
	if err := s.saveLocked(); err != nil {
		return "", User{}, err
	}
	return plain, copyUser(s.data.Users[ui]), nil
}

// SessionUser returns the user of a live session. A session lasts 30 days
// from sign-in.
func (s *Store) SessionUser(token string) (User, bool) {
	if !strings.HasPrefix(token, SessionPrefix) {
		return User{}, false
	}
	h := Hash(token)
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, found := s.sessions[h]
	now := s.now()
	if !found || !sess.Expires.After(now) {
		return User{}, false
	}
	ui := s.userIndexLocked(sess.UserID)
	if ui < 0 || s.data.Users[ui].Disabled {
		return User{}, false
	}
	return copyUser(s.data.Users[ui]), true
}

// EndSession signs a session out.
func (s *Store) EndSession(token string) error {
	h := Hash(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.IndexFunc(s.data.Sessions, func(sess session) bool { return sess.Hash == h })
	if i < 0 {
		return nil
	}
	s.data.Sessions = slices.Delete(s.data.Sessions, i, i+1)
	return s.saveLocked()
}

func (s *Store) dropSessionsLocked(userID string) {
	s.data.Sessions = slices.DeleteFunc(s.data.Sessions, func(sess session) bool { return sess.UserID == userID })
	s.reindexLocked()
}

// Flush saves usage. Users, keys and sessions are saved as they change.
func (s *Store) Flush() {
	if s == nil {
		return
	}
	s.usage.flush()
}
