package agy

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

// Manager owns every agy account under Root:
//
//	Root/accounts/<name>/home   agy's HOME (its login lives in .gemini/)
//	Root/workspaces/<name>      the empty placeholder workspace
type Manager struct {
	Root          string
	Binary        string
	MaxSessions   int
	SessionIdle   time.Duration
	AccountIdle   time.Duration
	ToolTimeout   time.Duration
	QuotaCooldown time.Duration

	mu       sync.Mutex
	accounts map[string]*account
	mcp      *mcpBridge
	sweeping bool
	stopCh   chan struct{}
	closed   bool
}

var (
	defaultMu      sync.Mutex
	defaultManager *Manager
)

// Configure sets up the shared manager. Root defaults to SKID_AGY_HOME, else
// an `agy` directory next to authDir; the binary to SKID_AGY_PATH, else `agy`
// or `antigravity` on PATH.
func Configure(authDir string) *Manager {
	defaultMu.Lock()
	defer defaultMu.Unlock()
	root := strings.TrimSpace(os.Getenv("SKID_AGY_HOME"))
	if root == "" && strings.TrimSpace(authDir) != "" {
		root = filepath.Join(filepath.Dir(filepath.Clean(authDir)), "agy")
	}
	if root == "" {
		root = filepath.Join(os.TempDir(), "skid-agy")
	}
	if defaultManager != nil && defaultManager.Root == root {
		return defaultManager
	}
	defaultManager = New(root, findBinary())
	return defaultManager
}

// Default returns the shared manager, configuring it from the environment if
// nothing has yet.
func Default() *Manager {
	defaultMu.Lock()
	m := defaultManager
	defaultMu.Unlock()
	if m != nil {
		return m
	}
	return Configure("")
}

// CloseDefault stops the shared manager if one was configured.
func CloseDefault() {
	defaultMu.Lock()
	m := defaultManager
	defaultManager = nil
	defaultMu.Unlock()
	if m != nil {
		m.Close()
	}
}

func findBinary() string {
	if p := strings.TrimSpace(os.Getenv("SKID_AGY_PATH")); p != "" {
		return p
	}
	for _, name := range []string{"agy", "antigravity"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return "agy"
}

// New returns a manager with agy2api's defaults.
func New(root, binary string) *Manager {
	return &Manager{
		Root:          root,
		Binary:        binary,
		MaxSessions:   4,
		SessionIdle:   10 * time.Minute,
		AccountIdle:   30 * time.Minute,
		ToolTimeout:   15 * time.Minute,
		QuotaCooldown: 10 * time.Minute,
		accounts:      make(map[string]*account),
		stopCh:        make(chan struct{}),
	}
}

var accountNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// ValidAccountName reports whether name can name an account directory.
func ValidAccountName(name string) bool { return accountNamePattern.MatchString(name) }

func (m *Manager) account(name string) (*account, error) {
	if !ValidAccountName(name) {
		return nil, newError(http.StatusUnauthorized, "agy: invalid account name %q", name)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.accounts[name]
	if a == nil {
		a = &account{
			m:         m,
			name:      name,
			home:      filepath.Join(m.Root, "accounts", name, "home"),
			workspace: filepath.Join(m.Root, "workspaces", name),
			sessions:  make(map[string]*session),
		}
		m.accounts[name] = a
	}
	if !m.sweeping && !m.closed {
		m.sweeping = true
		go m.sweepLoop()
	}
	return a, nil
}

// Close stops the sweep loop, closes the MCP bridge, and stops every agy process.
func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	if m.stopCh != nil {
		close(m.stopCh)
	}
	list := make([]*account, 0, len(m.accounts))
	for _, a := range m.accounts {
		list = append(list, a)
	}
	bridge := m.mcp
	m.mcp = nil
	m.mu.Unlock()
	for _, a := range list {
		a.close()
	}
	bridge.close()
}

func (m *Manager) bridge() *mcpBridge {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mcp == nil {
		b, err := startMCPBridge()
		if err != nil {
			log.Errorf("%v", err)
			return &mcpBridge{routes: map[string]*mcpRoute{}}
		}
		m.mcp = b
	}
	return m.mcp
}

func (m *Manager) sweepLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case now := <-ticker.C:
			m.mu.Lock()
			list := make([]*account, 0, len(m.accounts))
			for _, a := range m.accounts {
				list = append(list, a)
			}
			m.mu.Unlock()
			for _, a := range list {
				a.sweep(now)
			}
		}
	}
}

// SignedIn reports whether account name has an agy login on disk.
func (m *Manager) SignedIn(name string) bool {
	a, err := m.account(name)
	return err == nil && a.signedIn()
}

// Email returns the Google account of an agy login.
func (m *Manager) Email(name string) string {
	a, err := m.account(name)
	if err != nil {
		return ""
	}
	return a.Email()
}

// Models returns account name's models, asking agy when the cached list is
// missing or older than maxAge.
func (m *Manager) Models(ctx context.Context, name string, maxAge time.Duration) ([]Model, error) {
	a, err := m.account(name)
	if err != nil {
		return nil, err
	}
	return a.Models(ctx, maxAge)
}

// CachedModels returns the account's last known models without starting agy.
func (m *Manager) CachedModels(name string) []Model {
	a, err := m.account(name)
	if err != nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]Model(nil), a.models...)
}

// Run sends req to account name and streams the reply. The channel closes
// after an EventDone or EventError; it is always drained, so a caller may
// stop reading when ctx ends.
func (m *Manager) Run(ctx context.Context, name string, req *Request) (<-chan Event, error) {
	a, err := m.account(name)
	if err != nil {
		return nil, err
	}
	if len(req.Turns) == 0 || req.Turns[len(req.Turns)-1].Assistant {
		return nil, newError(http.StatusBadRequest, "agy: the last message must come from the user")
	}
	models, _ := a.Models(ctx, 6*time.Hour)
	slug := resolveSlug(req.Model, req.Effort, models)
	setup := setupDigest(req.System, req.Tools)

	var sink chan Event
	var s *session
	if found, trailing := a.find(req, setup); found != nil {
		s = found
		found.mu.Lock()
		awaiting := found.phase == phaseAwaitingTools
		found.mu.Unlock()
		if awaiting {
			sink, err = found.resume(req, trailing)
		} else if err = a.setModel(ctx, found, slug); err == nil {
			sink = found.prompt(req, promptBlocks(flatten(trailing), found.images, true))
		} else {
			found.dispose("model switch failed")
		}
		if err != nil {
			return nil, err
		}
	} else {
		s, err = a.open(ctx, req, setup, slug)
		if err != nil {
			return nil, err
		}
		sink = s.prompt(req, replayPrompt(req.Turns, s.images))
	}
	return forward(ctx, s, sink), nil
}

// forward copies the session's events to the caller until ctx ends, then
// cancels a running turn and drains the rest.
func forward(ctx context.Context, s *session, sink chan Event) <-chan Event {
	out := make(chan Event, 16)
	go func() {
		defer close(out)
		for {
			select {
			case ev, ok := <-sink:
				if !ok {
					return
				}
				select {
				case out <- ev:
				case <-ctx.Done():
					go s.detach(sink)
					drain(sink)
					return
				}
			case <-ctx.Done():
				go s.detach(sink)
				drain(sink)
				return
			}
		}
	}()
	return out
}

func drain(sink chan Event) {
	for range sink {
	}
}

func flatten(turns []Turn) []Part {
	var parts []Part
	for _, t := range turns {
		parts = append(parts, t.Parts...)
	}
	return parts
}

var effortSuffix = regexp.MustCompile(`-(minimal|low|medium|high|xhigh|max)$`)

// resolveSlug picks the agy model for a requested name and effort: the name
// itself when agy offers it and no other effort is asked for, else the same
// family at the nearest effort.
func resolveSlug(requested, effort string, models []Model) string {
	requested = strings.TrimSpace(strings.TrimPrefix(requested, "agy/"))
	if len(models) == 0 {
		return requested
	}
	has := make(map[string]bool, len(models))
	for _, m := range models {
		has[m.ID] = true
	}
	family := effortSuffix.ReplaceAllString(requested, "")
	if effort == "" {
		if has[requested] {
			return requested
		}
		effort = "high"
	}
	var order []string
	switch strings.ToLower(effort) {
	case "minimal", "low":
		order = []string{"low", "medium", "high"}
	case "medium":
		order = []string{"medium", "high", "low"}
	case "xhigh":
		order = []string{"xhigh", "high", "medium"}
	case "max":
		order = []string{"max", "xhigh", "high", "medium"}
	default:
		order = []string{"high", "medium", "xhigh", "low"}
	}
	for _, e := range order {
		if has[family+"-"+e] {
			return family + "-" + e
		}
	}
	if has[family] {
		return family
	}
	if has[requested] {
		return requested
	}
	return requested
}
