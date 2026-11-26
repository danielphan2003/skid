package agy

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

// Model is one model agy offers an account.
type Model struct {
	ID   string
	Name string
}

// account is one agy login: its own HOME, workspace and `agy acp` process.
type account struct {
	m         *Manager
	name      string
	home      string
	workspace string

	mu        sync.Mutex
	client    *acpClient
	sessions  map[string]*session
	models    []Model
	modelsAt  time.Time
	lastUsed  time.Time
	startGate sync.Mutex
}

func (a *account) currentClient() *acpClient {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.client
}

// env is the whole environment agy gets: its own HOME, and nothing that could
// point it back at skid (GOOGLE_GEMINI_BASE_URL, API keys). Without a desktop
// session bus agy keeps its login in a file under HOME.
func (a *account) env() []string {
	path := os.Getenv("PATH")
	if path == "" {
		path = "/usr/local/bin:/usr/bin:/bin"
	}
	lang := os.Getenv("LANG")
	if lang == "" {
		lang = "C.UTF-8"
	}
	env := []string{"HOME=" + a.home, "PATH=" + path, "LANG=" + lang}
	for _, key := range []string{"SSL_CERT_FILE", "NIX_SSL_CERT_FILE", "TMPDIR"} {
		if val := os.Getenv(key); val != "" {
			env = append(env, key+"="+val)
		}
	}
	return env
}

// ensureClient starts agy if it is not running. A restart drops every session.
func (a *account) ensureClient(ctx context.Context) (*acpClient, error) {
	a.startGate.Lock()
	defer a.startGate.Unlock()
	a.mu.Lock()
	client := a.client
	a.lastUsed = time.Now()
	a.mu.Unlock()
	if client != nil && !client.closed() {
		return client, nil
	}
	if client != nil {
		log.Warnf("agy: account %s: %v; restarting", a.name, client.closeErr)
		a.disposeAll("agy restarted")
	}
	if !a.signedIn() {
		return nil, newError(http.StatusServiceUnavailable, "agy account %s is not signed in", a.name)
	}
	if err := os.MkdirAll(a.workspace, 0o700); err != nil {
		return nil, err
	}
	cmd := exec.Command(a.m.Binary, "acp", "--process-per-session")
	cmd.Dir = a.workspace
	cmd.Env = a.env()
	client, err := startACP(ctx, cmd, a.answer, a.route)
	if err != nil {
		return nil, newError(http.StatusBadGateway, "%v", err)
	}
	a.mu.Lock()
	a.client = client
	a.mu.Unlock()
	return client, nil
}

func (a *account) tokenPath() string {
	return a.home + "/.gemini/antigravity-cli/antigravity-oauth-token"
}

func (a *account) signedIn() bool {
	_, err := os.Stat(a.tokenPath())
	return err == nil
}

// Email is the Google account agy is signed in to, from its token file.
func (a *account) Email() string {
	data, err := os.ReadFile(a.tokenPath())
	if err != nil {
		return ""
	}
	var tok struct {
		Email string `json:"id_token_email"`
	}
	_ = json.Unmarshal(data, &tok)
	return strings.TrimSpace(tok.Email)
}

// route delivers agy's notifications to their session.
func (a *account) route(method string, params json.RawMessage) {
	if method != "session/update" {
		return
	}
	var p struct {
		SessionID string          `json:"sessionId"`
		Update    json.RawMessage `json:"update"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return
	}
	a.mu.Lock()
	s := a.sessions[p.SessionID]
	a.mu.Unlock()
	if s != nil {
		s.onUpdate(p.Update)
	}
}

// answer handles requests agy sends to skid. Only permission prompts are
// answered: the client's own tools are allowed, agy's built-in tools refused.
func (a *account) answer(method string, params json.RawMessage) (any, *rpcError) {
	if method != "session/request_permission" {
		return nil, &rpcError{Code: -32601, Message: "method not found: " + method}
	}
	var p struct {
		ToolCall struct {
			Name  string `json:"name"`
			Title string `json:"title"`
		} `json:"toolCall"`
		Options []struct {
			OptionID string `json:"optionId"`
			Kind     string `json:"kind"`
		} `json:"options"`
	}
	_ = json.Unmarshal(params, &p)
	name := p.ToolCall.Name
	if name == "" {
		name = p.ToolCall.Title
	}
	ours := strings.HasPrefix(name, "mcp_client_")
	pick := func(kinds []string, ids []string) string {
		for _, k := range kinds {
			for _, o := range p.Options {
				if o.Kind == k {
					return o.OptionID
				}
			}
		}
		for _, id := range ids {
			for _, o := range p.Options {
				if o.OptionID == id {
					return o.OptionID
				}
			}
		}
		return ""
	}
	var choice string
	if ours {
		choice = pick([]string{"allow_once", "allow_always"}, []string{"allow"})
	} else {
		choice = pick([]string{"reject_once", "reject_always"}, []string{"deny", "reject"})
	}
	if choice == "" {
		return map[string]any{"outcome": map[string]any{"outcome": "cancelled"}}, nil
	}
	return map[string]any{"outcome": map[string]any{"outcome": "selected", "optionId": choice}}, nil
}

func (a *account) forget(s *session) {
	a.mu.Lock()
	if a.sessions[s.id] == s {
		delete(a.sessions, s.id)
	}
	a.mu.Unlock()
}

func (a *account) disposeAll(reason string) {
	a.mu.Lock()
	list := make([]*session, 0, len(a.sessions))
	for _, s := range a.sessions {
		list = append(list, s)
	}
	a.mu.Unlock()
	for _, s := range list {
		s.dispose(reason)
	}
}

func (a *account) find(req *Request, setup string) (*session, []Turn) {
	a.mu.Lock()
	list := make([]*session, 0, len(a.sessions))
	for _, s := range a.sessions {
		list = append(list, s)
	}
	a.mu.Unlock()
	for _, s := range list {
		if trailing, ok := s.matches(req, setup); ok {
			return s, trailing
		}
	}
	return nil, nil
}

// makeRoom closes the least recently used idle sessions so a new one fits
// under the cap. Sessions waiting on a tool result are never evicted.
func (a *account) makeRoom() {
	a.mu.Lock()
	type idle struct {
		s    *session
		last time.Time
	}
	var idles []idle
	for _, s := range a.sessions {
		if last, ok := s.idleSince(); ok {
			idles = append(idles, idle{s, last})
		}
	}
	excess := len(a.sessions) - (a.m.MaxSessions - 1)
	a.mu.Unlock()
	sort.Slice(idles, func(i, j int) bool { return idles[i].last.Before(idles[j].last) })
	for i := 0; i < excess && i < len(idles); i++ {
		idles[i].s.dispose("evicted to make room")
	}
}

type sessionNewResult struct {
	SessionID string `json:"sessionId"`
	Models    struct {
		AvailableModels []struct {
			ModelID string `json:"modelId"`
			Name    string `json:"name"`
		} `json:"availableModels"`
		CurrentModelID string `json:"currentModelId"`
	} `json:"models"`
}

func (a *account) recordModels(res *sessionNewResult) {
	if len(res.Models.AvailableModels) == 0 {
		return
	}
	models := make([]Model, 0, len(res.Models.AvailableModels))
	for _, m := range res.Models.AvailableModels {
		if m.ModelID != "" {
			models = append(models, Model{ID: m.ModelID, Name: m.Name})
		}
	}
	a.mu.Lock()
	a.models = models
	a.modelsAt = time.Now()
	a.mu.Unlock()
}

// Models returns the account's model list, asking agy when it has none or the
// cached list is older than maxAge.
func (a *account) Models(ctx context.Context, maxAge time.Duration) ([]Model, error) {
	a.mu.Lock()
	models, at := a.models, a.modelsAt
	a.mu.Unlock()
	if len(models) > 0 && time.Since(at) < maxAge {
		return models, nil
	}
	client, err := a.ensureClient(ctx)
	if err != nil {
		return models, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	raw, err := client.call(probeCtx, "session/new", map[string]any{"cwd": a.workspace, "mcpServers": []any{}})
	if err != nil {
		return models, classifyRPCError(err, true)
	}
	var res sessionNewResult
	_ = json.Unmarshal(raw, &res)
	if res.SessionID != "" {
		closeCtx, cancelClose := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = client.call(closeCtx, "session/close", map[string]any{"sessionId": res.SessionID})
		cancelClose()
	}
	if res.Models.CurrentModelID == "" {
		return models, newError(http.StatusServiceUnavailable, "agy returned no models; is account %s signed in?", a.name)
	}
	a.recordModels(&res)
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.models, nil
}

// open starts a session for req on model slug.
func (a *account) open(ctx context.Context, req *Request, setup, slug string) (*session, error) {
	client, err := a.ensureClient(ctx)
	if err != nil {
		return nil, err
	}
	a.makeRoom()
	params := map[string]any{
		"cwd":        a.workspace,
		"mcpServers": []any{},
		"_meta": map[string]any{"antigravity": map[string]any{
			"systemPrompt": map[string]any{"append": systemAppendix(req.System, len(req.Tools) > 0)},
		}},
	}
	// The MCP route is registered before session/new: agy connects to it
	// while creating the session. Its handler finds the session once known.
	var s *session
	var sMu sync.Mutex
	var route string
	if len(req.Tools) > 0 {
		var entry map[string]any
		route, entry = a.m.bridge().add(req.Tools, func(ctx context.Context, name string, args json.RawMessage) ([]map[string]any, bool) {
			sMu.Lock()
			cur := s
			sMu.Unlock()
			if cur == nil {
				return []map[string]any{{"type": "text", "text": "The session is not ready."}}, true
			}
			return cur.onToolCall(ctx, name, args)
		})
		params["mcpServers"] = []any{entry}
	}
	openCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	raw, err := client.call(openCtx, "session/new", params)
	if err != nil {
		if route != "" {
			a.m.bridge().remove(route)
		}
		return nil, classifyRPCError(err, true)
	}
	var res sessionNewResult
	_ = json.Unmarshal(raw, &res)
	if res.SessionID == "" {
		if route != "" {
			a.m.bridge().remove(route)
		}
		return nil, newError(http.StatusBadGateway, "agy did not return a session id")
	}
	a.recordModels(&res)
	closeNow := func() {
		if route != "" {
			a.m.bridge().remove(route)
		}
		closeCtx, cancelClose := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = client.call(closeCtx, "session/close", map[string]any{"sessionId": res.SessionID})
		cancelClose()
	}
	if res.Models.CurrentModelID == "" {
		closeNow()
		return nil, newError(http.StatusServiceUnavailable, "agy could not load models; is account %s signed in?", a.name)
	}
	if slug != "" && slug != res.Models.CurrentModelID {
		setCtx, cancelSet := context.WithTimeout(ctx, 30*time.Second)
		_, err = client.call(setCtx, "session/set_model", map[string]any{"sessionId": res.SessionID, "modelId": slug})
		cancelSet()
		if err != nil {
			closeNow()
			return nil, newError(http.StatusNotFound, "agy: unknown model %s: %v", slug, err)
		}
	} else if slug == "" {
		slug = res.Models.CurrentModelID
	}
	created := newSession(a, res.SessionID, req.Owner, setup, slug)
	created.route = route
	sMu.Lock()
	s = created
	sMu.Unlock()
	a.mu.Lock()
	if a.sessions == nil {
		a.sessions = make(map[string]*session)
	}
	a.sessions[created.id] = created
	a.mu.Unlock()
	return created, nil
}

// setModel switches a continuing session to slug.
func (a *account) setModel(ctx context.Context, s *session, slug string) error {
	s.mu.Lock()
	current := s.model
	s.mu.Unlock()
	if slug == "" || slug == current {
		return nil
	}
	client := a.currentClient()
	if client == nil {
		return newError(http.StatusBadGateway, "agy is not running")
	}
	setCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := client.call(setCtx, "session/set_model", map[string]any{"sessionId": s.id, "modelId": slug}); err != nil {
		return newError(http.StatusBadRequest, "agy: cannot switch to model %s: %v", slug, err)
	}
	s.mu.Lock()
	s.model = slug
	s.images = supportsImages(slug)
	s.mu.Unlock()
	return nil
}

// close disposes all sessions and stops the account's agy process.
func (a *account) close() {
	a.disposeAll("manager closed")
	a.mu.Lock()
	client := a.client
	a.client = nil
	a.mu.Unlock()
	if client != nil {
		client.kill()
	}
}

// sweep closes idle sessions and stops agy when the account has been unused.
func (a *account) sweep(now time.Time) {
	a.mu.Lock()
	list := make([]*session, 0, len(a.sessions))
	for _, s := range a.sessions {
		list = append(list, s)
	}
	a.mu.Unlock()
	for _, s := range list {
		if last, ok := s.idleSince(); ok && now.Sub(last) > a.m.SessionIdle {
			s.dispose("idle")
		}
	}
	a.mu.Lock()
	idle := len(a.sessions) == 0 && a.client != nil && time.Since(a.lastUsed) > a.m.AccountIdle
	client := a.client
	if idle {
		a.client = nil
	}
	a.mu.Unlock()
	if idle {
		client.kill()
	}
}
