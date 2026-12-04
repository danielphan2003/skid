package agy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// EventKind names what an Event carries.
type EventKind int

const (
	EventText EventKind = iota
	EventThought
	EventToolCall
	EventDone
	EventError
)

// Usage is agy's token count for one prompt turn.
type Usage struct {
	Input, Output, Thought, CachedRead, CachedWrite int64
}

// Event is one piece of a streamed reply.
type Event struct {
	Kind     EventKind
	Text     string
	ToolID   string
	ToolName string
	Input    json.RawMessage
	// Done: Stop is end_turn, max_tokens, refusal or tool_use.
	Stop  string
	Usage Usage
	Model string
	Err   error
}

// Error is a failure with an HTTP status for the client and the conductor.
type Error struct {
	Status     int
	Message    string
	RetryAfter time.Duration
}

func (e *Error) Error() string { return e.Message }

func newError(status int, format string, args ...any) *Error {
	return &Error{Status: status, Message: fmt.Sprintf(format, args...)}
}

const (
	phaseIdle = iota
	phaseRunning
	phaseAwaitingTools
)

type toolReply struct {
	content []map[string]any
	isError bool
}

type parkedCall struct {
	id    string
	name  string
	reply chan toolReply
}

// session is one ACP session and the conversation it carries.
type session struct {
	acct   *account
	id     string
	owner  string
	setup  string
	model  string
	images bool
	route  string

	mu             sync.Mutex
	phase          int
	disposed       bool
	consumedCount  int
	consumedDigest string
	sink           chan Event
	reqTurns       []Turn
	replyText      strings.Builder
	replyTools     []Part
	held           *string
	sawOutput      bool
	parked         []*parkedCall
	graceTimer     *time.Timer
	toolTimer      *time.Timer
	lastUsed       time.Time
	ctx            context.Context
	cancel         context.CancelFunc
}

func newSession(acct *account, id, owner, setup, model string) *session {
	ctx, cancel := context.WithCancel(context.Background())
	return &session{
		acct: acct, id: id, owner: owner, setup: setup, model: model,
		images: supportsImages(model), lastUsed: time.Now(), ctx: ctx, cancel: cancel,
	}
}

// matches reports whether req continues this session, and the trailing user
// turns that are new.
func (s *session) matches(req *Request, setup string) ([]Turn, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disposed || s.sink != nil || s.phase == phaseRunning || s.consumedCount == 0 {
		return nil, false
	}
	if s.owner != req.Owner || s.setup != setup || len(req.Turns) <= s.consumedCount {
		return nil, false
	}
	if digestTurns(req.Turns[:s.consumedCount]) != s.consumedDigest {
		return nil, false
	}
	trailing := req.Turns[s.consumedCount:]
	for _, t := range trailing {
		if t.Assistant {
			return nil, false
		}
	}
	if s.phase == phaseAwaitingTools && !s.resultsCoverParked(trailing) {
		return nil, false
	}
	return trailing, true
}

// resultsCoverParked reports whether trailing carries a result for every
// parked call: by ID when the client kept it, otherwise by name in order.
func (s *session) resultsCoverParked(trailing []Turn) bool {
	_, ok := s.assignResults(trailing)
	return ok
}

func (s *session) assignResults(trailing []Turn) (map[*parkedCall]Part, bool) {
	var results []Part
	for _, t := range trailing {
		for _, p := range t.Parts {
			if p.Kind == PartToolResult {
				results = append(results, p)
			}
		}
	}
	out := make(map[*parkedCall]Part, len(s.parked))
	used := make([]bool, len(results))
	for _, pc := range s.parked {
		for i, r := range results {
			if !used[i] && r.ToolID != "" && r.ToolID == pc.id {
				out[pc] = r
				used[i] = true
				break
			}
		}
	}
	for _, pc := range s.parked {
		if _, ok := out[pc]; ok {
			continue
		}
		for i, r := range results {
			if !used[i] && r.ToolName == pc.name {
				out[pc] = r
				used[i] = true
				break
			}
		}
	}
	return out, len(out) == len(s.parked)
}

// begin attaches a new consumer and resets the reply for a new round.
func (s *session) begin(req *Request) chan Event {
	sink := make(chan Event, 64)
	s.sink = sink
	s.phase = phaseRunning
	s.reqTurns = req.Turns
	s.replyText.Reset()
	s.replyTools = nil
	s.held = nil
	s.sawOutput = false
	s.lastUsed = time.Now()
	if s.toolTimer != nil {
		s.toolTimer.Stop()
		s.toolTimer = nil
	}
	return sink
}

func (s *session) emit(ev Event) {
	if s.sink == nil {
		return
	}
	ev.Model = s.model
	select {
	case s.sink <- ev:
	case <-s.ctx.Done():
	}
}

func (s *session) releaseHeld() {
	if s.held == nil {
		return
	}
	text := *s.held
	s.held = nil
	s.replyText.WriteString(text)
	s.emit(Event{Kind: EventText, Text: text})
}

// onUpdate handles a session/update notification.
func (s *session) onUpdate(update json.RawMessage) {
	var u struct {
		SessionUpdate string `json:"sessionUpdate"`
		Content       struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(update, &u); err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disposed {
		return
	}
	s.lastUsed = time.Now()
	switch u.SessionUpdate {
	case "agent_message_chunk":
		if u.Content.Text == "" {
			return
		}
		// agy reports quota and backend failures as a first chunk starting
		// with a warning sign; hold it until the turn shows what it is.
		if !s.sawOutput && s.held == nil && strings.HasPrefix(strings.TrimSpace(u.Content.Text), "⚠") {
			text := u.Content.Text
			s.held = &text
			s.sawOutput = true
			return
		}
		s.releaseHeld()
		s.sawOutput = true
		s.replyText.WriteString(u.Content.Text)
		s.emit(Event{Kind: EventText, Text: u.Content.Text})
	case "agent_thought_chunk":
		if u.Content.Text == "" {
			return
		}
		s.releaseHeld()
		s.sawOutput = true
		s.emit(Event{Kind: EventThought, Text: u.Content.Text})
	}
}

// onToolCall is the MCP bridge's handler: it parks the call, ends the
// client's round with the tool call, and waits for the next request's result.
func (s *session) onToolCall(ctx context.Context, name string, args json.RawMessage) ([]map[string]any, bool) {
	s.mu.Lock()
	if s.disposed || s.sink == nil {
		s.mu.Unlock()
		return []map[string]any{{"type": "text", "text": "No client is attached to run this tool."}}, true
	}
	s.releaseHeld()
	s.sawOutput = true
	if len(args) == 0 || string(args) == "null" {
		args = json.RawMessage("{}")
	}
	pc := &parkedCall{id: "call_agy_" + randomHex(12), name: name, reply: make(chan toolReply, 1)}
	s.parked = append(s.parked, pc)
	s.replyTools = append(s.replyTools, Part{Kind: PartToolUse, ToolID: pc.id, ToolName: name, Input: args})
	s.emit(Event{Kind: EventToolCall, ToolID: pc.id, ToolName: name, Input: args})
	s.phase = phaseAwaitingTools
	// agy may call several tools at once; give the others a moment to arrive
	// before the round ends.
	if s.graceTimer != nil {
		s.graceTimer.Stop()
	}
	s.graceTimer = time.AfterFunc(150*time.Millisecond, s.closeToolRound)
	s.mu.Unlock()

	select {
	case r := <-pc.reply:
		return r.content, r.isError
	case <-ctx.Done():
		return []map[string]any{{"type": "text", "text": "The relay dropped this call."}}, true
	}
}

func (s *session) closeToolRound() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disposed || s.phase != phaseAwaitingTools || s.sink == nil {
		return
	}
	s.emit(Event{Kind: EventDone, Stop: "tool_use"})
	s.finishRound()
	timeout := s.acct.m.ToolTimeout
	s.toolTimer = time.AfterFunc(timeout, func() {
		s.dispose("the client did not return the tool result in time")
	})
}

// finishRound closes the consumer and records what the client has now seen.
// Callers hold s.mu.
func (s *session) finishRound() {
	if s.sink != nil {
		close(s.sink)
		s.sink = nil
	}
	assistant := Turn{Assistant: true}
	if text := s.replyText.String(); text != "" {
		assistant.Parts = append(assistant.Parts, Part{Kind: PartText, Text: text})
	}
	assistant.Parts = append(assistant.Parts, s.replyTools...)
	seen := append(append([]Turn(nil), s.reqTurns...), assistant)
	s.consumedCount = len(seen)
	s.consumedDigest = digestTurns(seen)
	s.lastUsed = time.Now()
}

// resume answers the parked calls with the results in trailing and keeps the
// same agy turn streaming into a new consumer.
func (s *session) resume(req *Request, trailing []Turn) (chan Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	assigned, ok := s.assignResults(trailing)
	if !ok || s.disposed {
		return nil, newError(http.StatusConflict, "agy: tool results do not match the parked calls")
	}
	var notes []string
	for _, t := range trailing {
		for _, p := range t.Parts {
			if p.Kind == PartText && strings.TrimSpace(p.Text) != "" {
				notes = append(notes, p.Text)
			}
		}
	}
	parked := s.parked
	s.parked = nil
	sink := s.begin(req)
	for i, pc := range parked {
		r := assigned[pc]
		content := mcpContent(r.Result, s.images)
		if i == len(parked)-1 && len(notes) > 0 {
			content = append(content, map[string]any{"type": "text", "text": "[the user added]\n" + strings.Join(notes, "\n")})
		}
		pc.reply <- toolReply{content: content, isError: r.IsError}
	}
	return sink, nil
}

// prompt starts a new agy turn with blocks.
func (s *session) prompt(req *Request, blocks []map[string]any) chan Event {
	s.mu.Lock()
	sink := s.begin(req)
	s.mu.Unlock()
	go s.runPrompt(blocks)
	return sink
}

var quotaPattern = regexp.MustCompile(`(?i)resource_exhausted|429|quota|rate limit`)

func (s *session) runPrompt(blocks []map[string]any) {
	client := s.acct.currentClient()
	if client == nil {
		s.fail(newError(http.StatusBadGateway, "agy is not running"))
		return
	}
	raw, err := client.call(s.ctx, "session/prompt", map[string]any{"sessionId": s.id, "prompt": blocks})
	if err != nil {
		if s.ctx.Err() != nil {
			return
		}
		s.fail(classifyRPCError(err, false))
		return
	}
	var res struct {
		StopReason string `json:"stopReason"`
		Usage      struct {
			InputTokens       int64 `json:"inputTokens"`
			OutputTokens      int64 `json:"outputTokens"`
			ThoughtTokens     int64 `json:"thoughtTokens"`
			CachedReadTokens  int64 `json:"cachedReadTokens"`
			CachedWriteTokens int64 `json:"cachedWriteTokens"`
		} `json:"usage"`
	}
	_ = json.Unmarshal(raw, &res)

	s.mu.Lock()
	if s.disposed {
		s.mu.Unlock()
		return
	}
	if s.held != nil && len(s.replyTools) == 0 {
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(*s.held), "⚠"))
		if !strings.Contains(text, "\n") && len(text) < 400 {
			s.held = nil
			s.mu.Unlock()
			if quotaPattern.MatchString(text) {
				s.fail(&Error{Status: http.StatusTooManyRequests, Message: "agy: " + text, RetryAfter: s.acct.m.QuotaCooldown})
			} else {
				s.fail(newError(http.StatusBadGateway, "agy: %s", text))
			}
			return
		}
	}
	s.releaseHeld()
	stop := "end_turn"
	switch res.StopReason {
	case "max_tokens":
		stop = "max_tokens"
	case "refusal":
		stop = "refusal"
	}
	s.emit(Event{Kind: EventDone, Stop: stop, Usage: Usage{
		Input: res.Usage.InputTokens, Output: res.Usage.OutputTokens, Thought: res.Usage.ThoughtTokens,
		CachedRead: res.Usage.CachedReadTokens, CachedWrite: res.Usage.CachedWriteTokens,
	}})
	s.finishRound()
	s.phase = phaseIdle
	s.mu.Unlock()
}

// fail reports err to the consumer and disposes the session.
func (s *session) fail(err error) {
	s.mu.Lock()
	if s.sink != nil {
		s.emit(Event{Kind: EventError, Err: err})
		close(s.sink)
		s.sink = nil
	}
	s.mu.Unlock()
	s.dispose(err.Error())
}

// detach is called when a consumer goes away; a running turn is cancelled.
func (s *session) detach(sink chan Event) {
	s.mu.Lock()
	running := s.sink == sink && s.phase == phaseRunning
	s.mu.Unlock()
	if running {
		s.dispose("the client went away")
	}
}

func (s *session) dispose(reason string) {
	s.mu.Lock()
	if s.disposed {
		s.mu.Unlock()
		return
	}
	s.disposed = true
	wasActive := s.phase != phaseIdle
	if s.graceTimer != nil {
		s.graceTimer.Stop()
	}
	if s.toolTimer != nil {
		s.toolTimer.Stop()
	}
	for _, pc := range s.parked {
		pc.reply <- toolReply{content: []map[string]any{{"type": "text", "text": "The relay dropped this call: " + reason}}, isError: true}
	}
	s.parked = nil
	if s.sink != nil {
		select {
		case s.sink <- Event{Kind: EventError, Err: newError(http.StatusBadGateway, "agy: %s", reason)}:
		default:
		}
		close(s.sink)
		s.sink = nil
	}
	s.mu.Unlock()

	s.acct.forget(s)
	if s.route != "" {
		s.acct.m.bridge().remove(s.route)
	}
	client := s.acct.currentClient()
	if client != nil {
		if wasActive {
			_ = client.notify("session/cancel", map[string]any{"sessionId": s.id})
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, _ = client.call(ctx, "session/close", map[string]any{"sessionId": s.id})
		}()
	}
	s.cancel()
}

func (s *session) idleSince() (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastUsed, s.phase == phaseIdle && s.sink == nil && !s.disposed
}

// classifyRPCError maps an ACP error to a status. atOpen is true for
// session/new and session/set_model.
func classifyRPCError(err error, atOpen bool) *Error {
	var rerr *rpcError
	msg := err.Error()
	if e, ok := err.(*rpcError); ok {
		rerr = e
	}
	lower := strings.ToLower(msg)
	if (rerr != nil && rerr.Code == -32000) || strings.Contains(lower, "auth") || strings.Contains(lower, "sign in") || strings.Contains(lower, "login") {
		if atOpen {
			return newError(http.StatusServiceUnavailable, "agy is not signed in: %s", msg)
		}
		return newError(http.StatusUnauthorized, "agy: %s", msg)
	}
	if quotaPattern.MatchString(msg) {
		return &Error{Status: http.StatusTooManyRequests, Message: "agy: " + msg}
	}
	return newError(http.StatusBadGateway, "agy: %s", msg)
}
