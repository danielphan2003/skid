package agy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// PartKind names the kind of a turn part.
type PartKind int

const (
	PartText PartKind = iota
	PartImage
	PartToolUse
	PartToolResult
)

// Part is one piece of a turn.
type Part struct {
	Kind PartKind
	Text string
	// MIME and Data (base64) describe an image.
	MIME string
	Data string
	// ToolID, ToolName and Input describe a tool use; ToolID, ToolName,
	// IsError and Result a tool result.
	ToolID   string
	ToolName string
	Input    json.RawMessage
	IsError  bool
	Result   []Part
}

// Turn is one message of the conversation.
type Turn struct {
	Assistant bool
	Parts     []Part
}

// Tool is a client tool, lent to agy through the MCP bridge.
type Tool struct {
	Name        string
	Description string
	Schema      json.RawMessage
}

// Request is one stateless request from a client.
type Request struct {
	System string
	Tools  []Tool
	Turns  []Turn
	// Model is the agy model slug the request asks for; Effort an optional
	// reasoning effort (low, medium, high, xhigh).
	Model  string
	Effort string
	// Owner scopes sessions to the client key that opened them.
	Owner string
}

func (t Turn) fingerprint() string {
	var b strings.Builder
	if t.Assistant {
		b.WriteString("A|")
		var names []string
		for _, p := range t.Parts {
			switch p.Kind {
			case PartText:
				b.WriteString(p.Text)
			case PartToolUse:
				names = append(names, p.ToolName)
			}
		}
		out := strings.TrimSpace(b.String()[2:])
		// Tool calls are matched by name, not ID: translators between client
		// formats may mint their own call IDs.
		return "A|" + out + "|" + strings.Join(names, ",")
	}
	b.WriteString("U|")
	for i, p := range t.Parts {
		if i > 0 {
			b.WriteByte(1)
		}
		switch p.Kind {
		case PartText:
			b.WriteString("t:" + p.Text)
		case PartImage:
			sum := sha256.Sum256([]byte(p.Data))
			b.WriteString("i:" + p.MIME + ":" + hex.EncodeToString(sum[:]))
		case PartToolResult:
			b.WriteString("r:" + p.ToolName + ":")
			if p.IsError {
				b.WriteString("1:")
			} else {
				b.WriteString("0:")
			}
			b.WriteString(Turn{Parts: p.Result}.fingerprint())
		}
	}
	return b.String()
}

func digestTurns(turns []Turn) string {
	h := sha256.New()
	for _, t := range turns {
		h.Write([]byte(t.fingerprint()))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func setupDigest(system string, tools []Tool) string {
	h := sha256.New()
	h.Write([]byte(system))
	for _, t := range tools {
		h.Write([]byte{0})
		h.Write([]byte(t.Name + "\x01" + t.Description + "\x01" + string(t.Schema)))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// systemAppendix is appended to agy's own system prompt. The client's prompt
// goes first, unchanged; the note after it tells the model which tools it has.
func systemAppendix(system string, hasTools bool) string {
	var b strings.Builder
	if s := strings.TrimSpace(system); s != "" {
		b.WriteString(s)
		b.WriteString("\n\n")
	}
	b.WriteString("# Tool environment\n")
	if hasTools {
		b.WriteString("The caller's tools are the ones named mcp_client_*; they run on the caller's machine. " +
			"Use only those. Your built-in tools (run_command, read_file, edit and the like) are refused, " +
			"and your workspace is an empty placeholder.")
	} else {
		b.WriteString("You have no tools for this turn. Answer from the conversation alone; " +
			"your built-in tools are refused and your workspace is an empty placeholder.")
	}
	return b.String()
}

const replayPreamble = "The conversation so far is replayed below because this session started fresh. " +
	"Tool calls listed here already ran; do not repeat them unless asked. Continue from the latest input below."

// splitTrailingUser returns the turns up to and including the last assistant
// turn, and the user turns after it.
func splitTrailingUser(turns []Turn) (history, trailing []Turn) {
	cut := 0
	for i := len(turns) - 1; i >= 0; i-- {
		if turns[i].Assistant {
			cut = i + 1
			break
		}
	}
	return turns[:cut], turns[cut:]
}

// replayPrompt builds the first prompt of a fresh session: the history as one
// text block, then the trailing user input as real blocks.
func replayPrompt(turns []Turn, images bool) []map[string]any {
	history, trailing := splitTrailingUser(turns)
	var blocks []map[string]any
	if len(history) > 0 {
		var b strings.Builder
		b.WriteString("<conversation_history>\n")
		b.WriteString(replayPreamble)
		b.WriteString("\n\n")
		for _, t := range history {
			writeReplayTurn(&b, t)
		}
		b.WriteString("</conversation_history>")
		blocks = append(blocks, map[string]any{"type": "text", "text": b.String()})
	}
	for _, t := range trailing {
		blocks = append(blocks, promptBlocks(t.Parts, images, true)...)
	}
	if len(blocks) == 0 {
		blocks = []map[string]any{{"type": "text", "text": "Continue."}}
	}
	return blocks
}

func writeReplayTurn(b *strings.Builder, t Turn) {
	for _, p := range t.Parts {
		switch {
		case t.Assistant && p.Kind == PartText:
			if strings.TrimSpace(p.Text) != "" {
				b.WriteString("[assistant]\n" + p.Text + "\n\n")
			}
		case t.Assistant && p.Kind == PartToolUse:
			input := string(p.Input)
			if input == "" {
				input = "{}"
			}
			b.WriteString("[assistant called tool " + p.ToolName + "]\n" + input + "\n\n")
		case p.Kind == PartText:
			b.WriteString("[user]\n" + p.Text + "\n\n")
		case p.Kind == PartImage:
			b.WriteString("[user]\n[" + p.MIME + " image omitted]\n\n")
		case p.Kind == PartToolResult:
			label := "[tool result]"
			if p.IsError {
				label = "[tool result, error]"
			}
			b.WriteString(label + "\n" + resultText(p.Result) + "\n\n")
		}
	}
}

func resultText(parts []Part) string {
	var out []string
	for _, p := range parts {
		switch p.Kind {
		case PartText:
			out = append(out, p.Text)
		case PartImage:
			out = append(out, "["+p.MIME+" image]")
		}
	}
	return strings.Join(out, "\n")
}

// promptBlocks renders user parts as ACP content blocks. Tool results the
// session never asked for become text.
func promptBlocks(parts []Part, images, includeResults bool) []map[string]any {
	var blocks []map[string]any
	for _, p := range parts {
		switch p.Kind {
		case PartText:
			if p.Text != "" {
				blocks = append(blocks, map[string]any{"type": "text", "text": p.Text})
			}
		case PartImage:
			if images {
				blocks = append(blocks, map[string]any{"type": "image", "data": p.Data, "mimeType": p.MIME})
			} else {
				blocks = append(blocks, map[string]any{"type": "text", "text": "[" + p.MIME + " image omitted]"})
			}
		case PartToolResult:
			if includeResults {
				label := "[tool result]"
				if p.IsError {
					label = "[tool result, error]"
				}
				blocks = append(blocks, map[string]any{"type": "text", "text": label + "\n" + resultText(p.Result)})
			}
		}
	}
	return blocks
}

// mcpContent renders a tool result for the MCP tools/call response.
func mcpContent(parts []Part, images bool) []map[string]any {
	var out []map[string]any
	for _, p := range parts {
		switch p.Kind {
		case PartText:
			out = append(out, map[string]any{"type": "text", "text": p.Text})
		case PartImage:
			if images {
				out = append(out, map[string]any{"type": "image", "data": p.Data, "mimeType": p.MIME})
			} else {
				out = append(out, map[string]any{"type": "text", "text": "[" + p.MIME + " image omitted]"})
			}
		}
	}
	if len(out) == 0 {
		out = []map[string]any{{"type": "text", "text": ""}}
	}
	return out
}

func supportsImages(slug string) bool {
	return (strings.HasPrefix(slug, "gemini-") || strings.HasPrefix(slug, "claude-")) && !strings.HasPrefix(slug, "gpt-oss")
}
