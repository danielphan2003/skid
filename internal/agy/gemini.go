package agy

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ParseGemini reads a Gemini generateContent request into a Request. Thought
// parts are dropped: agy keeps its own reasoning inside the session.
func ParseGemini(body []byte) (*Request, error) {
	var in struct {
		Contents          []geminiContent  `json:"contents"`
		SystemInstruction *geminiContent   `json:"systemInstruction"`
		SystemSnake       *geminiContent   `json:"system_instruction"`
		Tools             []geminiTool     `json:"tools"`
		GenerationConfig  *geminiGenConfig `json:"generationConfig"`
		GenerationSnake   *geminiGenConfig `json:"generation_config"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, fmt.Errorf("agy: invalid Gemini request: %w", err)
	}
	req := &Request{}
	sys := in.SystemInstruction
	if sys == nil {
		sys = in.SystemSnake
	}
	if sys != nil {
		var texts []string
		for _, p := range sys.Parts {
			if p.Text != "" {
				texts = append(texts, p.Text)
			}
		}
		req.System = strings.Join(texts, "\n\n")
	}
	for _, t := range in.Tools {
		decls := t.FunctionDeclarations
		if len(decls) == 0 {
			decls = t.FunctionDeclarationsSnake
		}
		for _, d := range decls {
			if d.Name == "" {
				continue
			}
			schema := d.ParametersJSONSchema
			if len(schema) == 0 {
				schema = d.ParametersJSONSnake
			}
			if len(schema) == 0 {
				schema = normalizeOpenAPISchema(d.Parameters)
			}
			req.Tools = append(req.Tools, Tool{Name: d.Name, Description: d.Description, Schema: objectSchema(schema)})
		}
	}
	gen := in.GenerationConfig
	if gen == nil {
		gen = in.GenerationSnake
	}
	if gen != nil {
		req.Effort = gen.effort()
	}
	for _, c := range in.Contents {
		assistant := c.Role == "model" || c.Role == "assistant"
		var parts []Part
		for _, p := range c.Parts {
			if part, ok := p.toPart(assistant); ok {
				parts = append(parts, part)
			}
		}
		if len(parts) == 0 {
			continue
		}
		if n := len(req.Turns); n > 0 && req.Turns[n-1].Assistant == assistant {
			req.Turns[n-1].Parts = append(req.Turns[n-1].Parts, parts...)
			continue
		}
		req.Turns = append(req.Turns, Turn{Assistant: assistant, Parts: parts})
	}
	return req, nil
}

type geminiContent struct {
	Role  string       `json:"role"`
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text             string          `json:"text"`
	Thought          bool            `json:"thought"`
	InlineData       *geminiBlob     `json:"inlineData"`
	InlineSnake      *geminiBlob     `json:"inline_data"`
	FileData         *geminiFile     `json:"fileData"`
	FunctionCall     *geminiCall     `json:"functionCall"`
	FunctionCallSn   *geminiCall     `json:"function_call"`
	FunctionResponse *geminiResponse `json:"functionResponse"`
	FunctionRespSn   *geminiResponse `json:"function_response"`
}

type geminiBlob struct {
	MimeType  string `json:"mimeType"`
	MimeSnake string `json:"mime_type"`
	Data      string `json:"data"`
}

type geminiFile struct {
	MimeType string `json:"mimeType"`
	FileURI  string `json:"fileUri"`
}

type geminiCall struct {
	ID   string          `json:"id"`
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

type geminiResponse struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Response json.RawMessage `json:"response"`
}

type geminiTool struct {
	FunctionDeclarations      []geminiDecl `json:"functionDeclarations"`
	FunctionDeclarationsSnake []geminiDecl `json:"function_declarations"`
}

type geminiDecl struct {
	Name                 string          `json:"name"`
	Description          string          `json:"description"`
	Parameters           json.RawMessage `json:"parameters"`
	ParametersJSONSchema json.RawMessage `json:"parametersJsonSchema"`
	ParametersJSONSnake  json.RawMessage `json:"parameters_json_schema"`
}

type geminiThinkingConfig struct {
	ThinkingLevel  string `json:"thinkingLevel"`
	LevelSnake     string `json:"thinking_level"`
	ThinkingBudget *int   `json:"thinkingBudget"`
	BudgetSnake    *int   `json:"thinking_budget"`
}

type geminiGenConfig struct {
	ThinkingConfig *geminiThinkingConfig `json:"thinkingConfig"`
	ThinkingSnake  *geminiThinkingConfig `json:"thinking_config"`
}

func (g *geminiGenConfig) effort() string {
	tc := g.ThinkingConfig
	if tc == nil {
		tc = g.ThinkingSnake
	}
	if tc == nil {
		return ""
	}
	level := strings.ToLower(strings.TrimSpace(tc.ThinkingLevel))
	if level == "" {
		level = strings.ToLower(strings.TrimSpace(tc.LevelSnake))
	}
	switch level {
	case "minimal", "low", "medium", "high", "xhigh", "max":
		return level
	}
	budget := tc.ThinkingBudget
	if budget == nil {
		budget = tc.BudgetSnake
	}
	if budget == nil || *budget < 0 {
		return ""
	}
	switch {
	case *budget <= 4096:
		return "low"
	case *budget <= 16384:
		return "medium"
	default:
		return "high"
	}
}

func (p geminiPart) toPart(assistant bool) (Part, bool) {
	call := p.FunctionCall
	if call == nil {
		call = p.FunctionCallSn
	}
	resp := p.FunctionResponse
	if resp == nil {
		resp = p.FunctionRespSn
	}
	blob := p.InlineData
	if blob == nil {
		blob = p.InlineSnake
	}
	switch {
	case call != nil:
		args := call.Args
		if len(args) == 0 || string(args) == "null" {
			args = json.RawMessage("{}")
		}
		return Part{Kind: PartToolUse, ToolID: call.ID, ToolName: call.Name, Input: args}, true
	case resp != nil:
		text, isError := responseText(resp.Response)
		return Part{Kind: PartToolResult, ToolID: resp.ID, ToolName: resp.Name, IsError: isError,
			Result: []Part{{Kind: PartText, Text: text}}}, true
	case blob != nil:
		mime := blob.MimeType
		if mime == "" {
			mime = blob.MimeSnake
		}
		return Part{Kind: PartImage, MIME: mime, Data: blob.Data}, true
	case p.FileData != nil:
		return Part{Kind: PartText, Text: "[file " + p.FileData.FileURI + "]"}, true
	case p.Thought:
		return Part{}, false
	case p.Text != "":
		return Part{Kind: PartText, Text: p.Text}, true
	}
	return Part{}, false
}

// responseText renders a functionResponse.response: a lone string field is
// used as is, anything else as compact JSON. An `error` field marks a failure.
func responseText(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return s, false
		}
		return string(raw), false
	}
	_, isError := obj["error"]
	if len(obj) == 1 {
		for _, v := range obj {
			var s string
			if json.Unmarshal(v, &s) == nil {
				return s, isError
			}
		}
	}
	return string(raw), isError
}

// normalizeOpenAPISchema turns Gemini's OpenAPI-style schema (types such as
// "OBJECT") into JSON Schema.
func normalizeOpenAPISchema(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil
	}
	out, err := json.Marshal(lowerTypes(v))
	if err != nil {
		return nil
	}
	return out
}

func lowerTypes(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if k == "type" {
				if s, ok := val.(string); ok {
					x[k] = strings.ToLower(s)
					continue
				}
			}
			x[k] = lowerTypes(val)
		}
		return x
	case []any:
		for i := range x {
			x[i] = lowerTypes(x[i])
		}
		return x
	}
	return v
}

func objectSchema(raw json.RawMessage) json.RawMessage {
	var obj map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &obj) != nil || obj == nil {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	if t, ok := obj["type"].(string); ok && t != "object" {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	if _, ok := obj["type"]; !ok {
		obj["type"] = "object"
	}
	out, _ := json.Marshal(obj)
	return out
}

// GeminiChunks renders events as Gemini streamGenerateContent responses.
type GeminiChunks struct {
	Model      string
	ResponseID string
}

func (g GeminiChunks) wrap(parts []map[string]any, finish string, usage *Usage) []byte {
	if parts == nil {
		parts = []map[string]any{}
	}
	candidate := map[string]any{"content": map[string]any{"role": "model", "parts": parts}, "index": 0}
	if finish != "" {
		candidate["finishReason"] = finish
	}
	resp := map[string]any{"candidates": []any{candidate}, "modelVersion": g.Model, "responseId": g.ResponseID}
	if usage != nil {
		resp["usageMetadata"] = usageMetadata(*usage)
	}
	out, _ := json.Marshal(resp)
	return out
}

// Chunk renders one event; it returns nil for events with no Gemini form.
func (g GeminiChunks) Chunk(ev Event) []byte {
	switch ev.Kind {
	case EventText:
		return g.wrap([]map[string]any{{"text": ev.Text}}, "", nil)
	case EventThought:
		return g.wrap([]map[string]any{{"text": ev.Text, "thought": true}}, "", nil)
	case EventToolCall:
		return g.wrap([]map[string]any{{"functionCall": map[string]any{"id": ev.ToolID, "name": ev.ToolName, "args": ev.Input}}}, "", nil)
	case EventDone:
		u := ev.Usage
		return g.wrap(nil, finishReason(ev.Stop), &u)
	}
	return nil
}

// Collect renders a whole reply as one generateContent response.
func (g GeminiChunks) Collect(events []Event) []byte {
	var thought, text strings.Builder
	var calls []map[string]any
	finish := "STOP"
	var usage Usage
	for _, ev := range events {
		switch ev.Kind {
		case EventText:
			text.WriteString(ev.Text)
		case EventThought:
			thought.WriteString(ev.Text)
		case EventToolCall:
			calls = append(calls, map[string]any{"functionCall": map[string]any{"id": ev.ToolID, "name": ev.ToolName, "args": ev.Input}})
		case EventDone:
			finish = finishReason(ev.Stop)
			usage = ev.Usage
		}
	}
	var parts []map[string]any
	if thought.Len() > 0 {
		parts = append(parts, map[string]any{"text": thought.String(), "thought": true})
	}
	if text.Len() > 0 {
		parts = append(parts, map[string]any{"text": text.String()})
	}
	parts = append(parts, calls...)
	return g.wrap(parts, finish, &usage)
}

func finishReason(stop string) string {
	switch stop {
	case "max_tokens":
		return "MAX_TOKENS"
	case "refusal":
		return "SAFETY"
	}
	return "STOP"
}

func usageMetadata(u Usage) map[string]any {
	prompt := u.Input + u.CachedRead + u.CachedWrite
	meta := map[string]any{
		"promptTokenCount":     prompt,
		"candidatesTokenCount": u.Output,
		"totalTokenCount":      prompt + u.Output + u.Thought,
	}
	if u.Thought > 0 {
		meta["thoughtsTokenCount"] = u.Thought
	}
	if u.CachedRead > 0 {
		meta["cachedContentTokenCount"] = u.CachedRead
	}
	return meta
}
