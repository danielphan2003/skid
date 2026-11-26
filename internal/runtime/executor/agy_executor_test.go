package executor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/agy/agyfake"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// TestAgyFakeHelper is not a test: the agy fake re-executes the test binary
// into it.
func TestAgyFakeHelper(t *testing.T) {
	if os.Getenv("SKID_AGY_FAKE") != "1" {
		t.Skip("helper process")
	}
	args := os.Args[1:]
	for i, a := range args {
		if a == "--" {
			args = args[i+1:]
			break
		}
	}
	agyfake.Main(args)
	os.Exit(0)
}

func newFakeAgyExecutor(t *testing.T) (*AgyExecutor, *cliproxyauth.Auth) {
	t.Helper()
	root := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "agy-bin")
	body := fmt.Sprintf("#!/bin/sh\nSKID_AGY_FAKE=1 exec %q -test.run=^TestAgyFakeHelper$ -- \"$@\"\n", exe)
	if err = os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	agyRoot := filepath.Join(root, "agy")
	tokenDir := filepath.Join(agyRoot, "accounts", "acct", "home", ".gemini", "antigravity-cli")
	if err = os.MkdirAll(tokenDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(tokenDir, "antigravity-oauth-token"), []byte(`{"id_token_email":"me@example.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SKID_AGY_HOME", agyRoot)
	t.Setenv("SKID_AGY_PATH", script)
	e := NewAgyExecutor(&config.Config{AuthDir: filepath.Join(root, "auths")})
	t.Cleanup(e.m.Close)
	auth := &cliproxyauth.Auth{ID: "antigravity-agy-me.json", Provider: "antigravity", Metadata: map[string]any{AgyAccountMetadataKey: "acct"}}
	return e, auth
}

func readStream(t *testing.T, res *cliproxyexecutor.StreamResult) string {
	t.Helper()
	var b strings.Builder
	timeout := time.After(20 * time.Second)
	for {
		select {
		case chunk, ok := <-res.Chunks:
			if !ok {
				return b.String()
			}
			if chunk.Err != nil {
				t.Fatalf("stream error: %v (so far %s)", chunk.Err, b.String())
			}
			b.Write(chunk.Payload)
			b.WriteByte('\n')
		case <-timeout:
			t.Fatalf("stream timed out: %s", b.String())
		}
	}
}

func TestAgyExecutorOpenAIChat(t *testing.T) {
	e, auth := newFakeAgyExecutor(t)
	payload := []byte(`{"model":"gemini-4-neon","messages":[{"role":"system","content":"Be brief."},{"role":"user","content":"hello"}]}`)
	resp, err := e.Execute(context.Background(), auth,
		cliproxyexecutor.Request{Model: "gemini-4-neon", Payload: payload},
		cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatOpenAI})
	if err != nil {
		t.Fatal(err)
	}
	out := string(resp.Payload)
	if !strings.Contains(out, "echo: hello") || !strings.Contains(out, `"prompt_tokens":13`) {
		t.Fatalf("unexpected chat completion: %s", out)
	}

	stream := []byte(`{"model":"gemini-4-neon","stream":true,"messages":[{"role":"user","content":"again"}]}`)
	res, err := e.ExecuteStream(context.Background(), auth,
		cliproxyexecutor.Request{Model: "gemini-4-neon", Payload: stream},
		cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatOpenAI, Stream: true})
	if err != nil {
		t.Fatal(err)
	}
	text := readStream(t, res)
	if !strings.Contains(text, "echo: again") || !strings.Contains(text, `"finish_reason":"stop"`) {
		t.Fatalf("unexpected stream: %s", text)
	}
}

func TestAgyExecutorClaudeToolRoundTrip(t *testing.T) {
	e, auth := newFakeAgyExecutor(t)
	tools := `"tools":[{"name":"lookup","description":"Look it up","input_schema":{"type":"object","properties":{"x":{"type":"integer"}}}}]`
	first := []byte(`{"model":"gemini-4-neon-high","max_tokens":1000,"stream":true,` + tools + `,"messages":[{"role":"user","content":"TOOL please"}]}`)
	res, err := e.ExecuteStream(context.Background(), auth,
		cliproxyexecutor.Request{Model: "gemini-4-neon-high", Payload: first},
		cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatClaude, Stream: true})
	if err != nil {
		t.Fatal(err)
	}
	text := readStream(t, res)
	if !strings.Contains(text, `"type":"tool_use"`) || !strings.Contains(text, `"name":"lookup"`) || !strings.Contains(text, `"stop_reason":"tool_use"`) {
		t.Fatalf("want a tool_use round, got: %s", text)
	}
	// Claude's tool_use ID is the translator's; the agy backend matches the
	// result by tool name when the ID differs.
	second := []byte(`{"model":"gemini-4-neon-high","max_tokens":1000,"stream":true,` + tools + `,"messages":[` +
		`{"role":"user","content":"TOOL please"},` +
		`{"role":"assistant","content":[{"type":"text","text":"calling"},{"type":"tool_use","id":"toolu_1","name":"lookup","input":{"x":1}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"42"}]}]}`)
	res, err = e.ExecuteStream(context.Background(), auth,
		cliproxyexecutor.Request{Model: "gemini-4-neon-high", Payload: second},
		cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatClaude, Stream: true})
	if err != nil {
		t.Fatal(err)
	}
	text = readStream(t, res)
	if !strings.Contains(text, "got: 42") || !strings.Contains(text, `"stop_reason":"end_turn"`) {
		t.Fatalf("want the tool result in the reply, got: %s", text)
	}
}

func TestAgyExecutorQuotaIsA429BeforeTheStream(t *testing.T) {
	e, auth := newFakeAgyExecutor(t)
	payload := []byte(`{"model":"gemini-4-neon-high","stream":true,"messages":[{"role":"user","content":"QUOTA"}]}`)
	_, err := e.ExecuteStream(context.Background(), auth,
		cliproxyexecutor.Request{Model: "gemini-4-neon-high", Payload: payload},
		cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatOpenAI, Stream: true})
	se, ok := err.(statusErr)
	if !ok || se.StatusCode() != 429 || se.RetryAfter() == nil {
		t.Fatalf("want a 429 with retry-after, got %#v", err)
	}
}

func TestAgyExecutorRefusesOldLogins(t *testing.T) {
	e, _ := newFakeAgyExecutor(t)
	old := &cliproxyauth.Auth{ID: "antigravity-me.json", Provider: "antigravity", Metadata: map[string]any{"access_token": "x", "refresh_token": "y"}}
	_, err := e.Execute(context.Background(), old,
		cliproxyexecutor.Request{Model: "gemini-4-neon-high", Payload: []byte(`{"messages":[{"role":"user","content":"x"}]}`)},
		cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatOpenAI})
	se, ok := err.(statusErr)
	if !ok || se.StatusCode() != 401 || !se.IsCredentialScoped() {
		t.Fatalf("want a credential-scoped 401, got %#v", err)
	}
	if _, err = e.HttpRequest(context.Background(), old, nil); err == nil {
		t.Fatal("HttpRequest must refuse")
	}
}
