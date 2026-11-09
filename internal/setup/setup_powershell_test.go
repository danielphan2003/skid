package setup

// These tests run the served /setup.ps1 for real: `irm <url>/setup.ps1 | iex`
// under Windows PowerShell 5.1 (`powershell`) and PowerShell 7 (`pwsh`), against
// the real route and a mock /v1/models, with stub claude, codex and opencode
// commands and a throwaway home. A shell that is not installed skips its
// tests, unless SKID_REQUIRE_POWERSHELL is set (CI), which makes it a failure.
// Only fake keys are used.

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	toml "github.com/pelletier/go-toml/v2"
)

const (
	psKey      = "sk-skid-fake-0f1e2d3c4b5a69788796a5b4c3d2e1f0"
	psWrongKey = "sk-skid-fake-wrong-9999999999999999999999999999"
	// A key of some other service in a user's config; a parse failure must not show it.
	psOtherKey = "sk-other-fake-1111222233334444"
)

// Settings a user already has. They carry what a naive rewrite loses: nulls,
// empty and one-element containers, non-ASCII, markup characters, a
// timestamp-like string, and CRLF line endings.
const seedClaude = `{
  "model": "opus",
  "apiKeyHelper": "old-helper",
  "env": {"KEEP_ME": "1", "CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY": "1", "ANTHROPIC_BASE_URL": "https://old.example.com"},
  "permissions": {"allow": ["Bash(git status:*)"], "deny": []},
  "enabledPlugins": {"a@b": true},
  "statusLine": null,
  "cleanupPeriodDays": 30,
  "ratio": 0.5,
  "one": ["x"],
  "empty": {},
  "text": "héllo ✓ <b> & 'q'",
  "stamp": "2025-01-02T03:04:05Z",
  "stampOffset": "2025-01-02T03:04:05.000+07:00"
}
`

const seedCodex = `# my codex config
model = "gpt-6"
model_provider = "cliproxy"
approval_policy = "never"

[model_providers.cliproxy]
name = "cliproxy"
base_url = "http://old.example.com/v1"

[model_providers.cliproxy.auth]
command = "old"

[model_providers.other]
name = "other"
base_url = "https://other.example.com/v1"

[projects."C:\\work\\x"]
trust_level = "trusted"
`

const seedOpenCode = `{
  "$schema": "https://opencode.ai/config.json",
  "theme": "tokyonight",
  "provider": {
    "cliproxy": {"npm": "old", "options": {"baseURL": "http://old.example.com/v1"}},
    "citadel": {"npm": "old"},
    "mine": {"npm": "@ai-sdk/openai-compatible", "name": "Mine", "options": {"baseURL": "http://localhost:1234/v1"}}
  },
  "plugins": ["some-plugin", {"package": "./plugins/other", "options": {"a": 1}},
              {"package": "./plugins/skid", "options": {"baseURL": "https://old.example.com/v1"}}],
  "mcp": {"x": {"type": "local", "command": ["x"], "enabled": true}},
  "stamp": "2025-01-02T03:04:05Z",
  "stampOffset": "2025-01-02T03:04:05.000+07:00"
}
`

type shell struct{ name, path string }

func findShell(t *testing.T, name string) shell {
	t.Helper()
	if name == "powershell" && runtime.GOOS != "windows" {
		t.Skip("Windows PowerShell 5.1 exists only on Windows")
	}
	path, err := exec.LookPath(name)
	if err != nil {
		if os.Getenv("SKID_REQUIRE_POWERSHELL") != "" {
			t.Fatalf("%s is required but not installed: %v", name, err)
		}
		t.Skipf("%s not installed", name)
	}
	return shell{name, path}
}

// machine is a throwaway Windows-like user: a home, the CLIs on PATH, and a
// skid that serves the script and a mock /v1/models for psKey.
type machine struct {
	home, bin string
	server    *httptest.Server
	dead      string
	paths     struct{ claude, codex, opencode, key, plugin string }
}

func newMachine(t *testing.T, tools ...string) *machine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	Register(engine)
	engine.GET("/v1/models", func(c *gin.Context) {
		if c.GetHeader("Authorization") != "Bearer "+psKey {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid key"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"object": "list", "data": []string{}})
	})
	m := &machine{server: httptest.NewServer(engine), bin: t.TempDir()}
	t.Cleanup(m.server.Close)

	// A home with a space and an apostrophe, as real user profiles have.
	m.home = filepath.Join(t.TempDir(), "Jane O'Brien")
	if err := os.MkdirAll(m.home, 0o755); err != nil {
		t.Fatal(err)
	}
	m.paths.claude = filepath.Join(m.home, ".claude", "settings.json")
	m.paths.codex = filepath.Join(m.home, ".codex", "config.toml")
	m.paths.opencode = filepath.Join(m.home, ".config", "opencode", "opencode.json")
	m.paths.key = filepath.Join(m.home, ".config", "skid", "key")
	m.paths.plugin = filepath.Join(m.home, ".config", "opencode", "plugins", "skid", "index.ts")

	for _, name := range tools {
		body, mode, file := "#!/bin/sh\nexit 0\n", os.FileMode(0o755), name
		if runtime.GOOS == "windows" {
			body, mode, file = "@exit /b 0\r\n", 0o644, name+".cmd"
		}
		if err := os.WriteFile(filepath.Join(m.bin, file), []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}

	// A closed port: the first URL skid lists is unreachable, the second works.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m.dead = "http://" + l.Addr().String()
	_ = l.Close()
	t.Setenv(URLsEnv, m.dead+","+m.server.URL)
	return m
}

var allTools = []string{"claude", "codex", "opencode"}

// pathWithoutCLIs is the host PATH minus any directory holding a real CLI, so
// "missing" means missing.
func pathWithoutCLIs() string {
	var keep []string
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		found := false
		for _, name := range allTools {
			for _, ext := range []string{"", ".exe", ".cmd", ".bat", ".ps1"} {
				if _, err := os.Stat(filepath.Join(dir, name+ext)); err == nil {
					found = true
				}
			}
		}
		if !found {
			keep = append(keep, dir)
		}
	}
	return strings.Join(keep, string(os.PathListSeparator))
}

func (m *machine) env(key string) []string {
	drop := map[string]bool{"SKID_API_KEY": true, "CLAUDE_CONFIG_DIR": true, "CODEX_HOME": true,
		"HOME": true, "USERPROFILE": true, "HOMEDRIVE": true, "HOMEPATH": true, "PATH": true}
	var env []string
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); !drop[strings.ToUpper(name)] {
			env = append(env, kv)
		}
	}
	vol := filepath.VolumeName(m.home)
	env = append(env, "HOME="+m.home, "USERPROFILE="+m.home, "HOMEDRIVE="+vol, "HOMEPATH="+strings.TrimPrefix(m.home, vol),
		"PATH="+m.bin+string(os.PathListSeparator)+pathWithoutCLIs())
	if key != "" {
		env = append(env, "SKID_API_KEY="+key)
	}
	return env
}

// run is `irm <skid>/setup.ps1 | iex` in a fresh shell process, with key in
// SKID_API_KEY (none when empty: the script then reads the key file).
func (m *machine) run(t *testing.T, sh shell, key string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, sh.path, "-NoProfile", "-NonInteractive", "-Command", "irm "+m.server.URL+"/setup.ps1 | iex")
	cmd.Env = m.env(key)
	out, err := cmd.CombinedOutput()
	for _, secret := range []string{psKey, psWrongKey, psOtherKey} {
		if bytes.Contains(out, []byte(secret)) {
			t.Fatal("the script printed a key") // not the output: it holds the key
		}
	}
	return string(out), err
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (m *machine) seed(t *testing.T) {
	t.Helper()
	write(t, m.paths.claude, strings.ReplaceAll(seedClaude, "\n", "\r\n"))
	write(t, m.paths.codex, strings.ReplaceAll(seedCodex, "\n", "\r\n"))
	write(t, m.paths.opencode, seedOpenCode)
}

// read returns a file the script wrote, failing on a BOM or invalid UTF-8,
// which JSON and TOML readers reject.
func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("%s starts with a BOM", path)
	}
	if !utf8.Valid(b) {
		t.Fatalf("%s is not valid UTF-8", path)
	}
	return string(b)
}

func decodeJSON(t *testing.T, text string) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, text)
	}
	return v
}

func decodeTOML(t *testing.T, text string) map[string]any {
	t.Helper()
	var v map[string]any
	if err := toml.Unmarshal([]byte(text), &v); err != nil {
		t.Fatalf("invalid TOML: %v\n%s", err, text)
	}
	return v
}

func sameValue(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		g, _ := json.MarshalIndent(got, "", "  ")
		w, _ := json.MarshalIndent(want, "", "  ")
		t.Errorf("%s differs\n--- got\n%s\n--- want\n%s", what, g, w)
	}
}

// snapshot is every file and directory under the three places setup writes.
func (m *machine) snapshot(t *testing.T) map[string]string {
	t.Helper()
	snap := map[string]string{}
	for _, dir := range []string{".config", ".claude", ".codex"} {
		err := filepath.WalkDir(filepath.Join(m.home, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			rel, _ := filepath.Rel(m.home, p)
			if d.IsDir() {
				snap[rel+string(filepath.Separator)] = ""
				return nil
			}
			b, errRead := os.ReadFile(p)
			snap[rel] = string(b)
			return errRead
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return snap
}

// eachShell runs fn once per PowerShell.
func eachShell(t *testing.T, fn func(t *testing.T, sh shell)) {
	for _, name := range []string{"powershell", "pwsh"} {
		t.Run(name, func(t *testing.T) { fn(t, findShell(t, name)) })
	}
}

// keyViaPowerShell reports whether `powershell` (what the generated commands
// call) can be run here; Windows must always be able to.
func keyViaPowerShell(t *testing.T) bool {
	t.Helper()
	if _, err := exec.LookPath("powershell"); err != nil {
		if runtime.GOOS == "windows" {
			t.Fatal("powershell is not on PATH")
		}
		t.Log("no `powershell` command here: not running the generated key commands")
		return false
	}
	return true
}

// checkKeyYield runs the three ways the CLIs read the key, exactly as they
// would, and wants the key from each.
func (m *machine) checkKeyYield(t *testing.T, helper string, codex map[string]any, opencodeKey string) {
	t.Helper()
	if keyViaPowerShell(t) {
		cmd := shellLine(helper)
		cmd.Env = m.env("")
		out, err := cmd.Output()
		if err != nil || strings.TrimSpace(string(out)) != psKey {
			t.Errorf("Claude Code apiKeyHelper did not yield the key: %v", err)
		}

		auth := codex["model_providers"].(map[string]any)["skid"].(map[string]any)["auth"].(map[string]any)
		args := []string{}
		for _, a := range auth["args"].([]any) {
			args = append(args, a.(string))
		}
		cmd = exec.Command(auth["command"].(string), args...)
		cmd.Env = m.env("")
		out, err = cmd.Output()
		if err != nil || strings.TrimSpace(string(out)) != psKey {
			t.Errorf("Codex auth command did not yield the key: %v", err)
		}
	}

	// OpenCode replaces {file:path} with the file's text.
	path, ok := strings.CutSuffix(strings.TrimPrefix(opencodeKey, "{file:"), "}")
	if !ok || path == opencodeKey {
		t.Fatalf("OpenCode apiKey %q is not a {file:...} reference", opencodeKey)
	}
	b, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(b)) != psKey {
		t.Errorf("OpenCode {file:} path %q did not yield the key: %v", path, err)
	}
}

// checkKeyFile wants exactly the fake key, no BOM, and on Windows an ACL that
// is the current user with read, write and delete, and nothing else.
func (m *machine) checkKeyFile(t *testing.T) {
	t.Helper()
	if got := read(t, m.paths.key); got != psKey {
		t.Errorf("key file holds %d bytes, want exactly the key (%d bytes)", len(got), len(psKey))
	}
	if runtime.GOOS != "windows" {
		return
	}
	out, err := exec.Command("icacls", m.paths.key).CombinedOutput()
	if err != nil {
		t.Fatalf("icacls: %v\n%s", err, out)
	}
	// Each entry is "<account>:(rights)"; the first shares its line with the path. An account
	// name can hold spaces, so match on the line's text around the ":(".
	var entries []string
	for _, line := range strings.Split(string(out), "\n") {
		if i := strings.LastIndex(line, ":("); i >= 0 {
			entries = append(entries, strings.TrimSpace(line[:i])+" "+strings.TrimSpace(line[i+1:]))
		}
	}
	user := strings.ToLower(`\` + os.Getenv("USERNAME") + " (R,W,D)")
	if len(entries) != 1 || !strings.HasSuffix(strings.ToLower(entries[0]), user) {
		t.Errorf("key file ACL is not only %s:(R,W,D):\n%s", os.Getenv("USERNAME"), out)
	}
}

// checkNoLeftovers wants no temp file left behind by the atomic writes.
func (m *machine) checkNoLeftovers(t *testing.T) {
	t.Helper()
	for p := range m.snapshot(t) {
		if strings.HasSuffix(p, ".tmp") {
			t.Errorf("leftover temp file %s", p)
		}
	}
}

func (m *machine) checkPlugin(t *testing.T) {
	t.Helper()
	if got := read(t, m.paths.plugin); got != plugin {
		t.Errorf("installed plugin differs from the vendored one (%d vs %d bytes)", len(got), len(plugin))
	}
}

// checkConfigs checks the three config files after a successful run. seeded
// says whether they held the seeds before; a returned Claude helper and
// OpenCode key reference are for checkKeyYield.
func (m *machine) checkConfigs(t *testing.T, seeded bool) (helper string, codex map[string]any, opencodeKey string) {
	t.Helper()
	url := m.server.URL // the second URL: the first one is a closed port
	// In the commands the path is single-quoted, so an apostrophe is doubled.
	quotedKey := strings.ReplaceAll(filepath.ToSlash(m.paths.key), "'", "''")

	// Claude Code
	claude := decodeJSON(t, read(t, m.paths.claude))
	helper, _ = claude["apiKeyHelper"].(string)
	if want := `powershell -NoProfile -Command "(Get-Content -Raw -LiteralPath '` + quotedKey + `').Trim()"`; helper != want {
		t.Errorf("apiKeyHelper = %q, want %q", helper, want)
	}
	wantClaude := map[string]any{"env": map[string]any{"ANTHROPIC_BASE_URL": url}, "apiKeyHelper": helper}
	if seeded {
		wantClaude = decodeJSON(t, seedClaude)
		wantClaude["env"].(map[string]any)["ANTHROPIC_BASE_URL"] = url
		wantClaude["apiKeyHelper"] = helper
	}
	sameValue(t, "settings.json", claude, wantClaude)

	// Codex
	codexText := read(t, m.paths.codex)
	codex = decodeTOML(t, codexText)
	auth := map[string]any{"command": "powershell"}
	if got, ok := codex["model_providers"].(map[string]any)["skid"].(map[string]any); ok {
		if a, ok := got["auth"].(map[string]any); ok {
			auth["args"] = []any{"-NoProfile", "-Command", ""}
			if args, ok := a["args"].([]any); ok && len(args) == 3 {
				auth["args"].([]any)[2] = args[2]
				if s, _ := args[2].(string); !strings.Contains(s, quotedKey) {
					t.Errorf("Codex auth command %q does not read the key file", s)
				}
			}
		}
	}
	skid := map[string]any{"name": "skid", "base_url": url + "/v1", "wire_api": "responses", "auth": auth}
	wantCodex := map[string]any{"model_provider": "skid", "model_providers": map[string]any{"skid": skid}}
	if seeded {
		wantCodex = decodeTOML(t, seedCodex)
		wantCodex["model_provider"] = "skid"
		providers := wantCodex["model_providers"].(map[string]any)
		delete(providers, "cliproxy")
		providers["skid"] = skid
		if !strings.Contains(codexText, "# my codex config") {
			t.Error("config.toml lost the user's comment")
		}
	}
	sameValue(t, "config.toml", codex, wantCodex)

	// OpenCode
	opencode := decodeJSON(t, read(t, m.paths.opencode))
	opencodeKey = "{file:" + filepath.ToSlash(m.paths.key) + "}"
	entry := map[string]any{"package": "./plugins/skid", "options": map[string]any{
		"baseURL": url + "/v1", "apiKey": opencodeKey, "providerID": "skid", "name": "skid"}}
	wantOpenCode := map[string]any{"$schema": "https://opencode.ai/config.json", "plugins": []any{entry}}
	if seeded {
		wantOpenCode = decodeJSON(t, seedOpenCode)
		providers := wantOpenCode["provider"].(map[string]any)
		delete(providers, "cliproxy")
		delete(providers, "citadel")
		wantOpenCode["plugins"] = []any{"some-plugin", map[string]any{"package": "./plugins/other", "options": map[string]any{"a": float64(1)}}, entry}
	}
	sameValue(t, "opencode.json", opencode, wantOpenCode)
	m.checkPlugin(t)
	return helper, codex, opencodeKey
}

func (m *machine) checkBackups(t *testing.T, seeded bool) {
	t.Helper()
	want := map[string]string{}
	if seeded {
		want[m.paths.claude+".bak-skid"] = strings.ReplaceAll(seedClaude, "\n", "\r\n")
		want[m.paths.codex+".bak-skid"] = strings.ReplaceAll(seedCodex, "\n", "\r\n")
		want[m.paths.opencode+".bak-skid"] = seedOpenCode
	}
	for _, path := range []string{m.paths.claude, m.paths.codex, m.paths.opencode} {
		b, err := os.ReadFile(path + ".bak-skid")
		switch w, ok := want[path+".bak-skid"]; {
		case ok && (err != nil || string(b) != w):
			t.Errorf("%s.bak-skid is not the file as it was before the first run (%v)", path, err)
		case !ok && err == nil:
			t.Errorf("%s.bak-skid exists, but there was nothing to back up", path)
		}
	}
}

func TestPowerShellSetupFreshMachine(t *testing.T) {
	eachShell(t, func(t *testing.T, sh shell) {
		m := newMachine(t, allTools...)
		out, err := m.run(t, sh, psKey)
		if err != nil {
			t.Fatalf("setup failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, "skid setup: using "+m.server.URL) {
			t.Errorf("did not fall through the closed port to %s:\n%s", m.server.URL, out)
		}
		m.checkKeyFile(t)
		helper, codex, opencodeKey := m.checkConfigs(t, false)
		m.checkKeyYield(t, helper, codex, opencodeKey)
		m.checkBackups(t, false)
		m.checkNoLeftovers(t)
	})
}

func TestPowerShellSetupKeepsWhatWasThereAndReruns(t *testing.T) {
	eachShell(t, func(t *testing.T, sh shell) {
		m := newMachine(t, allTools...)
		m.seed(t)
		out, err := m.run(t, sh, psKey)
		if err != nil {
			t.Fatalf("setup failed: %v\n%s", err, out)
		}
		m.checkKeyFile(t)
		helper, codex, opencodeKey := m.checkConfigs(t, true)
		m.checkKeyYield(t, helper, codex, opencodeKey)
		m.checkBackups(t, true)
		m.checkNoLeftovers(t)
		first := m.snapshot(t)

		// A rerun changes nothing: once taking the key from the key file, once
		// from the environment.
		for _, key := range []string{"", psKey} {
			out, err = m.run(t, sh, key)
			if err != nil {
				t.Fatalf("rerun (SKID_API_KEY set: %v) failed: %v\n%s", key != "", err, out)
			}
			m.checkKeyFile(t)
			sameValue(t, "files after a rerun", m.snapshot(t), first)
		}
	})
}

func TestPowerShellSetupFailsBeforeWriting(t *testing.T) {
	cases := []struct {
		name   string
		tools  []string
		key    string
		setup  func(t *testing.T, m *machine)
		expect string
	}{
		{name: "wrong key", tools: allTools, key: psWrongKey, expect: "rejected the key"},
		{name: "missing opencode", tools: []string{"claude", "codex"}, key: psKey, expect: "missing: opencode"},
		{name: "missing every CLI", key: psKey, expect: "missing: claude codex opencode"},
		{name: "skid unreachable", tools: allTools, key: psKey, expect: "could not reach skid",
			setup: func(t *testing.T, m *machine) { t.Setenv(URLsEnv, m.dead) }},
		{name: "opencode.json with a comment", tools: allTools, key: psKey, expect: "cannot parse",
			setup: func(t *testing.T, m *machine) {
				write(t, m.paths.opencode, "{\n  // my note\n  \"theme\": \"x\",\n  \"provider\": {\"o\": {\"options\": {\"apiKey\": \""+psOtherKey+"\"}}}\n}\n")
			}},
		{name: "opencode.json with an unquoted value", tools: allTools, key: psKey, expect: "cannot parse",
			setup: func(t *testing.T, m *machine) {
				write(t, m.paths.opencode, "{\"provider\": {\"o\": {\"options\": {\"apiKey\": "+psOtherKey+"}}}}\n")
			}},
		{name: "unparseable settings.json", tools: allTools, key: psKey, expect: "cannot parse",
			setup: func(t *testing.T, m *machine) { write(t, m.paths.claude, "{not json") }},
	}
	eachShell(t, func(t *testing.T, sh shell) {
		for _, tc := range cases {
			for _, seeded := range []bool{false, true} {
				name := tc.name + " with an empty home"
				if seeded {
					name = tc.name + " with configs"
				}
				t.Run(name, func(t *testing.T) {
					m := newMachine(t, tc.tools...)
					if seeded {
						m.seed(t)
					}
					if tc.setup != nil {
						tc.setup(t, m)
					}
					before := m.snapshot(t)
					out, err := m.run(t, sh, tc.key)
					if err == nil || !strings.Contains(out, tc.expect) {
						t.Fatalf("want a failure saying %q, got %v:\n%s", tc.expect, err, out)
					}
					sameValue(t, "files after the failed run", m.snapshot(t), before)
				})
			}
		}
	})
}
