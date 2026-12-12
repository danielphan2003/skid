package setup

// Run with SKID_REAL_CLIS=1, with claude, codex and opencode installed. After
// setup.ps1 has run in a throwaway home, each real CLI is started once against
// the mock skid; what matters is that its request arrives carrying the fake key
// that setup.ps1 put in the key file, proving the CLI read the config the
// script wrote and ran the key command (apiKeyHelper, Codex auth, {file:}).
// The CLIs get no credentials and a home and config location of their own; they
// talk to the mock (OpenCode also reads its own built-in model catalog).

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cli runs a real CLI in the machine's home, as far as the mock skid, and
// returns its output; a failing exit is expected (the mock refuses).
func (m *machine) cli(t *testing.T, name string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = m.home
	cmd.Env = m.env("")
	out, err := cmd.CombinedOutput()
	if strings.Contains(string(out), psKey) {
		t.Fatalf("%s printed the key", name)
	}
	t.Logf("%s %s: %v\n%s", name, strings.Join(args, " "), err, tail(string(out), 1500))
	return string(out)
}

func tail(s string, n int) string {
	if len(s) > n {
		return "..." + s[len(s)-n:]
	}
	return s
}

func TestRealCLIsUseWhatSetupWrote(t *testing.T) {
	if os.Getenv("SKID_REAL_CLIS") == "" {
		t.Skip("set SKID_REAL_CLIS=1 to run against the real claude, codex and opencode")
	}
	for _, name := range allTools {
		if _, err := exec.LookPath(name); err != nil {
			t.Fatalf("%s is required: %v", name, err)
		}
	}
	eachShell(t, func(t *testing.T, sh shell) {
		m := newMachine(t)
		m.real = true
		for _, dir := range []string{"AppData/Roaming", "AppData/Local"} {
			if err := os.MkdirAll(filepath.Join(m.home, dir), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if out, err := m.run(t, sh, psKey); err != nil {
			t.Fatalf("setup failed: %v\n%s", err, out)
		}
		m.mu.Lock()
		m.seen = nil // what setup itself asked of skid is not under test
		m.mu.Unlock()

		m.cli(t, "claude", "-p", "hi")
		m.cli(t, "codex", "exec", "--skip-git-repo-check", "hi")
		// --standalone: a private server in this home. By default OpenCode attaches to the
		// user's running background service and their own config.
		models := m.cli(t, "opencode", "models", "--standalone")
		m.logSeen(t)

		if !m.saw(http.MethodPost, "/v1/messages") {
			t.Error("Claude Code never sent a request to skid with the key (apiKeyHelper)")
		}
		if !m.saw(http.MethodGet, "/v1/responses") && !m.saw(http.MethodPost, "/v1/responses") {
			t.Error("Codex never sent a request to skid with the key (auth command)")
		}
		if !m.saw(http.MethodGet, "/v1/models") || !strings.Contains(models, "skid/"+psModel) {
			t.Errorf("OpenCode did not list skid/%s from skid with the key ({file:} and the plugin):\n%s", psModel, tail(models, 800))
		}
	})
}
