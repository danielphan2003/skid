package setup

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func serveScript(t *testing.T, path string, header http.Header) string {
	t.Helper()
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	Register(engine)
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = "skid.example.test:8317"
	for k, v := range header {
		req.Header[k] = v
	}
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: status %d", path, rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	return rec.Body.String()
}

func TestVendoredPluginIsPinned(t *testing.T) {
	sum := sha256.Sum256([]byte(plugin))
	if got := hex.EncodeToString(sum[:]); got != PluginSHA256 {
		t.Fatalf("opencode-cliproxy.ts sha256 = %s, want %s (commit %s)", got, PluginSHA256, PluginCommit)
	}
	if !strings.HasSuffix(plugin, "\n") {
		t.Fatal("the plugin must end with a newline: the heredoc terminators follow it")
	}
	for _, line := range strings.Split(plugin, "\n") {
		if line == "SKID_PLUGIN_EOF" || strings.HasPrefix(line, "'@") {
			t.Fatalf("plugin line %q would end the embedding early", line)
		}
	}
}

func TestScriptsUseConfiguredURLsInOrder(t *testing.T) {
	t.Setenv(URLsEnv, " https://tailnet.example.ts.net:8317/ , https://public.example.com, https://evil.example.com\";touch /tmp/x;\" ")
	bash := serveScript(t, "/setup", nil)
	if !strings.Contains(bash, `urls=("https://tailnet.example.ts.net:8317" "https://public.example.com" )`) {
		t.Fatalf("bash script URLs wrong:\n%s", firstLines(bash, 20))
	}
	ps := serveScript(t, "/setup.ps1", nil)
	if !strings.Contains(ps, `$urls = @('https://tailnet.example.ts.net:8317', 'https://public.example.com')`) {
		t.Fatalf("PowerShell script URLs wrong:\n%s", firstLines(ps, 25))
	}
	if strings.Contains(bash+ps, "evil") {
		t.Fatal("a URL with shell characters reached a script")
	}
}

func TestScriptsFallBackToTheRequestOrigin(t *testing.T) {
	t.Setenv(URLsEnv, "")
	bash := serveScript(t, "/setup", http.Header{"X-Forwarded-Proto": {"https"}})
	if !strings.Contains(bash, `urls=("https://skid.example.test:8317" )`) {
		t.Fatalf("origin fallback wrong:\n%s", firstLines(bash, 20))
	}
}

func TestScriptsEmbedThePluginUnchanged(t *testing.T) {
	t.Setenv(URLsEnv, "https://skid.example.test")
	bash := serveScript(t, "/setup", nil)
	start := strings.Index(bash, "<<'SKID_PLUGIN_EOF'\n")
	end := strings.Index(bash, "\nSKID_PLUGIN_EOF\n")
	if start < 0 || end < 0 || bash[start+len("<<'SKID_PLUGIN_EOF'\n"):end+1] != plugin {
		t.Fatal("bash script does not carry the plugin byte for byte")
	}
	ps := serveScript(t, "/setup.ps1", nil)
	if !strings.Contains(ps, "$plugin = @'\n"+plugin+"'@\n") {
		t.Fatal("PowerShell script does not carry the plugin byte for byte")
	}
}

// The bash script parses, and fails before writing anything when a CLI is
// missing.
func TestBashScriptChecksToolsFirst(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	t.Setenv(URLsEnv, "https://skid.example.test")
	script := filepath.Join(t.TempDir(), "setup.sh")
	if err = os.WriteFile(script, []byte(serveScript(t, "/setup", nil)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, errSyntax := exec.Command(bash, "-n", script).CombinedOutput(); errSyntax != nil {
		t.Fatalf("bash -n: %v\n%s", errSyntax, out)
	}
	home := t.TempDir()
	cmd := exec.Command(bash, script)
	cmd.Env = []string{"HOME=" + home, "PATH=" + t.TempDir(), "SKID_API_KEY=unused"}
	out, errRun := cmd.CombinedOutput()
	if errRun == nil || !strings.Contains(string(out), "missing: claude codex opencode curl python3") {
		t.Fatalf("want a missing-tools failure, got %v:\n%s", errRun, out)
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Fatalf("the script wrote %d entries into HOME before failing", len(entries))
	}
}

func TestBashScriptConfiguresFxOptionally(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	python3, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl not installed")
	}

	// Start a fake skid server that accepts /v1/models and rejects OIDC config.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/skid/auth/oidc/config":
			http.NotFound(w, r)
		case "/v1/models":
			if r.Header.Get("Authorization") != "Bearer test-skid-key" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[]}`))
		case "/v1/skid/key/machine":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv(URLsEnv, srv.URL)
	script := filepath.Join(t.TempDir(), "setup.sh")
	if err = os.WriteFile(script, []byte(serveScript(t, "/setup", nil)), 0o600); err != nil {
		t.Fatal(err)
	}

	makeBinDir := func(withFx bool) string {
		dir := t.TempDir()
		tools := []string{"claude", "codex", "opencode"}
		if withFx {
			tools = append(tools, "fx")
		}
		for _, tool := range tools {
			p := filepath.Join(dir, tool)
			if errW := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); errW != nil {
				t.Fatal(errW)
			}
		}
		if errS := os.Symlink(python3, filepath.Join(dir, "python3")); errS != nil {
			t.Fatal(errS)
		}
		if errS := os.Symlink(curl, filepath.Join(dir, "curl")); errS != nil {
			t.Fatal(errS)
		}
		return dir
	}

	// Without fx in PATH: ~/.fx is not created.
	homeNoFx := t.TempDir()
	cmd := exec.Command(bash, script)
	cmd.Env = []string{
		"HOME=" + homeNoFx,
		"PATH=" + makeBinDir(false) + ":/usr/bin:/bin",
		"SKID_API_KEY=test-skid-key",
		"SKID_AUTH_MODE=key",
	}
	if out, errRun := cmd.CombinedOutput(); errRun != nil {
		t.Fatalf("setup without fx failed: %v\n%s", errRun, out)
	}
	if _, errStat := os.Stat(filepath.Join(homeNoFx, ".fx")); !os.IsNotExist(errStat) {
		t.Fatalf("expected ~/.fx to be absent when fx is not installed, got err=%v", errStat)
	}

	// With fx in PATH: ~/.fx/skid.key (0600) and settings.json are written cleanly.
	homeWithFx := t.TempDir()
	fxDir := filepath.Join(homeWithFx, ".fx")
	if errMk := os.MkdirAll(fxDir, 0o700); errMk != nil {
		t.Fatal(errMk)
	}
	existing := `{"credential_source": "fx_login", "theme": "dark"}` + "\n"
	if errW := os.WriteFile(filepath.Join(fxDir, "settings.json"), []byte(existing), 0o600); errW != nil {
		t.Fatal(errW)
	}
	cmd = exec.Command(bash, script)
	cmd.Env = []string{
		"HOME=" + homeWithFx,
		"FX_HOME=" + fxDir,
		"PATH=" + makeBinDir(true) + ":/usr/bin:/bin",
		"SKID_API_KEY=test-skid-key",
		"SKID_AUTH_MODE=key",
	}
	out, errRun := cmd.CombinedOutput()
	if errRun != nil {
		t.Fatalf("setup with fx failed: %v\n%s", errRun, out)
	}
	if !strings.Contains(string(out), "fx:") {
		t.Fatalf("expected fx summary line, got:\n%s", out)
	}
	keyPath := filepath.Join(fxDir, "skid.key")
	keyInfo, errStat := os.Stat(keyPath)
	if errStat != nil {
		t.Fatalf("missing skid.key: %v", errStat)
	}
	if perm := keyInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("skid.key perm = %o, want 600", perm)
	}
	keyBytes, errRead := os.ReadFile(keyPath)
	if errRead != nil {
		t.Fatal(errRead)
	}
	if strings.TrimSpace(string(keyBytes)) != "skid-local" {
		t.Fatalf("skid.key = %q, want skid-local", string(keyBytes))
	}
	settingsBytes, errRead := os.ReadFile(filepath.Join(fxDir, "settings.json"))
	if errRead != nil {
		t.Fatal(errRead)
	}
	settings := string(settingsBytes)
	if strings.Contains(settings, "credential_source") {
		t.Fatalf("expected credential_source removed from settings.json:\n%s", settings)
	}
	for _, want := range []string{
		`"provider": "gateway"`,
		`"theme": "dark"`,
		`"base_url": "http://127.0.0.1:8319"`,
		`"file": "skid.key"`,
	} {
		if !strings.Contains(settings, want) {
			t.Fatalf("settings.json missing %q:\n%s", want, settings)
		}
	}
	if bakBytes, errBak := os.ReadFile(filepath.Join(fxDir, "settings.json.bak-skid")); errBak != nil || string(bakBytes) != existing {
		t.Fatalf("backup mismatch: err=%v got=%q", errBak, string(bakBytes))
	}
}

func TestWindowsSetupRestartsAndVerifiesProxy(t *testing.T) {
	t.Setenv(URLsEnv, "https://skid.example.test")
	ps := serveScript(t, "/setup.ps1", nil)
	for _, want := range []string{
		"function Stop-StaleSkidAuthProxy",
		"function Wait-SkidAuthProxy",
		"Stop-StaleSkidAuthProxy $ScriptPath",
		"Wait-SkidAuthProxy $HealthPort",
		"Start-SkidAuthProxy $psArgs $oidcAuthScript 8318",
		"Start-SkidAuthProxy $psArgs $oidcAuthScript ([int]$fxPort)",
		"$retryDelays = @(1, 2, 5, 10)",
		"failed to listen on ${prefix} (attempt $attemptIdx/$maxBindAttempts)",
		"proxy fatal error (attempt $attemptIdx/$maxBindAttempts)",
		"DefaultConnectionLimit = 64",
		"CreateRunspacePool(1, 32)",
		"Local\\skid-oidc-token-",
		"AbandonedMutexException",
		"OIDC refresh token was rejected or revoked",
		"/v1/skid/auth/oidc/cli-key",
		"device_key",
		"function Show-AuthNotification",
		"function Show-WorkerAuthNotification",
		"function Test-AllowedProxyPath",
		"MaximumRedirection",
		"API key disabled|OIDC client disabled",
		"[System.Threading.Monitor]::Enter($State.LogLock)",
		"if ($oidcMode -and $proxyReady)",
		"Set-Property $p.options 'baseURL' 'http://127.0.0.1:8318/v1'",
		"$p.package -eq './plugins/skid-oidc'",
		"skid-oidc plugin disabled",
	} {
		if !strings.Contains(ps, want) {
			t.Fatalf("setup.ps1 missing %q", want)
		}
	}
	bash := serveScript(t, "/setup", nil)
	for _, want := range []string{
		"fcntl.flock(fd, fcntl.LOCK_EX)",
		"OIDC refresh token was rejected or revoked",
		"/v1/skid/auth/oidc/cli-key",
		"device_key",
		"def notify_reauth",
		"def _is_allowed_proxy_path",
		"_NoRedirectHandler",
		"OIDC client disabled",
	} {
		if !strings.Contains(bash, want) {
			t.Fatalf("setup.sh missing %q", want)
		}
	}
}

func firstLines(s string, n int) string {
	lines := strings.SplitN(s, "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}
