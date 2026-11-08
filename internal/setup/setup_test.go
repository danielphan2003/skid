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

func firstLines(s string, n int) string {
	lines := strings.SplitN(s, "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}
