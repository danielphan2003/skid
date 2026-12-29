package setup

// The T3 Code step of both scripts: usage sources that point at skid switch
// from the management key to the client key, T3's Antigravity provider runs on
// skid, settings.json is backed up first, and a rerun after T3 has moved the
// key into its secret store changes nothing. Only fake keys are used.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
)

const t3Redacted = "\u2022\u2022\u2022\u2022\u2022\u2022"

// seedT3 is a T3 settings file with a skid usage source (on the dashboard's
// URL), a usage source for another hub, and an unrelated provider.
func seedT3(skidURL string) string {
	return `{
  "favorites": [{"provider": "codex", "model": "gpt-6"}],
  "usageLimitSources": {
    "skid": {"kind": "cliproxy", "label": "skid", "url": "` + skidURL + `/management.html", "managementKey": "` + t3Redacted + `", "enabled": true},
    "skid-quota": {"kind": "http", "label": "skid", "url": "` + skidURL + `/quota", "managementKey": "` + t3Redacted + `", "enabled": true},
    "other": {"kind": "cliproxy", "url": "https://other.example.com", "managementKey": "` + t3Redacted + `", "enabled": true}
  },
  "providerInstances": {"opencode": {"driver": "opencode", "enabled": true}}
}
`
}

func (m *machine) t3Settings() string {
	return filepath.Join(m.home, ".t3", "userdata", "settings.json")
}

func (m *machine) t3Secret(name string) string {
	return filepath.Join(m.home, ".t3", "userdata", "secrets", name+".bin")
}

func b64url(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func (m *machine) seedT3(t *testing.T) {
	t.Helper()
	write(t, m.t3Settings(), seedT3(m.server.URL))
	// The management key T3 holds in its secret store.
	write(t, m.t3Secret("usage-limit-source-"+b64url("skid")), "old-management-key")
	write(t, m.t3Secret("usage-limit-source-"+b64url("skid-quota")), "old-management-key")
}

// moveT3Secrets does what T3 does when it loads settings.json: inline secrets
// go to its secret store and the file keeps a redacted marker.
func (m *machine) moveT3Secrets(t *testing.T) {
	t.Helper()
	s := decodeJSON(t, read(t, m.t3Settings()))
	for id, v := range s["usageLimitSources"].(map[string]any) {
		src := v.(map[string]any)
		if key, _ := src["managementKey"].(string); key != t3Redacted {
			write(t, m.t3Secret("usage-limit-source-"+b64url(id)), key)
			src["managementKey"] = t3Redacted
		}
	}
	for id, v := range s["providerInstances"].(map[string]any) {
		inst := v.(map[string]any)
		config, _ := inst["config"].(map[string]any)
		if key, _ := config["apiKey"].(string); key != "" && key != t3Redacted {
			write(t, m.t3Secret("provider-config-"+b64url(id)+"-"+b64url(inst["driver"].(string))+"-"+b64url("apiKey")), key)
			config["apiKey"] = t3Redacted
		}
	}
	write(t, m.t3Settings(), mustJSON(t, s))
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

func (m *machine) t3Backups(t *testing.T) []string {
	t.Helper()
	matches, err := filepath.Glob(m.t3Settings() + ".bak-skid-*")
	if err != nil {
		t.Fatal(err)
	}
	return matches
}

// checkT3 checks settings.json after the first run on a seeded T3.
func (m *machine) checkT3(t *testing.T, r setupRunner, hubTakesKey bool) {
	t.Helper()
	got := decodeJSON(t, read(t, m.t3Settings()))
	want := decodeJSON(t, seedT3(m.server.URL))
	if hubTakesKey {
		delete(want["usageLimitSources"].(map[string]any), "skid")
		want["usageLimitSources"].(map[string]any)["skid-quota"].(map[string]any)["managementKey"] = psKey
	}
	want["providerInstances"].(map[string]any)["antigravity"] = map[string]any{
		"driver": "antigravity", "displayName": "Antigravity", "enabled": true,
		"config":      map[string]any{"authMethod": "gemini-api-key", "apiKey": psKey},
		"environment": []any{map[string]any{"name": "GOOGLE_GEMINI_BASE_URL", "value": m.server.URL, "sensitive": false}},
	}
	sameValue(t, "T3 settings.json", got, want)
	backups := m.t3Backups(t)
	if len(backups) != 1 {
		t.Fatalf("want one T3 settings backup, got %v", backups)
	}
	if b := read(t, backups[0]); b != seedT3(m.server.URL) {
		t.Errorf("%s is not settings.json as it was before the run", backups[0])
	}
	// The PowerShell script is for Windows, where the user profile is private.
	if r.name == "bash" {
		for _, p := range []string{m.t3Settings(), backups[0]} {
			if info, err := os.Stat(p); err != nil || info.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s is readable by others (%v): it holds the key until T3 moves it", p, err)
			}
		}
	}
}

// runBash is `curl -fsSL <skid>/setup | bash` in a fresh process.
func (m *machine) runBash(t *testing.T, key string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-c", "curl -fsSL "+m.server.URL+"/setup | bash")
	cmd.Env = m.env(key)
	out, err := cmd.CombinedOutput()
	for _, secret := range []string{psKey, psWrongKey, "old-management-key"} {
		if strings.Contains(string(out), secret) {
			t.Fatal("the script printed a key")
		}
	}
	return string(out), err
}

type setupRunner struct {
	name string
	run  func(t *testing.T, m *machine, key string) (string, error)
}

// eachRunner runs fn for the bash script and for each PowerShell.
func eachRunner(t *testing.T, fn func(t *testing.T, r setupRunner)) {
	t.Run("bash", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("the bash script is for Linux and macOS")
		}
		for _, tool := range []string{"bash", "curl", "python3"} {
			if _, err := exec.LookPath(tool); err != nil {
				t.Skipf("%s not installed", tool)
			}
		}
		fn(t, setupRunner{"bash", func(t *testing.T, m *machine, key string) (string, error) { return m.runBash(t, key) }})
	})
	eachShell(t, func(t *testing.T, sh shell) {
		fn(t, setupRunner{sh.name, func(t *testing.T, m *machine, key string) (string, error) { return m.run(t, sh, key) }})
	})
}

func TestSetupMovesT3ToTheClientKey(t *testing.T) {
	eachRunner(t, func(t *testing.T, r setupRunner) {
		m := newMachine(t, allTools...)
		m.seed(t) // so the CLI configs' own backups exist before the rerun
		m.seedT3(t)
		out, err := r.run(t, m, psKey)
		if err != nil {
			t.Fatalf("setup failed: %v\n%s", err, out)
		}
		m.checkT3(t, r, true)
		if !strings.Contains(out, "usage limits read skid with this key") {
			t.Errorf("setup did not report the T3 usage change:\n%s", out)
		}

		// T3 moves the key into its secret store; a rerun then changes nothing.
		m.moveT3Secrets(t)
		before := m.snapshot(t)
		if out, err = r.run(t, m, psKey); err != nil {
			t.Fatalf("rerun failed: %v\n%s", err, out)
		}
		sameValue(t, "files after a rerun", m.snapshot(t), before)
	})
}

func TestSetupLeavesT3UsageAloneUntilSkidTakesTheKey(t *testing.T) {
	eachRunner(t, func(t *testing.T, r setupRunner) {
		m := newMachine(t, allTools...)
		m.hubRefuses = true
		m.seedT3(t)
		out, err := r.run(t, m, psKey)
		if err != nil {
			t.Fatalf("setup failed: %v\n%s", err, out)
		}
		m.checkT3(t, r, false)
		if !strings.Contains(out, "usage limits unchanged") {
			t.Errorf("setup did not say why T3's usage limits were left alone:\n%s", out)
		}
	})
}

func TestSetupAddsASkidUsageSourceToT3(t *testing.T) {
	eachRunner(t, func(t *testing.T, r setupRunner) {
		m := newMachine(t, allTools...)
		write(t, m.t3Settings(), "{}\n")
		out, err := r.run(t, m, psKey)
		if err != nil {
			t.Fatalf("setup failed: %v\n%s", err, out)
		}
		got := decodeJSON(t, read(t, m.t3Settings()))
		sameValue(t, "T3 usage sources", got["usageLimitSources"], map[string]any{
			"skid-quota": map[string]any{"kind": "http", "label": "skid", "url": m.server.URL + "/quota", "managementKey": psKey, "enabled": true}})
	})
}

func TestSetupWithoutT3LeavesNoT3Files(t *testing.T) {
	eachRunner(t, func(t *testing.T, r setupRunner) {
		m := newMachine(t, allTools...)
		if out, err := r.run(t, m, psKey); err != nil {
			t.Fatalf("setup failed: %v\n%s", err, out)
		}
		if _, err := os.Stat(filepath.Join(m.home, ".t3")); !os.IsNotExist(err) {
			t.Errorf("setup created T3 files on a machine without T3 (%v)", err)
		}
	})
}

func TestSetupStopsOnAnUnparseableT3Settings(t *testing.T) {
	eachRunner(t, func(t *testing.T, r setupRunner) {
		m := newMachine(t, allTools...)
		m.seed(t)
		write(t, m.t3Settings(), "{not json")
		before := m.snapshot(t)
		out, err := r.run(t, m, psKey)
		if err == nil || !strings.Contains(out, "cannot parse") {
			t.Fatalf("want a parse failure, got %v:\n%s", err, out)
		}
		sameValue(t, "files after the failed run", m.snapshot(t), before)
	})
}

func TestSetupLabelsTheKeyWithTheMachine(t *testing.T) {
	kinds := map[string]bool{"": true, "server": true, "cloud": true, "linux": true, "desktop": true, "laptop": true, "mac-mini": true, "mac-studio": true}
	eachRunner(t, func(t *testing.T, r setupRunner) {
		m := newMachine(t, allTools...)
		out, err := r.run(t, m, psKey)
		if err != nil {
			t.Fatalf("setup failed: %v\n%s", err, out)
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if len(m.machines) != 1 {
			t.Fatalf("machine reports = %v", m.machines)
		}
		label, _ := m.machines[0]["label"].(string)
		kind, _ := m.machines[0]["kind"].(string)
		if label == "" || len(label) > 80 || !kinds[kind] {
			t.Fatalf("machine report = %v", m.machines[0])
		}
		if !strings.Contains(out, "Machine:     "+label) {
			t.Errorf("setup did not show the machine label:\n%s", out)
		}
	})
}

// An instance called antigravity that runs another driver is left alone.
func TestSetupNeverOverwritesAnotherDriversInstance(t *testing.T) {
	eachRunner(t, func(t *testing.T, r setupRunner) {
		m := newMachine(t, allTools...)
		write(t, m.t3Settings(), `{"providerInstances": {"antigravity": {"driver": "codex", "enabled": true}}}`+"\n")
		if out, err := r.run(t, m, psKey); err != nil {
			t.Fatalf("setup failed: %v\n%s", err, out)
		}
		instances := decodeJSON(t, read(t, m.t3Settings()))["providerInstances"].(map[string]any)
		sameValue(t, "the codex instance", instances["antigravity"], map[string]any{"driver": "codex", "enabled": true})
		if added, _ := instances["antigravity-skid"].(map[string]any); added == nil || added["driver"] != "antigravity" {
			t.Fatalf("no antigravity-skid instance: %v", instances)
		}
	})
}

// A wrong key written inline is corrected even when T3's secret store already
// holds the right one: T3 would move the inline value over it.
func TestSetupCorrectsAWrongInlineKey(t *testing.T) {
	eachRunner(t, func(t *testing.T, r setupRunner) {
		m := newMachine(t, allTools...)
		write(t, m.t3Settings(), `{"usageLimitSources": {"skid-quota": {"kind": "http", "label": "skid", "url": "`+m.server.URL+`/quota", "managementKey": "stale-inline-key", "enabled": true}}}`+"\n")
		write(t, m.t3Secret("usage-limit-source-"+b64url("skid-quota")), psKey)
		if out, err := r.run(t, m, psKey); err != nil {
			t.Fatalf("setup failed: %v\n%s", err, out)
		}
		got := decodeJSON(t, read(t, m.t3Settings()))["usageLimitSources"].(map[string]any)["skid-quota"].(map[string]any)
		if got["managementKey"] != psKey {
			t.Fatalf("managementKey = %v, want the client key", got["managementKey"])
		}
	})
}

// A rerun leaves T3's Antigravity switch as the user set it.
func TestSetupKeepsAntigravityTurnedOff(t *testing.T) {
	eachRunner(t, func(t *testing.T, r setupRunner) {
		m := newMachine(t, allTools...)
		write(t, m.t3Settings(), "{}\n")
		if out, err := r.run(t, m, psKey); err != nil {
			t.Fatalf("setup failed: %v\n%s", err, out)
		}
		m.moveT3Secrets(t)
		s := decodeJSON(t, read(t, m.t3Settings()))
		s["providerInstances"].(map[string]any)["antigravity"].(map[string]any)["enabled"] = false
		write(t, m.t3Settings(), mustJSON(t, s))
		if out, err := r.run(t, m, psKey); err != nil {
			t.Fatalf("rerun failed: %v\n%s", err, out)
		}
		got := decodeJSON(t, read(t, m.t3Settings()))["providerInstances"].(map[string]any)["antigravity"].(map[string]any)
		if got["enabled"] != false {
			t.Fatalf("the rerun turned Antigravity back on: %v", got)
		}
	})
}

func TestSetupPreservesT3AntigravityGatewayMode(t *testing.T) {
	eachRunner(t, func(t *testing.T, r setupRunner) {
		m := newMachine(t, allTools...)
		write(t, m.t3Settings(), mustJSON(t, map[string]any{
			"providerInstances": map[string]any{
				"antigravity": map[string]any{
					"driver":      "antigravity",
					"displayName": "Antigravity",
					"enabled":     false,
					"config":      map[string]any{"authMethod": "gateway", "gatewayUrl": m.server.URL, "apiKey": t3Redacted},
					"environment": []any{
						map[string]any{"name": "GOOGLE_GEMINI_BASE_URL", "value": m.server.URL, "sensitive": false},
						map[string]any{"name": "OTHER", "value": "1", "sensitive": false},
					},
				},
			},
		}))
		write(t, m.t3Secret("provider-config-"+b64url("antigravity")+"-"+b64url("antigravity")+"-"+b64url("apiKey")), psKey)
		if out, err := r.run(t, m, psKey); err != nil {
			t.Fatalf("setup failed: %v\n%s", err, out)
		}
		got := decodeJSON(t, read(t, m.t3Settings()))["providerInstances"].(map[string]any)["antigravity"].(map[string]any)
		want := map[string]any{
			"driver":      "antigravity",
			"displayName": "Antigravity",
			"enabled":     false,
			"config":      map[string]any{"authMethod": "gateway", "gatewayUrl": m.server.URL, "apiKey": t3Redacted},
			"environment": []any{map[string]any{"name": "OTHER", "value": "1", "sensitive": false}},
		}
		sameValue(t, "preserved gateway antigravity instance", got, want)
	})
}

func TestSetupClearsStaleGatewayURLForGeminiAPIKey(t *testing.T) {
	eachRunner(t, func(t *testing.T, r setupRunner) {
		m := newMachine(t, allTools...)
		write(t, m.t3Settings(), mustJSON(t, map[string]any{
			"providerInstances": map[string]any{
				"antigravity": map[string]any{
					"driver":      "antigravity",
					"displayName": "Antigravity",
					"enabled":     false,
					"config":      map[string]any{"authMethod": "gemini-api-key", "gatewayUrl": m.server.URL, "apiKey": t3Redacted},
					"environment": []any{
						map[string]any{"name": "GOOGLE_GEMINI_BASE_URL", "value": m.server.URL, "sensitive": false},
					},
				},
			},
		}))
		write(t, m.t3Secret("provider-config-"+b64url("antigravity")+"-"+b64url("antigravity")+"-"+b64url("apiKey")), psKey)
		if out, err := r.run(t, m, psKey); err != nil {
			t.Fatalf("setup failed: %v\n%s", err, out)
		}
		got := decodeJSON(t, read(t, m.t3Settings()))["providerInstances"].(map[string]any)["antigravity"].(map[string]any)
		want := map[string]any{
			"driver":      "antigravity",
			"displayName": "Antigravity",
			"enabled":     false,
			"config":      map[string]any{"authMethod": "gemini-api-key", "apiKey": t3Redacted},
			"environment": []any{map[string]any{"name": "GOOGLE_GEMINI_BASE_URL", "value": m.server.URL, "sensitive": false}},
		}
		sameValue(t, "cleaned gemini-api-key antigravity instance", got, want)
	})
}
