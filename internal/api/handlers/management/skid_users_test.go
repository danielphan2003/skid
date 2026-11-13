package management

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestRemoveClientAPIKeyRewritesConfig(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	path := filepath.Join(t.TempDir(), "config.yaml")
	raw := "port: 8317\n# my keys\napi-keys:\n  - sk-friend-key-0123456789\n  - sk-daniel-key-0123456789\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(cfg, path, nil)
	if !h.HasClientAPIKey("sk-friend-key-0123456789") {
		t.Fatal("the config key is not found")
	}
	if err = h.RemoveClientAPIKey(context.Background(), "sk-friend-key-0123456789"); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(written), "sk-friend-key") || !strings.Contains(string(written), "sk-daniel-key-0123456789") {
		t.Fatalf("config.yaml after removal:\n%s", written)
	}
	if h.HasClientAPIKey("sk-friend-key-0123456789") {
		t.Fatal("the handler still lists the removed key")
	}
	// Removing a key that is not there changes nothing.
	if err = h.RemoveClientAPIKey(context.Background(), "sk-unknown"); err != nil {
		t.Fatal(err)
	}
}
