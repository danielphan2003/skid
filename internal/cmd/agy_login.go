package cmd

// skid: `--antigravity-login` runs Google's agy CLI sign-in on this terminal
// and saves an auth record that names the agy account (internal/agy).

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/agy"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/api/handlers/management"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	log "github.com/sirupsen/logrus"
)

// doAgyLogin signs in a new agy account. It always handles the login, so the
// Cloud Code flow after it in DoAntigravityLogin never runs.
func doAgyLogin(cfg *config.Config) bool {
	if cfg == nil || cfg.AuthDir == "" {
		log.Error("Antigravity sign-in needs auth-dir in the config")
		return true
	}
	m := agy.Configure(cfg.AuthDir)
	name := agy.NewAccountName()
	fmt.Printf("Signing in to Antigravity with agy (account %s)...\n", name)
	if err := m.LoginInteractive(name); err != nil {
		log.Errorf("Antigravity sign-in failed: %v", err)
		return true
	}
	email := m.Email(name)
	data, err := json.MarshalIndent(management.AgyAuthMetadata(name, email), "", "  ")
	if err != nil {
		log.Errorf("Antigravity sign-in: %v", err)
		return true
	}
	path := filepath.Join(cfg.AuthDir, management.AgyCredentialFileName(email))
	if err = os.MkdirAll(cfg.AuthDir, 0o700); err == nil {
		err = os.WriteFile(path, data, 0o600)
	}
	if err != nil {
		log.Errorf("Antigravity sign-in: save %s: %v", path, err)
		return true
	}
	fmt.Printf("Signed in as %s; saved %s\n", email, path)
	return true
}
