package management

// skid: Antigravity sign-in runs Google's own agy CLI (`agy acp --login`).
// agy prints a Google link whose redirect lands on antigravity.google; the
// user pastes the code or that page's URL back through the usual OAuth
// callback route, and agy keeps the token in its own HOME. The auth record
// skid saves names the agy account and holds no token.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/agy"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// agyBackend sends Antigravity sign-in to agy and keeps api-call from lending
// a token. It is always on when skid runs; upstream's tests turn it off
// (agy_testmain_test.go) so they keep testing the code they were written for.
var agyBackend = true

var errAgyHoldsAntigravityLogin = errors.New("antigravity: agy holds the login; skid has no token to lend")

var agyFileNameUnsafe = regexp.MustCompile(`[^A-Za-z0-9@._-]`)

// AgyCredentialFileName names the auth record for an agy login.
func AgyCredentialFileName(email string) string {
	email = strings.TrimSpace(email)
	if email == "" {
		return "antigravity-agy.json"
	}
	return "antigravity-agy-" + agyFileNameUnsafe.ReplaceAllString(email, "_") + ".json"
}

// AgyAuthMetadata is the whole auth record for an agy login.
func AgyAuthMetadata(account, email string) map[string]any {
	meta := map[string]any{"type": "antigravity", executor.AgyAccountMetadataKey: account}
	if email != "" {
		meta["email"] = email
	}
	return meta
}

// RequestAgyLogin starts agy's sign-in and returns its Google link.
func (h *Handler) RequestAgyLogin(c *gin.Context) {
	ctx := PopulateAuthContext(context.Background(), c)
	sessionProxyURL := oauthSessionProxyURLFromContext(c)
	cfg := h.oauthConfigWithProxy(sessionProxyURL)
	m := agy.Configure(cfg.AuthDir)

	name := agy.NewAccountName()
	startCtx, cancel := context.WithTimeout(c.Request.Context(), 40*time.Second)
	defer cancel()
	login, err := m.StartLogin(startCtx, name)
	if err != nil {
		log.Errorf("antigravity: %v", err)
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to start agy sign-in"})
		return
	}
	// The session state is agy's own, so a pasted redirect URL finds it.
	state := login.State
	if ValidateOAuthState(state) != nil {
		if state, err = misc.GenerateRandomState(); err != nil {
			login.Cancel()
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate state parameter"})
			return
		}
	}
	RegisterOAuthSessionWithProxy(state, "antigravity", sessionProxyURL)
	respPayload := gin.H{"status": "ok", "url": login.URL, "state": state}
	bindOAuthSessionTarget(c, state, respPayload)

	go func() {
		waitFile := filepath.Join(cfg.AuthDir, fmt.Sprintf(".oauth-antigravity-%s.oauth", state))
		deadline := time.Now().Add(10 * time.Minute)
		for {
			if !IsOAuthSessionPending(state, "antigravity") {
				login.Cancel()
				return
			}
			if time.Now().After(deadline) {
				login.Cancel()
				SetOAuthSessionError(state, "Sign-in timed out")
				return
			}
			data, errRead := os.ReadFile(waitFile)
			if errRead != nil {
				time.Sleep(500 * time.Millisecond)
				continue
			}
			_ = os.Remove(waitFile)
			var payload map[string]string
			_ = json.Unmarshal(data, &payload)
			if errStr := strings.TrimSpace(payload["error"]); errStr != "" {
				login.Cancel()
				SetOAuthSessionError(state, "Authentication failed")
				return
			}
			code := strings.TrimSpace(payload["code"])
			if code == "" {
				login.Cancel()
				SetOAuthSessionError(state, "Authentication failed: code not found")
				return
			}
			if errSubmit := login.Submit(code); errSubmit != nil {
				login.Cancel()
				SetOAuthSessionError(state, "Failed to pass the code to agy")
				return
			}
			break
		}
		if errWait := login.Wait(ctx, m, 2*time.Minute); errWait != nil {
			log.Errorf("antigravity: %v", errWait)
			SetOAuthSessionError(state, "agy sign-in failed")
			return
		}
		email := m.Email(name)
		fileName := AgyCredentialFileName(email)
		label := email
		if label == "" {
			label = "antigravity"
		}
		record := &coreauth.Auth{
			ID:       fileName,
			Provider: "antigravity",
			FileName: fileName,
			Label:    label,
			Metadata: AgyAuthMetadata(name, email),
		}
		if savedPath, ok := h.commitAndCompleteBuiltinOAuthSession(ctx, state, "antigravity", sessionProxyURL, record, "Failed to save the login", false); ok {
			log.Infof("antigravity: agy account %s signed in as %s, saved %s", name, label, savedPath)
		}
	}()

	c.JSON(http.StatusOK, respPayload)
}
