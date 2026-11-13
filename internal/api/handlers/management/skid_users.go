package management

// skid users (internal/skidusers, FORK.md): importing a client key into a
// user moves it out of config.yaml's api-keys, so deleting it from the user
// later revokes it. The store is written first; this runs after.

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// HasClientAPIKey reports whether key is one of config.yaml's api-keys.
func (h *Handler) HasClientAPIKey(key string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cfg != nil && slices.Contains(h.cfg.APIKeys, strings.TrimSpace(key))
}

// RemoveClientAPIKey removes key from config.yaml's api-keys, saves the file
// and reloads, without writing an HTTP response.
func (h *Handler) RemoveClientAPIKey(ctx context.Context, key string) error {
	key = strings.TrimSpace(key)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cfg == nil || !slices.Contains(h.cfg.APIKeys, key) {
		return nil
	}
	before := h.cfg.APIKeys
	h.cfg.APIKeys = slices.DeleteFunc(slices.Clone(before), func(k string) bool { return strings.TrimSpace(k) == key })
	if err := config.SaveConfigPreserveComments(h.configFilePath, h.cfg); err != nil {
		h.cfg.APIKeys = before
		return fmt.Errorf("save config: %w", err)
	}
	snapshot := h.reloadSnapshotConfigLocked()
	h.reloadConfigAfterManagementSaveAsync(ctx, snapshot)
	return nil
}
