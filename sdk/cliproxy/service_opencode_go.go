package cliproxy

import (
	"context"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/opencodego"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
	log "github.com/sirupsen/logrus"
)

// openCodeGoCatalogCheckInterval is how often the service checks whether a Go
// entry's model catalog is missing or older than opencodego.CatalogMaxAge.
const openCodeGoCatalogCheckInterval = time.Minute

// openCodeGoCatalogTimeout bounds one catalog fetch.
const openCodeGoCatalogTimeout = 30 * time.Second

// registerOpenCodeGoExecutor binds the native Go executor to the Go entry's
// provider key in place of the generic OpenAI-compatible one. It goes through
// registerExecutor so an embedder's executor wrapper applies, and it reads the
// owned executor because the published one may be that wrapper.
func (s *Service) registerOpenCodeGoExecutor(providerKey string, cfg *config.Config, forceReplace bool) {
	if !forceReplace {
		if existing, ok := s.ownedExecutor(providerKey); ok {
			if goExecutor, isGo := existing.(*executor.OpenCodeGoExecutor); isGo && goExecutor.UsesConfig(cfg) {
				return
			}
		}
	}
	s.registerExecutor(executor.NewOpenCodeGoExecutor(providerKey, cfg))
}

// runOpenCodeGoCatalogRefresh keeps each Go entry's model catalog current and
// re-registers Go's models whenever it changes. It fetches as soon as an entry
// appears, then every opencodego.CatalogMaxAge; a failed fetch keeps the last
// list and is retried at the next check.
func (s *Service) runOpenCodeGoCatalogRefresh(ctx context.Context) {
	ticker := time.NewTicker(openCodeGoCatalogCheckInterval)
	defer ticker.Stop()
	for {
		s.refreshOpenCodeGoCatalogs(ctx, opencodego.DefaultCatalog)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Service) refreshOpenCodeGoCatalogs(ctx context.Context, catalog *opencodego.Catalog) {
	cfg := s.currentConfig()
	if cfg == nil || s.coreManager == nil {
		return
	}
	changed := false
	for i := range cfg.OpenAICompatibility {
		compat := &cfg.OpenAICompatibility[i]
		if compat.Disabled || !opencodego.IsEntry(compat) {
			continue
		}
		url := opencodego.ModelsURL(compat.BaseURL)
		if !catalog.Due(url) {
			continue
		}
		fetchCtx, cancel := context.WithTimeout(ctx, openCodeGoCatalogTimeout)
		updated, errRefresh := catalog.Refresh(fetchCtx, helps.NewProxyAwareHTTPClient(fetchCtx, cfg, nil, 0), url)
		cancel()
		if errRefresh != nil {
			log.Warnf("opencode go: %v", errRefresh)
			continue
		}
		changed = changed || updated
	}
	if !changed {
		return
	}
	for _, auth := range s.coreManager.List() {
		if auth != nil && !auth.Disabled && opencodego.IsProvider(auth.Provider) {
			s.refreshModelRegistrationForAuth(auth)
		}
	}
}
