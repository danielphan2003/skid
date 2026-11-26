package cliproxy

// skid: Antigravity models come from agy (internal/agy), not from Cloud Code's
// fetchAvailableModels. An auth record names its agy account; the models are
// whatever agy's last session/new reported for it.

import (
	"context"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/agy"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// agyBackend routes the antigravity provider through agy. It is always on
// when skid runs; upstream's tests turn it off (agy_testmain_test.go) so they
// keep testing the Cloud Code code they were written for.
var agyBackend = true

var agyModelProbes sync.Map // agy account -> struct{}

func (s *Service) agyManager() *agy.Manager {
	authDir := ""
	if cfg := s.currentConfig(); cfg != nil {
		authDir = cfg.AuthDir
	}
	return agy.Configure(authDir)
}

func (s *Service) closeAgy() {
	agy.CloseDefault()
}

// agyModelsForAuth returns the models agy offers a's account. Without a cached
// list it asks agy in the background and registers again when agy answers.
func (s *Service) agyModelsForAuth(ctx context.Context, a *coreauth.Auth) []*ModelInfo {
	name := executor.AgyAccount(a)
	if name == "" {
		log.Warnf("antigravity: %s predates skid's agy backend and serves no models; sign in again", a.ID)
		return nil
	}
	m := s.agyManager()
	if cached := m.CachedModels(name); len(cached) > 0 {
		return agyModelInfos(cached)
	}
	if _, running := agyModelProbes.LoadOrStore(name, struct{}{}); !running {
		authID := a.ID
		go func() {
			defer agyModelProbes.Delete(name)
			probeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			models, err := m.Models(probeCtx, name, 6*time.Hour)
			if err != nil || len(models) == 0 {
				log.Warnf("antigravity: agy account %s listed no models: %v", name, err)
				return
			}
			if s.coreManager == nil {
				return
			}
			if current, ok := s.coreManager.GetByID(authID); ok && current != nil {
				s.registerModelsForAuth(context.Background(), current)
			}
		}()
	}
	return nil
}

// agyModelInfos turns agy's models into registry entries, reusing the
// embedded catalog's metadata for IDs it knows.
func agyModelInfos(models []agy.Model) []*ModelInfo {
	known := make(map[string]*ModelInfo)
	for _, info := range registry.GetAntigravityModels() {
		if info != nil {
			known[info.ID] = info
		}
	}
	now := time.Now().Unix()
	out := make([]*ModelInfo, 0, len(models))
	for _, m := range models {
		if info, ok := known[m.ID]; ok {
			out = append(out, info)
			continue
		}
		name := m.Name
		if name == "" {
			name = m.ID
		}
		out = append(out, &ModelInfo{
			ID:          m.ID,
			Object:      "model",
			Created:     now,
			OwnedBy:     "antigravity",
			Type:        "antigravity",
			DisplayName: name,
			Name:        m.ID,
		})
	}
	return out
}
