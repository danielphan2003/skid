package cliproxy

import (
	"context"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/agy"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/pluginhost"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// skid: Antigravity must only ever run through agy. These fail if an upstream
// merge brings back the Cloud Code executor.
func TestAntigravityRunsThroughAgyOnly(t *testing.T) {
	useAgyBackend(t)
	service := &Service{
		cfg:         &config.Config{AuthDir: t.TempDir()},
		coreManager: coreauth.NewManager(nil, nil, nil),
		pluginHost:  pluginhost.New(),
	}
	service.ensureWebsocketGateway()
	service.registerAvailableExecutors(nil, executorRegistrationOptions{includeBaseline: true})
	resolved, ok := service.coreManager.Executor("antigravity")
	if !ok {
		t.Fatal("no antigravity executor")
	}
	if _, isAgy := resolved.(*executor.AgyExecutor); !isAgy {
		t.Fatalf("antigravity executor = %T, want *executor.AgyExecutor", resolved)
	}
	// The conductor may still schedule refreshes; agy's Refresh changes nothing
	// and sends nothing (agy refreshes its own login).
	auth := &coreauth.Auth{ID: "a", Provider: "antigravity", Metadata: map[string]any{executor.AgyAccountMetadataKey: "x"}}
	refreshed, err := resolved.Refresh(context.Background(), auth)
	if err != nil || refreshed != auth {
		t.Fatalf("Refresh must be a no-op, got %v, %v", refreshed, err)
	}
}

func TestAgyModelInfosKeepCatalogMetadata(t *testing.T) {
	infos := agyModelInfos([]agy.Model{{ID: "gemini-4-neon-xhigh", Name: "Neon"}, {ID: "gemini-9-new-high", Name: "New"}})
	if len(infos) != 2 || infos[0].ID != "gemini-4-neon-xhigh" || infos[1].ID != "gemini-9-new-high" {
		t.Fatalf("unexpected infos %+v", infos)
	}
	if infos[1].OwnedBy != "antigravity" || infos[1].Type != "antigravity" || infos[1].DisplayName != "New" {
		t.Fatalf("a model the catalog lacks must still be an antigravity model: %+v", infos[1])
	}
}
