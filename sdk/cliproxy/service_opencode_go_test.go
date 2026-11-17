package cliproxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/MoeForge/moego/ojson"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/opencodego"
	internalregistry "github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	runtimeexecutor "github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

func openCodeGoTestConfig(baseURL string) *config.Config {
	return &config.Config{OpenAICompatibility: []internalconfig.OpenAICompatibility{
		{Name: "opencode-go", Prefix: "opencode-go", BaseURL: baseURL, APIKeyEntries: []internalconfig.OpenAICompatibilityAPIKey{{APIKey: "go-key"}}},
		{Name: "openrouter", BaseURL: "https://openrouter.test/api/v1", APIKeyEntries: []internalconfig.OpenAICompatibilityAPIKey{{APIKey: "or-key"}},
			Models: []internalconfig.OpenAICompatibilityModel{{Name: "kimi-k3"}}},
	}}
}

func openCodeGoTestAuth(id, compatName, baseURL string, index string) *coreauth.Auth {
	providerKey := "openai-compatible-" + compatName
	return &coreauth.Auth{ID: id, Provider: providerKey, Status: coreauth.StatusActive, Prefix: compatName, Attributes: map[string]string{
		"base_url":                    baseURL,
		"api_key":                     "key-" + id,
		"compat_name":                 compatName,
		"provider_key":                providerKey,
		coreauth.AttributeConfigIndex: index,
		coreauth.AttributeSource:      "config:" + compatName + "[test]",
	}}
}

func TestOpenCodeGoEntryGetsNativeExecutor(t *testing.T) {
	cfg := openCodeGoTestConfig("https://opencode.ai/inference/go/openai/v1")
	service := &Service{cfg: cfg, coreManager: coreauth.NewManager(nil, nil, nil)}
	goAuth := openCodeGoTestAuth("go-1", "opencode-go", cfg.OpenAICompatibility[0].BaseURL, "0")
	orAuth := openCodeGoTestAuth("or-1", "openrouter", cfg.OpenAICompatibility[1].BaseURL, "1")
	service.registerExecutorForAuth(goAuth, false)
	service.registerExecutorForAuth(orAuth, false)

	goExecutor, ok := service.coreManager.Executor(opencodego.ProviderKey)
	if !ok || !runtimeexecutor.IsOpenCodeGoExecutor(goExecutor) {
		t.Fatalf("Go executor = %T, want the native one", goExecutor)
	}
	if other, _ := service.coreManager.Executor("openai-compatible-openrouter"); runtimeexecutor.IsOpenCodeGoExecutor(other) {
		t.Fatal("another compatible provider got the Go executor")
	}

	// Rebinding for the same config keeps the executor; a new config replaces it.
	service.registerExecutorForAuth(goAuth, false)
	if again, _ := service.coreManager.Executor(opencodego.ProviderKey); again != goExecutor {
		t.Fatal("rebinding for the same config replaced the executor")
	}
	service.cfg = openCodeGoTestConfig(cfg.OpenAICompatibility[0].BaseURL)
	service.registerExecutorForAuth(goAuth, false)
	if replaced, _ := service.coreManager.Executor(opencodego.ProviderKey); replaced == goExecutor {
		t.Fatal("a new config kept the old executor")
	}

	service.unregisterOpenAICompatExecutor(opencodego.ProviderKey)
	if _, ok = service.coreManager.Executor(opencodego.ProviderKey); ok {
		t.Fatal("removing the entry left its executor bound")
	}
}

// openCodeGoTestWrapper stands in for an embedder's executor wrapper.
type openCodeGoTestWrapper struct{ coreauth.ProviderExecutor }

// An embedder's executor wrapper applies to the Go executor too, rebinding for
// the same config keeps it, and removing the entry unbinds the wrapped one.
func TestOpenCodeGoExecutorHonorsExecutorWrapper(t *testing.T) {
	cfg := openCodeGoTestConfig("https://opencode.ai/inference/go/openai/v1")
	service := &Service{cfg: cfg, coreManager: coreauth.NewManager(nil, nil, nil)}
	wraps := 0
	service.executorWrapper = func(provider string, exec coreauth.ProviderExecutor) coreauth.ProviderExecutor {
		wraps++
		return openCodeGoTestWrapper{exec}
	}
	goAuth := openCodeGoTestAuth("go-1", "opencode-go", cfg.OpenAICompatibility[0].BaseURL, "0")
	service.registerExecutorForAuth(goAuth, false)

	published, ok := service.coreManager.Executor(opencodego.ProviderKey)
	wrapper, isWrapper := published.(openCodeGoTestWrapper)
	if !ok || !isWrapper || !runtimeexecutor.IsOpenCodeGoExecutor(wrapper.ProviderExecutor) {
		t.Fatalf("Go executor = %T, want the wrapped native one", published)
	}

	service.registerExecutorForAuth(goAuth, false)
	if again, _ := service.coreManager.Executor(opencodego.ProviderKey); again != published || wraps != 1 {
		t.Fatalf("rebinding for the same config replaced the wrapped executor (wraps = %d)", wraps)
	}

	service.unregisterOpenAICompatExecutor(opencodego.ProviderKey)
	if _, ok = service.coreManager.Executor(opencodego.ProviderKey); ok {
		t.Fatal("removing the entry left the wrapped executor bound")
	}
	if _, ok = service.ownedExecutor(opencodego.ProviderKey); ok {
		t.Fatal("removing the entry left the owned executor tracked")
	}
}

// Go's models come from its catalog once fetched, and a catalog change
// re-registers them. Other entries keep their configured models.
func TestOpenCodeGoModelsComeFromCatalog(t *testing.T) {
	catalogBody, errRead := os.ReadFile("../../internal/opencodego/testdata/models.json")
	if errRead != nil {
		t.Fatal(errRead)
	}
	var fetches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/inference/go/v1/models" {
			http.NotFound(w, r)
			return
		}
		fetches.Add(1)
		_, _ = w.Write(catalogBody)
	}))
	defer server.Close()
	baseURL := server.URL + "/inference/go/openai/v1"
	cfg := openCodeGoTestConfig(baseURL)
	manager := coreauth.NewManager(nil, nil, nil)
	service := &Service{cfg: cfg, coreManager: manager}
	goAuth := openCodeGoTestAuth("go-catalog-1", "opencode-go", baseURL, "0")
	orAuth := openCodeGoTestAuth("or-catalog-1", "openrouter", cfg.OpenAICompatibility[1].BaseURL, "1")
	registry := internalregistry.GetGlobalRegistry()
	for _, auth := range []*coreauth.Auth{goAuth, orAuth} {
		if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
			t.Fatal(errRegister)
		}
		t.Cleanup(func() { registry.UnregisterClient(auth.ID) })
		service.registerModelsForAuth(context.Background(), auth)
	}
	if models := registry.GetModelsForClient(goAuth.ID); len(models) != 0 {
		t.Fatalf("Go registered %d models before its catalog was fetched", len(models))
	}

	service.refreshOpenCodeGoCatalogs(context.Background(), opencodego.DefaultCatalog)
	if fetches.Load() != 1 {
		t.Fatalf("catalog fetched %d times, want 1", fetches.Load())
	}
	for _, model := range []string{"opencode-go/kimi-k3", "opencode-go/glm-5.3-flash", "opencode-go/beam-free", "opencode-go/qwen3.8-max"} {
		if !registry.ClientSupportsModel(goAuth.ID, model) {
			t.Errorf("Go does not serve %s; registered %d models", model, len(registry.GetModelsForClient(goAuth.ID)))
		}
	}
	// Go's reasoning efforts are the levels the proxy lists and accepts, so an
	// effort beyond the generic low/medium/high reaches Go unchanged.
	var beam *internalregistry.ModelInfo
	for _, model := range registry.GetModelsForClient(goAuth.ID) {
		if model.ID == "opencode-go/beam-free" {
			beam = model
		}
	}
	if beam == nil || !beam.ExplicitThinking || beam.Thinking == nil || !slices.Equal(beam.Thinking.Levels, []string{"low", "medium", "high", "xhigh", "max"}) {
		t.Fatalf("beam-free = %+v", beam)
	}
	body := []byte(`{"model":"beam-free","reasoning_effort":"xhigh"}`)
	out, errApply := thinking.ApplyThinkingWithModelInfo(body, body, "beam-free", "openai", "openai", opencodego.ProviderKey, beam)
	if errApply != nil || ojson.GetBytes(out, "reasoning_effort").String() != "xhigh" {
		t.Fatalf("xhigh on beam-free gave %s (%v)", out, errApply)
	}
	if !registry.ClientSupportsModel(orAuth.ID, "kimi-k3") || registry.ClientSupportsModel(orAuth.ID, "glm-5.3-flash") || registry.ClientSupportsModel(orAuth.ID, "openrouter/glm-5.3-flash") {
		t.Fatal("another compatible provider's models changed with Go's catalog")
	}

	// A fresh catalog is not fetched again.
	service.refreshOpenCodeGoCatalogs(context.Background(), opencodego.DefaultCatalog)
	if fetches.Load() != 1 {
		t.Fatalf("a fresh catalog was fetched again (%d fetches)", fetches.Load())
	}
}
