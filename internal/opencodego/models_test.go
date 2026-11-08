package opencodego

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// testdata/models.json holds five entries of Go's live catalog, recorded on
// 2026-11-06 from https://opencode.ai/inference/go/v1/models.
func recordedCatalog(t *testing.T) []byte {
	t.Helper()
	body, errRead := os.ReadFile("testdata/models.json")
	if errRead != nil {
		t.Fatal(errRead)
	}
	return body
}

func TestParseModelsRecordedCatalog(t *testing.T) {
	models, errParse := ParseModels(recordedCatalog(t))
	if errParse != nil {
		t.Fatal(errParse)
	}
	byName := make(map[string]Model, len(models))
	for _, model := range models {
		byName[model.Name] = model
	}
	if len(byName) != 5 {
		t.Fatalf("parsed %d models, want 5", len(byName))
	}
	kimi := byName["kimi-k3"]
	if kimi.DisplayName != "Kimi K3" || kimi.MaxContextLength != 1048576 || !slices.Equal(kimi.InputModalities, []string{"text", "image"}) || kimi.Free {
		t.Errorf("kimi-k3 = %+v", kimi)
	}
	if deepseek := byName["deepseek-v4-pro"]; !slices.Equal(deepseek.InputModalities, []string{"text"}) || deepseek.MaxContextLength != 1000000 || deepseek.MaxCompletionTokens != 384000 {
		t.Errorf("deepseek-v4-pro = %+v", deepseek)
	}
	if thinking := byName["deepseek-v4-pro"].Thinking; thinking == nil || !slices.Equal(thinking.Levels, []string{"high", "max"}) {
		t.Errorf("deepseek-v4-pro thinking = %+v, want Go's efforts high and max", thinking)
	}
	if !byName["beam-free"].Free {
		t.Error("beam-free is not marked free")
	}
	if _, ok := byName["qwen3.8-max"]; !ok {
		t.Error("a model served on the Messages API is missing; Go translates it for Chat Completions")
	}
}

func TestParseModelsWithoutEfforts(t *testing.T) {
	models, errParse := ParseModels([]byte(`{"data":[{"id":"mimo-v2.6-pro","type":"chat","capabilities":{"reasoning":{"supported":true}}}]}`))
	if errParse != nil {
		t.Fatal(errParse)
	}
	if models[0].Thinking != nil {
		t.Fatalf("a model without efforts got thinking %+v; the proxy's default should apply", models[0].Thinking)
	}
}

// A catalog that changes only a model's efforts is a change, so the model is
// registered again with its new levels.
func TestSameModelComparesEfforts(t *testing.T) {
	parse := func(efforts string) Model {
		models, errParse := ParseModels([]byte(`{"data":[{"id":"m","type":"chat","capabilities":{"reasoning":{"effort":` + efforts + `}}}]}`))
		if errParse != nil {
			t.Fatal(errParse)
		}
		return models[0]
	}
	if !sameModel(parse(`["low","high"]`), parse(`["low","high"]`)) {
		t.Fatal("equal efforts differ")
	}
	if sameModel(parse(`["low","high"]`), parse(`["low","high","max"]`)) || sameModel(parse(`["low"]`), parse(`[]`)) {
		t.Fatal("an efforts-only change is not a change")
	}
}

func TestParseModelsRejectsBadCatalogs(t *testing.T) {
	for name, body := range map[string]string{
		"not json":       `<html>`,
		"empty":          `{"data":[]}`,
		"no chat":        `{"data":[{"id":"img-1","type":"image"}]}`,
		"missing ids":    `{"data":[{"name":"x"}]}`,
		"wrong envelope": `[]`,
	} {
		if _, errParse := ParseModels([]byte(body)); errParse == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestModalities(t *testing.T) {
	got := Modalities([]string{"text", "image/png", "image/jpeg", "video/mp4", "application/pdf", "IMAGE"})
	if !slices.Equal(got, []string{"text", "image"}) {
		t.Fatalf("Modalities = %v", got)
	}
}

func TestCatalogRefresh(t *testing.T) {
	body := recordedCatalog(t)
	var fail atomic.Bool
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/inference/go/v1/models" {
			http.NotFound(w, r)
			return
		}
		if fail.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		_, _ = w.Write(body)
	}))
	defer server.Close()

	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	catalog := NewCatalog()
	catalog.now = func() time.Time { return now }
	url := ModelsURL(server.URL + "/inference/go/openai/v1")

	if !catalog.Due(url) {
		t.Fatal("an unfetched catalog is not due")
	}
	changed, errRefresh := catalog.Refresh(context.Background(), server.Client(), url)
	if errRefresh != nil || !changed {
		t.Fatalf("first refresh: changed=%v err=%v", changed, errRefresh)
	}
	if catalog.Due(url) || len(catalog.Models(url)) != 5 {
		t.Fatal("fetched catalog is due or incomplete")
	}
	if changed, _ = catalog.Refresh(context.Background(), server.Client(), url); changed {
		t.Fatal("an identical list reported a change")
	}
	fail.Store(true)
	if _, errRefresh = catalog.Refresh(context.Background(), server.Client(), url); errRefresh == nil {
		t.Fatal("a failed fetch reported no error")
	}
	if len(catalog.Models(url)) != 5 {
		t.Fatal("a failed fetch dropped the last good list")
	}
	now = now.Add(CatalogMaxAge)
	if !catalog.Due(url) {
		t.Fatal("an hour-old catalog is not due")
	}
	if !catalog.IsFree(url, "beam-free") || catalog.IsFree(url, "kimi-k3") || catalog.IsFree(url, "unknown") {
		t.Fatal("IsFree is wrong")
	}
}

func TestCatalogWithModels(t *testing.T) {
	catalog := NewCatalog()
	base := "https://opencode.ai/inference/go/openai/v1"
	models, _ := ParseModels(recordedCatalog(t))
	catalog.entries[ModelsURL(base)] = catalogEntry{models: models, fetchedAt: time.Now()}

	goEntry := &config.OpenAICompatibility{
		Name:    "opencode-go",
		BaseURL: base,
		Models: []config.OpenAICompatibilityModel{
			{Name: "kimi-k3", DisplayName: "Pinned Kimi"},
			{Name: "glm-5.3-flash", Alias: "flash"},
		},
	}
	merged := catalog.WithModels(goEntry)
	var names []string
	for _, model := range merged.Models {
		names = append(names, model.Name)
	}
	if !slices.Equal(names, []string{"kimi-k3", "glm-5.3-flash", "deepseek-v4-pro", "beam-free", "qwen3.8-max"}) {
		t.Fatalf("merged models = %v", names)
	}
	if merged.Models[0].DisplayName != "Pinned Kimi" || merged.Models[1].Alias != "flash" {
		t.Fatal("configured models lost their settings")
	}
	if len(goEntry.Models) != 2 {
		t.Fatal("the config entry itself was modified")
	}

	other := &config.OpenAICompatibility{Name: "openrouter", BaseURL: base}
	if catalog.WithModels(other) != other {
		t.Fatal("a non-Go entry changed")
	}
	unfetched := &config.OpenAICompatibility{Name: "opencode-go", BaseURL: "https://example.test/inference/go/openai/v1"}
	if catalog.WithModels(unfetched) != unfetched {
		t.Fatal("an entry without a fetched catalog changed")
	}
}
