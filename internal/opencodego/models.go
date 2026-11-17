package opencodego

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

// CatalogMaxAge is how long a fetched model list is used before it is fetched again.
const CatalogMaxAge = time.Hour

// maxCatalogBytes bounds the catalog response; Go's is about 35 KB.
const maxCatalogBytes = 4 << 20

// catalogModel is the part of one /v1/models entry the proxy uses.
type catalogModel struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Modalities struct {
		Input  []string `json:"input"`
		Output []string `json:"output"`
	} `json:"modalities"`
	Capabilities struct {
		Reasoning struct {
			Effort []string `json:"effort"`
		} `json:"reasoning"`
	} `json:"capabilities"`
	Limit struct {
		Context int `json:"context"`
		Output  int `json:"output"`
	} `json:"limit"`
	Cost struct {
		Text struct {
			Input struct {
				Price *float64 `json:"price"`
			} `json:"input"`
			Output struct {
				Price *float64 `json:"price"`
			} `json:"output"`
		} `json:"text"`
	} `json:"cost"`
}

// Model is one model of Go's catalog.
type Model struct {
	config.OpenAICompatibilityModel
	// Free marks a model Go keeps serving after the usage limits are reached.
	Free bool
}

// ParseModels reads a /v1/models response. Entries without an ID and models
// that are not chat models are skipped.
func ParseModels(body []byte) ([]Model, error) {
	var list struct {
		Data []catalogModel `json:"data"`
	}
	if errUnmarshal := json.Unmarshal(body, &list); errUnmarshal != nil {
		return nil, fmt.Errorf("opencode go: parse model catalog: %w", errUnmarshal)
	}
	models := make([]Model, 0, len(list.Data))
	seen := make(map[string]struct{}, len(list.Data))
	for _, entry := range list.Data {
		id := strings.TrimSpace(entry.ID)
		if id == "" || (entry.Type != "" && entry.Type != "chat") {
			continue
		}
		if _, dup := seen[strings.ToLower(id)]; dup {
			continue
		}
		seen[strings.ToLower(id)] = struct{}{}
		input := Modalities(entry.Modalities.Input)
		output := Modalities(entry.Modalities.Output)
		inputPrice, outputPrice := entry.Cost.Text.Input.Price, entry.Cost.Text.Output.Price
		// Go's efforts become the model's levels, so the proxy accepts and lists
		// exactly those. Without them the proxy's generic default applies.
		var thinking *registry.ThinkingSupport
		if len(entry.Capabilities.Reasoning.Effort) > 0 {
			thinking = &registry.ThinkingSupport{Levels: slices.Clone(entry.Capabilities.Reasoning.Effort)}
		}
		models = append(models, Model{
			OpenAICompatibilityModel: config.OpenAICompatibilityModel{
				Name:                id,
				DisplayName:         strings.TrimSpace(entry.Name),
				MaxContextLength:    max(entry.Limit.Context, 0),
				MaxCompletionTokens: max(entry.Limit.Output, 0),
				InputModalities:     input,
				OutputModalities:    output,
				Thinking:            thinking,
			},
			Free: inputPrice != nil && outputPrice != nil && *inputPrice == 0 && *outputPrice == 0,
		})
	}
	if len(models) == 0 {
		return nil, fmt.Errorf("opencode go: model catalog lists no chat models")
	}
	return models, nil
}

// Modalities maps Go's MIME-style modalities onto the proxy's text and image.
func Modalities(raw []string) []string {
	var out []string
	add := func(modality string) {
		if !slices.Contains(out, modality) {
			out = append(out, modality)
		}
	}
	for _, item := range raw {
		item = strings.ToLower(strings.TrimSpace(item))
		switch {
		case item == "text":
			add("text")
		case item == "image" || strings.HasPrefix(item, "image/"):
			add("image")
		}
	}
	return out
}

type catalogEntry struct {
	models    []Model
	fetchedAt time.Time
}

// Catalog keeps the last good model list per catalog URL.
type Catalog struct {
	mu      sync.RWMutex
	entries map[string]catalogEntry
	now     func() time.Time
}

// DefaultCatalog is the catalog the proxy registers Go's models from.
var DefaultCatalog = NewCatalog()

// NewCatalog returns an empty catalog.
func NewCatalog() *Catalog {
	return &Catalog{entries: make(map[string]catalogEntry), now: time.Now}
}

// Due reports whether the list for url is missing or older than CatalogMaxAge.
func (c *Catalog) Due(url string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.entries[url]
	return !ok || c.now().Sub(entry.fetchedAt) >= CatalogMaxAge
}

// Refresh fetches the list at url. It reports whether the list changed; a
// failed fetch keeps the previous list.
func (c *Catalog) Refresh(ctx context.Context, client *http.Client, url string) (bool, error) {
	if url == "" {
		return false, fmt.Errorf("opencode go: no model catalog URL")
	}
	if client == nil {
		client = http.DefaultClient
	}
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if errReq != nil {
		return false, errReq
	}
	req.Header.Set("Accept", "application/json")
	resp, errDo := client.Do(req)
	if errDo != nil {
		return false, fmt.Errorf("opencode go: fetch model catalog: %w", errDo)
	}
	defer func() { _ = resp.Body.Close() }()
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, maxCatalogBytes))
	if errRead != nil {
		return false, fmt.Errorf("opencode go: read model catalog: %w", errRead)
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("opencode go: model catalog returned status %d", resp.StatusCode)
	}
	models, errParse := ParseModels(body)
	if errParse != nil {
		return false, errParse
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	previous, existed := c.entries[url]
	c.entries[url] = catalogEntry{models: models, fetchedAt: c.now()}
	return !existed || !slices.EqualFunc(previous.models, models, sameModel), nil
}

func sameModel(a, b Model) bool {
	return a.Name == b.Name && a.DisplayName == b.DisplayName && a.MaxContextLength == b.MaxContextLength &&
		a.MaxCompletionTokens == b.MaxCompletionTokens &&
		a.Free == b.Free && slices.Equal(a.InputModalities, b.InputModalities) && slices.Equal(a.OutputModalities, b.OutputModalities) &&
		slices.Equal(levels(a), levels(b))
}

func levels(model Model) []string {
	if model.Thinking == nil {
		return nil
	}
	return model.Thinking.Levels
}

// Models returns the last good list for url, or nil before the first fetch.
func (c *Catalog) Models(url string) []Model {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return slices.Clone(c.entries[url].models)
}

// IsFree reports whether the catalog at url marks model as free.
func (c *Catalog) IsFree(url, model string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, entry := range c.entries[url].models {
		if strings.EqualFold(entry.Name, model) {
			return entry.Free
		}
	}
	return false
}

// WithModels returns the entry with Go's catalog added to its models. Models
// the entry configures itself keep their settings; the catalog only adds the
// ones it lacks. Other entries, and Go's before its catalog is fetched, are
// returned unchanged.
func (c *Catalog) WithModels(compat *config.OpenAICompatibility) *config.OpenAICompatibility {
	if !IsEntry(compat) {
		return compat
	}
	catalog := c.Models(ModelsURL(compat.BaseURL))
	if len(catalog) == 0 {
		return compat
	}
	taken := make(map[string]struct{}, len(compat.Models))
	for _, model := range compat.Models {
		for _, id := range []string{model.Name, model.Alias} {
			if id = strings.ToLower(strings.TrimSpace(id)); id != "" {
				taken[id] = struct{}{}
			}
		}
	}
	merged := *compat
	merged.Models = slices.Clone(compat.Models)
	for _, model := range catalog {
		if _, ok := taken[strings.ToLower(model.Name)]; ok {
			continue
		}
		merged.Models = append(merged.Models, model.OpenAICompatibilityModel)
	}
	return &merged
}
