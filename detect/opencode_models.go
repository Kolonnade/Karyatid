package detect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kolonnade/Karyatid/cli"
)

// ModelInfo describes one model a runtime reports: OpenCode's
// OpenRouter models, read from `opencode models openrouter --verbose`.
type ModelInfo struct {
	// ID is what the runtime's --model takes: openrouter/<author>/<slug>.
	ID   string `json:"id"`
	Name string `json:"name,omitempty"` // for people
	// Context and Output are the model's token limits.
	Context int64 `json:"context,omitempty"`
	Output  int64 `json:"output,omitempty"`
	// Cost is in US dollars per million tokens; nil when unknown.
	Cost *ModelCost `json:"cost,omitempty"`
	// Reasoning says that the model can reason.
	Reasoning bool `json:"reasoning,omitempty"`
	// Released is the release date (YYYY-MM-DD) when known.
	Released string `json:"released,omitempty"`
}

// ModelCost is a model's price in US dollars per million tokens.
type ModelCost struct {
	Input  float64 `json:"input"`
	Output float64 `json:"output"`
}

// maxModelInfo caps the models reported, so that a report stays small enough to
// send around.
const maxModelInfo = 1000

// OpenCodeModelsFile is the file name of the last good OpenCode model list, in
// Detector.CacheDir.
const OpenCodeModelsFile = "opencode-models.json"

// verboseModel is the part of `opencode models --verbose` that is used.
type verboseModel struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Cost   *struct {
		Input  float64 `json:"input"`
		Output float64 `json:"output"`
	} `json:"cost"`
	Limit struct {
		Context int64 `json:"context"`
		Output  int64 `json:"output"`
	} `json:"limit"`
	Capabilities struct {
		Reasoning bool `json:"reasoning"`
		Toolcall  bool `json:"toolcall"`
	} `json:"capabilities"`
	ReleaseDate string `json:"release_date"`
}

// ParseOpenCodeVerbose reads `opencode models <provider> --verbose`: for
// each model a line with its ID (openrouter/~anthropic/claude-fable-latest)
// followed by a JSON object. It keeps the models agents can use: active
// (or with no status) and able to call tools. A block that doesn't parse
// is skipped; lines that are neither an ID nor its JSON (log lines) are
// ignored.
func ParseOpenCodeVerbose(out []byte) []ModelInfo {
	models := []ModelInfo{}
	seen := map[string]bool{}
	rest := out
	for len(rest) > 0 {
		line, after, _ := bytes.Cut(rest, []byte("\n"))
		rest = after
		id := strings.TrimSpace(string(line))
		if !modelIDLine(id) {
			continue
		}
		body := bytes.TrimLeft(rest, " \t\r\n")
		if len(body) == 0 || body[0] != '{' {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		var m verboseModel
		if err := dec.Decode(&m); err != nil {
			// Resynchronise on the next ID line.
			continue
		}
		rest = body[dec.InputOffset():]
		if seen[id] || (m.Status != "" && m.Status != "active") || !m.Capabilities.Toolcall {
			continue
		}
		seen[id] = true
		mi := ModelInfo{ID: id, Name: clip(strings.TrimSpace(m.Name), 120), Context: m.Limit.Context, Output: m.Limit.Output,
			Reasoning: m.Capabilities.Reasoning, Released: clip(strings.TrimSpace(m.ReleaseDate), 10)}
		if m.Cost != nil {
			mi.Cost = &ModelCost{Input: m.Cost.Input, Output: m.Cost.Output}
		}
		models = append(models, mi)
		if len(models) == maxModelInfo {
			break
		}
	}
	return models
}

// modelIDLine reports whether l is a provider/model ID on a line of its own.
func modelIDLine(l string) bool {
	return l != "" && len(l) <= 200 && !strings.ContainsAny(l, " \t{}\"") && strings.Contains(l, "/") && !strings.HasPrefix(l, "/")
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// OpenCodeCache is the last good OpenCode model list, kept on disk.
type OpenCodeCache struct {
	SavedAt   time.Time   `json:"saved_at"`
	Models    []string    `json:"models"`
	ModelInfo []ModelInfo `json:"model_info"`
}

// detectOpenCode lists OpenCode's models: every provider's from
// `opencode models`, and for OpenRouter only the active, tool-calling ones
// from `opencode models openrouter --verbose`, with their details. When a
// listing fails it reports the last good list from CacheDir,
// marked stale. OpenCode 2 has no --verbose: the details come from its
// catalog file. Its `models` gets --standalone, or it would start the
// background service.
func (d *Detector) detectOpenCode(ctx context.Context, bin string, info *RuntimeInfo) {
	args := []string{"models"}
	v2 := !strings.HasPrefix(info.Version, "1.")
	if v2 {
		args = append(args, "--standalone")
	}
	plainOut, err := d.output(ctx, 60*time.Second, bin, args...)
	if err != nil {
		d.openCodeFallback(info, "opencode models: "+err.Error())
		return
	}
	all := ParseOpenCodeModels(plainOut)
	models := []string{}
	hasOpenRouter := false
	for _, m := range all {
		if strings.HasPrefix(m, "openrouter/") {
			hasOpenRouter = true
			continue
		}
		models = append(models, m)
	}
	var detail []ModelInfo
	switch {
	case hasOpenRouter && v2:
		detail = d.openCodeCatalog("openrouter", all)
		if len(detail) == 0 {
			models = all // no catalog: the list without details
		}
		for _, m := range detail {
			models = append(models, m.ID)
		}
	case hasOpenRouter:
		out, err := d.output(ctx, 60*time.Second, bin, "models", "openrouter", "--verbose")
		if err == nil {
			detail = ParseOpenCodeVerbose(out)
		}
		if err != nil || len(detail) == 0 {
			msg := "opencode models openrouter --verbose: no models"
			if err != nil {
				msg = "opencode models openrouter --verbose: " + err.Error()
			}
			d.openCodeFallback(info, msg)
			return
		}
		for _, m := range detail {
			models = append(models, m.ID)
		}
	}
	info.Models, info.ModelInfo = models, detail
	d.saveOpenCodeCache(OpenCodeCache{SavedAt: time.Now().UTC(), Models: models, ModelInfo: detail})
}

// openCodeCatalog describes the provider's models among listed, from the
// catalog (models.dev's) OpenCode keeps in its cache folder: those that
// agents can use, as ParseOpenCodeVerbose.
func (d *Detector) openCodeCatalog(provider string, listed []string) []ModelInfo {
	dir := ""
	for _, kv := range d.Env {
		if v, ok := strings.CutPrefix(kv, "XDG_CACHE_HOME="); ok {
			dir = v
		}
	}
	if d.Env == nil {
		dir = os.Getenv("XDG_CACHE_HOME")
	}
	if dir == "" {
		dir = filepath.Join(d.home(), ".cache")
	}
	b, err := os.ReadFile(filepath.Join(dir, "opencode", "models.json"))
	if err != nil {
		d.logf("opencode models: the catalog: %v", err)
		return nil
	}
	var cat map[string]struct {
		Models map[string]struct {
			verboseModel
			Reasoning bool `json:"reasoning"`
			ToolCall  bool `json:"tool_call"`
		} `json:"models"`
	}
	if err := json.Unmarshal(b, &cat); err != nil {
		d.logf("opencode models: the catalog: %v", err)
		return nil
	}
	var out []ModelInfo
	for _, id := range listed {
		name, ok := strings.CutPrefix(id, provider+"/")
		m, known := cat[provider].Models[name]
		if !ok || !known || !m.ToolCall || (m.Status != "" && m.Status != "active") {
			continue
		}
		mi := ModelInfo{ID: id, Name: clip(strings.TrimSpace(m.Name), 120), Context: m.Limit.Context, Output: m.Limit.Output,
			Reasoning: m.Reasoning, Released: clip(strings.TrimSpace(m.ReleaseDate), 10)}
		if m.Cost != nil {
			mi.Cost = &ModelCost{Input: m.Cost.Input, Output: m.Cost.Output}
		}
		if out = append(out, mi); len(out) == maxModelInfo {
			break
		}
	}
	return out
}

// openCodeFallback reports the cached list, marked stale, when there is one.
func (d *Detector) openCodeFallback(info *RuntimeInfo, why string) {
	c, err := LoadOpenCodeCache(d.CacheDir)
	if err != nil || len(c.Models) == 0 {
		d.logf("opencode models: %s", why)
		return
	}
	d.logf("opencode models: %s; reporting the list saved %s", why, c.SavedAt.Local().Format(time.DateTime))
	info.Models, info.ModelInfo, info.ModelsStale = c.Models, c.ModelInfo, true
}

// LoadOpenCodeCache reads the last good OpenCode list from dir.
func LoadOpenCodeCache(dir string) (OpenCodeCache, error) {
	var c OpenCodeCache
	if dir == "" {
		return c, errors.New("no cache folder")
	}
	b, err := os.ReadFile(filepath.Join(dir, OpenCodeModelsFile))
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(b, &c)
	return c, err
}

func (d *Detector) saveOpenCodeCache(c OpenCodeCache) {
	if d.CacheDir == "" {
		return
	}
	p := filepath.Join(d.CacheDir, OpenCodeModelsFile)
	if old, err := LoadOpenCodeCache(d.CacheDir); err == nil && sameList(old, c) {
		return
	}
	b, err := json.Marshal(c)
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		d.logf("opencode models: saving the list: %v", err)
		return
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		d.logf("opencode models: saving the list: %v", err)
	}
}

func sameList(a, b OpenCodeCache) bool {
	x, _ := json.Marshal(OpenCodeCache{Models: a.Models, ModelInfo: a.ModelInfo})
	y, _ := json.Marshal(OpenCodeCache{Models: b.Models, ModelInfo: b.ModelInfo})
	return bytes.Equal(x, y)
}

// RefreshOpenCode runs `opencode models --refresh`, which fetches OpenCode's
// model catalog from models.dev (network), and makes the next Get list the
// models again. Once when a program starts is often enough. OpenCode 2
// keeps its catalog fresh itself, so there it only does the latter.
func (d *Detector) RefreshOpenCode(ctx context.Context) error {
	bin := d.Bin(cli.OpenCode)
	if bin == "" {
		return errors.New("opencode is not installed")
	}
	v, err := d.output(ctx, 20*time.Second, bin, "--version")
	if err != nil {
		return err
	}
	if strings.HasPrefix(ParseVersion(string(v)), "1.") {
		if _, err := d.output(ctx, 2*time.Minute, bin, "models", "--refresh"); err != nil {
			return err
		}
	}
	d.mu.Lock()
	d.at = time.Time{}
	d.mu.Unlock()
	return nil
}

func (d *Detector) logf(format string, args ...any) {
	if d.Logf != nil {
		d.Logf(format, args...)
	}
}
