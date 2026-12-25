// Package detect finds the coding-agent CLIs installed on this machine, their
// versions and the models each offers.
package detect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Kolonnade/Karyatid/cli"
	"github.com/Kolonnade/Karyatid/codexhome"
)

// RuntimeInfo is what is known of one installed CLI.
type RuntimeInfo struct {
	// Version is the CLI's version number.
	Version string `json:"version"`
	// Models are the values its model option takes: suggestions for Claude
	// Code, which has no list to read.
	Models []string `json:"models"`
	// Efforts are the reasoning efforts the runtime accepts (empty when it
	// has no fixed list).
	Efforts []string `json:"efforts,omitempty"`
	// ModelInfo details some of Models (OpenCode's OpenRouter models:
	// name, limits, price). Models lists every ID, these too.
	ModelInfo []ModelInfo `json:"model_info,omitempty"`
	// ModelsStale: listing the models failed, and Models is the last
	// good list, from Detector.CacheDir.
	ModelsStale bool `json:"models_stale,omitempty"`
}

// ClaudeModels are suggestions; Claude Code accepts any model name or alias.
var ClaudeModels = []string{"claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2", "opus", "sonnet", "haiku"}

// ClaudeEfforts are the values `claude --effort` accepts.
var ClaudeEfforts = []string{"low", "medium", "high", "xhigh", "max"}

// Detector finds installed runtimes and caches the result. The zero value finds
// all of them. It is safe for concurrent use; don't copy it.
type Detector struct {
	// Bins maps a runtime to its executable; missing entries are looked up
	// on PATH.
	Bins map[string]string
	// Only limits detection to these runtimes (nil means all).
	Only []string
	// TTL is how long a detection is reused (default 10 minutes).
	TTL time.Duration
	// Home is the home directory (for ~/.codex); default os.UserHomeDir.
	Home string
	// Env is the CLIs' environment (confine.CleanEnv with no runtime suits);
	// nil means this process's own.
	Env []string
	// CacheDir is an existing folder where the last good OpenCode model list
	// is kept; "" keeps none.
	CacheDir string
	// Logf, when set, gets the detector's warnings.
	Logf func(format string, args ...any)
	// Background makes Get wait only for the first detection. Later, when
	// the cache is older than TTL, it returns the cache at once and detects
	// again in the background. Set it where a slow CLI must not hold up the
	// caller, such as a service that has to report in on time.
	Background bool

	mu         sync.Mutex
	at         time.Time
	cache      map[string]RuntimeInfo
	refreshing bool // a background detection runs
}

// Bin returns the executable for a runtime, or "" if it is not installed.
func (d *Detector) Bin(rt string) string {
	if p := d.Bins[rt]; p != "" {
		return p
	}
	if p, err := exec.LookPath(rt); err == nil {
		return p
	}
	// A program run as a launchd or systemd service has a short PATH that
	// lacks the folders the CLIs' own installers use (OpenCode's
	// ~/.opencode/bin, for one): look there too.
	home := d.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	for _, dir := range InstallDirs(home) {
		p := filepath.Join(dir, rt)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

// InstallDirs are where the CLIs' installers put them, besides PATH.
func InstallDirs(home string) []string {
	var dirs []string
	if home != "" {
		for _, d := range []string{".local/bin", ".opencode/bin", ".claude/local", ".bun/bin", ".npm-global/bin", ".volta/bin", ".cargo/bin", "go/bin"} {
			dirs = append(dirs, filepath.Join(home, d))
		}
	}
	return append(dirs, "/opt/homebrew/bin", "/usr/local/bin")
}

// Get returns the installed runtimes, detecting them again when the cache
// is older than TTL (see Background). Treat the result as read-only: it is
// the cache.
func (d *Detector) Get(ctx context.Context) map[string]RuntimeInfo {
	ttl := d.TTL
	if ttl == 0 {
		ttl = 10 * time.Minute
	}
	d.mu.Lock()
	if d.cache != nil && time.Since(d.at) < ttl {
		c := d.cache
		d.mu.Unlock()
		return c
	}
	if d.Background && d.cache != nil {
		c := d.cache
		if !d.refreshing {
			d.refreshing = true
			go func() {
				// Not the caller's context: that ends with its request.
				// Every command has a time limit of its own.
				d.detectAll(context.WithoutCancel(ctx))
				d.mu.Lock()
				d.refreshing = false
				d.mu.Unlock()
			}()
		}
		d.mu.Unlock()
		return c
	}
	d.mu.Unlock()
	return d.detectAll(ctx)
}

// detectAll detects the runtimes and caches them.
func (d *Detector) detectAll(ctx context.Context) map[string]RuntimeInfo {
	d.mu.Lock()
	prev := d.cache
	d.mu.Unlock()
	out := map[string]RuntimeInfo{}
	for _, rt := range cli.AllRuntimes {
		if d.Only != nil && !slices.Contains(d.Only, rt) {
			continue
		}
		if info, ok := d.detect(ctx, rt); ok {
			out[rt] = info
		} else if old, had := prev[rt]; had && stillInstalled(d.Bin(rt)) {
			// Its CLI is still installed but didn't answer --version in
			// time (a busy or waking computer): keep what was known, so
			// the CLI isn't reported gone and its agents turned away. A CLI
			// that is gone is dropped.
			out[rt] = old
			if d.Logf != nil {
				d.Logf("runtimes: %s --version didn't answer; still reporting %s %s", rt, rt, old.Version)
			}
		}
	}
	d.mu.Lock()
	d.cache, d.at = out, time.Now()
	d.mu.Unlock()
	return out
}

// stillInstalled reports whether bin is an executable file.
func stillInstalled(bin string) bool {
	if bin == "" {
		return false
	}
	fi, err := os.Stat(bin)
	return err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0
}

// Names lists the detected runtimes in a stable order.
func Names(m map[string]RuntimeInfo) []string {
	var out []string
	for _, rt := range cli.AllRuntimes {
		if _, ok := m[rt]; ok {
			out = append(out, rt)
		}
	}
	return out
}

func (d *Detector) home() string {
	if d.Home != "" {
		return d.Home
	}
	h, _ := os.UserHomeDir()
	return h
}

func (d *Detector) output(ctx context.Context, timeout time.Duration, bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// In a folder of its own: OpenCode opens the folder it starts in and
	// watches everything below it, and a service's is often the home folder.
	dir, err := os.MkdirTemp("", "karyatid-detect-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	if d.Env != nil {
		cmd.Env = d.Env
	}
	cmd.Stdin = nil
	return cmd.Output()
}

func (d *Detector) detect(ctx context.Context, rt string) (RuntimeInfo, bool) {
	bin := d.Bin(rt)
	if bin == "" {
		return RuntimeInfo{}, false
	}
	out, err := d.output(ctx, 20*time.Second, bin, "--version")
	if err != nil {
		return RuntimeInfo{}, false
	}
	info := RuntimeInfo{Version: ParseVersion(string(out)), Models: []string{}}
	switch rt {
	case cli.Claude:
		info.Models = append(info.Models, ClaudeModels...)
		info.Efforts = append(info.Efforts, ClaudeEfforts...)
	case cli.Codex:
		info.Models, info.Efforts = CodexModels(codexhome.Dir(d.home(), d.Env))
	case cli.OpenCode:
		d.detectOpenCode(ctx, bin, &info)
	}
	return info, true
}

// ParseVersion pulls a version number out of `--version` output such as
// "2.1.329 (Claude Code)", "codex-cli 0.167.2" or "1.19.5".
func ParseVersion(s string) string {
	for _, f := range strings.Fields(s) {
		f = strings.TrimPrefix(f, "v")
		if f != "" && f[0] >= '0' && f[0] <= '9' && strings.Contains(f, ".") {
			return f
		}
	}
	return strings.TrimSpace(firstLine(s))
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// CodexModels reads Codex's models cache: the listed models' slugs and the
// union of their reasoning efforts.
func CodexModels(codexHome string) (models, efforts []string) {
	models = []string{}
	b, err := os.ReadFile(filepath.Join(codexHome, "models_cache.json"))
	if err != nil {
		return models, nil
	}
	var c struct {
		Models []struct {
			Slug       string `json:"slug"`
			Visibility string `json:"visibility"`
			Levels     []struct {
				Effort string `json:"effort"`
			} `json:"supported_reasoning_levels"`
		} `json:"models"`
	}
	if json.Unmarshal(b, &c) != nil {
		return models, nil
	}
	for _, m := range c.Models {
		if m.Slug == "" || m.Visibility == "hide" || slices.Contains(models, m.Slug) {
			continue
		}
		models = append(models, m.Slug)
		for _, l := range m.Levels {
			if l.Effort != "" && !slices.Contains(efforts, l.Effort) {
				efforts = append(efforts, l.Effort)
			}
		}
	}
	return models, efforts
}

// ParseOpenCodeModels reads `opencode models` output: one provider/model per
// line.
func ParseOpenCodeModels(out []byte) []string {
	models := []string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.ContainsAny(l, " \t") || !strings.Contains(l, "/") || strings.HasPrefix(l, "/") {
			continue
		}
		models = append(models, l)
	}
	return models
}
