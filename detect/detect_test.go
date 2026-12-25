package detect

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kolonnade/Karyatid/cli"
)

// script writes an executable shell script.
func script(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseVersion(t *testing.T) {
	for in, want := range map[string]string{
		"2.1.329 (Claude Code)\n": "2.1.329",
		"codex-cli 0.167.2\n":     "0.167.2",
		"1.19.5\n":                "1.19.5",
		"v3.0.1":                  "3.0.1",
		"weird":                   "weird",
	} {
		if got := ParseVersion(in); got != want {
			t.Errorf("ParseVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCodexModels(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "models_cache.json"), []byte(`{"models":[
	  {"slug":"gpt-6-sol","visibility":"list","supported_reasoning_levels":[{"effort":"low"},{"effort":"high"}]},
	  {"slug":"hidden","visibility":"hide","supported_reasoning_levels":[{"effort":"secret"}]},
	  {"slug":"gpt-6-luna","visibility":"list","supported_reasoning_levels":[{"effort":"low"},{"effort":"max"}]}]}`), 0o600)
	m, e := CodexModels(dir)
	if !slices.Equal(m, []string{"gpt-6-sol", "gpt-6-luna"}) || !slices.Equal(e, []string{"low", "high", "max"}) {
		t.Errorf("%q %q", m, e)
	}
	m, _ = CodexModels(t.TempDir())
	if m == nil || len(m) != 0 {
		t.Errorf("missing cache: %q", m)
	}
}

func TestParseOpenCodeModels(t *testing.T) {
	got := ParseOpenCodeModels([]byte("opencode/big-pickle\nlmstudio/qwen/qwen3-coder-30b\n\nINFO something happened\nopenrouter/anthropic/claude-opus-5-5\n"))
	want := []string{"opencode/big-pickle", "lmstudio/qwen/qwen3-coder-30b", "openrouter/anthropic/claude-opus-5-5"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func TestDetector(t *testing.T) {
	bin := t.TempDir()
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".codex"), 0o700)
	os.WriteFile(filepath.Join(home, ".codex", "models_cache.json"), []byte(`{"models":[{"slug":"gpt-x","visibility":"list","supported_reasoning_levels":[{"effort":"low"}]}]}`), 0o600)
	script(t, bin, "claude", `echo "2.1.329 (Claude Code)"`)
	script(t, bin, "codex", `echo "codex-cli 0.167.2"`)
	script(t, bin, "opencode", `if [ "$1" = models ]; then printf 'opencode/a\nlmstudio/b/c\n'; else echo 1.19.5; fi`)
	d := &Detector{Home: home, Env: []string{"PATH=/usr/bin:/bin"}, Bins: map[string]string{
		cli.Claude: filepath.Join(bin, "claude"), cli.Codex: filepath.Join(bin, "codex"), cli.OpenCode: filepath.Join(bin, "opencode")}}
	got := d.Get(context.Background())
	if got[cli.Claude].Version != "2.1.329" || !slices.Contains(got[cli.Claude].Models, "claude-opus-5-5") || !slices.Contains(got[cli.Claude].Efforts, "xhigh") {
		t.Errorf("claude %+v", got[cli.Claude])
	}
	if got[cli.Codex].Version != "0.167.2" || !slices.Equal(got[cli.Codex].Models, []string{"gpt-x"}) {
		t.Errorf("codex %+v", got[cli.Codex])
	}
	if got[cli.OpenCode].Version != "1.19.5" || !slices.Equal(got[cli.OpenCode].Models, []string{"opencode/a", "lmstudio/b/c"}) {
		t.Errorf("opencode %+v", got[cli.OpenCode])
	}
	if !slices.Equal(Names(got), cli.AllRuntimes) {
		t.Errorf("names %q", Names(got))
	}
	d2 := &Detector{Only: []string{cli.Codex}, Home: home, Bins: d.Bins, Env: d.Env}
	if n := Names(d2.Get(context.Background())); !slices.Equal(n, []string{cli.Codex}) {
		t.Errorf("only codex: %q", n)
	}
}

// A program started as a service has a short PATH; a CLI its installer put in
// ~/.opencode/bin (or similar) is still found there.
func TestDetectorFindsInstallDirs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PATH", "/usr/bin:/bin")
	dir := filepath.Join(home, ".opencode", "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "opencode")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	d := &Detector{Home: home}
	if got := d.Bin(cli.OpenCode); got != bin {
		t.Errorf("Bin(opencode) = %q, want %q", got, bin)
	}
	if err := os.Chmod(bin, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := d.Bin(cli.OpenCode); got != "" {
		t.Errorf("a file that isn't executable was found: %q", got)
	}
}

// A CLI that is still installed but doesn't answer --version (a busy or
// waking computer) keeps its last detection; a CLI that is gone is
// dropped.
func TestDetectorKeepsRuntimeThatDidNotAnswer(t *testing.T) {
	bin := t.TempDir()
	home := t.TempDir()
	script(t, bin, "claude", `echo "2.1.329 (Claude Code)"`)
	script(t, bin, "codex", `echo "codex-cli 0.167.2"`)
	var logged []string
	d := &Detector{Home: home, Env: []string{"PATH=/usr/bin:/bin"}, Only: []string{cli.Claude, cli.Codex}, TTL: time.Nanosecond,
		Bins: map[string]string{cli.Claude: filepath.Join(bin, "claude"), cli.Codex: filepath.Join(bin, "codex")},
		Logf: func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }}
	if n := Names(d.Get(context.Background())); !slices.Equal(n, []string{cli.Claude, cli.Codex}) {
		t.Fatalf("first: %q", n)
	}
	script(t, bin, "codex", `exit 1`)
	os.Remove(filepath.Join(bin, "claude"))
	got := d.Get(context.Background())
	if _, ok := got[cli.Claude]; ok {
		t.Error("claude is gone but still reported")
	}
	if got[cli.Codex].Version != "0.167.2" {
		t.Errorf("codex dropped: %+v", got)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "codex --version didn't answer") {
		t.Errorf("logged %q", logged)
	}
}

// With Background, Get never waits for a slow CLI once something is known,
// and doesn't start a second detection while one runs.
func TestDetectorBackground(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, "claude")
	calls := filepath.Join(home, "calls")
	write := func(body string) {
		t.Helper()
		// Renamed into place: a running script must not change under its shell.
		if err := os.WriteFile(bin+".new", []byte("#!/bin/sh\necho x >> "+calls+"\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(bin+".new", bin); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int {
		b, _ := os.ReadFile(calls)
		return strings.Count(string(b), "x")
	}
	write("echo 1.0.0\n")
	d := &Detector{Bins: map[string]string{cli.Claude: bin}, Only: []string{cli.Claude}, Home: home, TTL: time.Nanosecond, Background: true}
	if v := d.Get(t.Context())[cli.Claude].Version; v != "1.0.0" {
		t.Fatalf("first detection: %q", v)
	}

	release := filepath.Join(home, "release")
	write("while [ ! -e " + release + " ]; do sleep 0.05; done\necho 2.0.0\n")
	// The caller's context ends with its request; the detection goes on.
	ctx, cancel := context.WithCancel(t.Context())
	for range 20 {
		if v := d.Get(ctx)[cli.Claude].Version; v != "1.0.0" {
			t.Fatalf("while the CLI is slow: %q, want the cached version", v)
		}
	}
	cancel()
	deadline := time.Now().Add(15 * time.Second)
	for count() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := count(); n != 2 {
		t.Fatalf("the CLI was started %d times, want 2: once at first, once in the background", n)
	}
	if err := os.WriteFile(release, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for d.Get(t.Context())[cli.Claude].Version != "2.0.0" {
		if time.Now().After(deadline) {
			t.Fatal("the background detection's result never came")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Leave no detection running when the test's folder goes.
	for {
		d.mu.Lock()
		busy := d.refreshing
		d.mu.Unlock()
		if !busy {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
