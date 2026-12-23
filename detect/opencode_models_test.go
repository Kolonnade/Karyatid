package detect

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kolonnade/Karyatid/cli"
)

// The fixture is real output of `opencode models openrouter --verbose`
// (OpenCode 1.19.6), cut to 16 models; 4 of them can't call tools.
func TestParseOpenCodeVerbose(t *testing.T) {
	b, err := os.ReadFile("testdata/opencode-openrouter-verbose.txt")
	if err != nil {
		t.Fatal(err)
	}
	got := ParseOpenCodeVerbose(b)
	var ids []string
	for _, m := range got {
		ids = append(ids, m.ID)
	}
	want := []string{
		"openrouter/~anthropic/claude-fable-latest", "openrouter/~moonshotai/kimi-latest", "openrouter/~openai/gpt-sol-latest",
		"openrouter/~z-ai/glm-latest", "openrouter/anthropic/claude-haiku-5.5", "openrouter/anthropic/claude-sonnet-5.5",
		"openrouter/deepseek/deepseek-v4-pro", "openrouter/google/gemini-3.1-pro-preview", "openrouter/google/gemma-4-31b-it:free",
		"openrouter/mistralai/devstral-2512", "openrouter/openrouter/auto", "openrouter/qwen/qwen3.6-27b",
	}
	if !slices.Equal(ids, want) {
		t.Fatalf("ids:\n%q\nwant\n%q", ids, want)
	}
	fable := got[0]
	if fable.Name != "Claude Fable Latest" || fable.Context != 1000000 || fable.Output != 128000 || fable.Cost == nil ||
		fable.Cost.Input != 8 || fable.Cost.Output != 40 || !fable.Reasoning || fable.Released != "2026-06-09" {
		t.Errorf("fable %+v cost %+v", fable, fable.Cost)
	}
	free := got[8]
	if free.Name != "Gemma 4 31B (free)" || free.Cost == nil || free.Cost.Input != 0 || free.Cost.Output != 0 {
		t.Errorf("free %+v", free)
	}
	if got[9].Reasoning {
		t.Errorf("devstral has no reasoning: %+v", got[9])
	}
	for _, m := range got {
		if strings.Contains(m.ID, "sonar") || strings.Contains(m.ID, "image") || strings.Contains(m.ID, "multi-agent") || strings.Contains(m.ID, "llama-3.2") {
			t.Errorf("a model without tool calls is kept: %s", m.ID)
		}
	}
}

// Log lines, a block that isn't JSON, an inactive model, a repeated ID and
// compact JSON don't trip the parser.
func TestParseOpenCodeVerboseDefensive(t *testing.T) {
	out := `INFO  2026-11-22 starting
openrouter/a/broken
{ "id": "a/broken", "name": "Broken",
openrouter/a/one
{"id":"a/one","name":"One","status":"active","capabilities":{"toolcall":true},"limit":{"context":200000}}
openrouter/a/old
{
  "id": "a/old", "status": "deprecated", "capabilities": {"toolcall": true}
}
openrouter/a/one
{"id":"a/one","name":"Again","capabilities":{"toolcall":true}}
openrouter/a/nostatus
{"name":"No status","capabilities":{"toolcall":true}}
openrouter/a/bare
`
	got := ParseOpenCodeVerbose([]byte(out))
	if len(got) != 2 || got[0].ID != "openrouter/a/one" || got[0].Name != "One" || got[0].Context != 200000 || got[0].Cost != nil ||
		got[1].ID != "openrouter/a/nostatus" {
		t.Errorf("%+v", got)
	}
	if got := ParseOpenCodeVerbose(nil); got == nil || len(got) != 0 {
		t.Errorf("empty: %+v", got)
	}
}

// fakeOpenCode is an opencode that lists lmstudio and OpenRouter models,
// with the fixture as its verbose OpenRouter list; it fails every listing
// while $dir/fail exists, and records --refresh in $dir/refreshed.
func fakeOpenCode(t *testing.T, dir string) string {
	t.Helper()
	fixture, err := filepath.Abs("testdata/opencode-openrouter-verbose.txt")
	if err != nil {
		t.Fatal(err)
	}
	return script(t, dir, "opencode", `d=`+dir+`
case "$*" in
--version) echo 1.19.6 ;;
"models --refresh") echo refreshed >> "$d/refreshed" ;;
*) [ -e "$d/fail" ] && { echo "boom" >&2; exit 1; }
   case "$*" in
   "models openrouter --verbose") cat `+fixture+` ;;
   models) printf 'opencode/big-pickle\nlmstudio/qwen/qwen3.6-27b\nopenrouter/~anthropic/claude-fable-latest\nopenrouter/perplexity/sonar\n' ;;
   esac ;;
esac`)
}

func TestDetectorOpenCodeModels(t *testing.T) {
	bin, cache := t.TempDir(), t.TempDir()
	oc := fakeOpenCode(t, bin)
	var logs []string
	d := &Detector{Only: []string{cli.OpenCode}, Home: t.TempDir(), Env: []string{"PATH=/usr/bin:/bin"}, Bins: map[string]string{cli.OpenCode: oc},
		CacheDir: cache, Logf: func(f string, a ...any) { logs = append(logs, f) }}
	info := d.Get(context.Background())[cli.OpenCode]
	if info.Version != "1.19.6" || info.ModelsStale {
		t.Errorf("info %+v", info)
	}
	if len(info.Models) != 14 || !slices.Contains(info.Models, "lmstudio/qwen/qwen3.6-27b") || !slices.Contains(info.Models, "opencode/big-pickle") ||
		!slices.Contains(info.Models, "openrouter/anthropic/claude-sonnet-5.5") || slices.Contains(info.Models, "openrouter/perplexity/sonar") {
		t.Errorf("models %q", info.Models)
	}
	if len(info.ModelInfo) != 12 || info.ModelInfo[0].Name != "Claude Fable Latest" {
		t.Errorf("model info %+v", info.ModelInfo)
	}
	// The report stays small.
	if b, _ := json.Marshal(info); len(b) > 16<<10 {
		t.Errorf("report is %d bytes for 14 models", len(b))
	}
	if _, err := os.Stat(filepath.Join(cache, OpenCodeModelsFile)); err != nil {
		t.Fatalf("the list wasn't saved: %v", err)
	}

	// Listing fails: the saved list, marked stale.
	os.WriteFile(filepath.Join(bin, "fail"), nil, 0o600)
	d.TTL = time.Nanosecond
	stale := d.Get(context.Background())[cli.OpenCode]
	if !stale.ModelsStale || !slices.Equal(stale.Models, info.Models) || len(stale.ModelInfo) != 12 {
		t.Errorf("stale %+v", stale)
	}
	if len(logs) == 0 || !strings.Contains(logs[len(logs)-1], "reporting the list saved") {
		t.Errorf("logs %q", logs)
	}
	// With no saved list, nothing to fall back on.
	d2 := &Detector{Only: []string{cli.OpenCode}, Home: d.Home, Env: d.Env, Bins: d.Bins}
	if got := d2.Get(context.Background())[cli.OpenCode]; got.ModelsStale || len(got.Models) != 0 {
		t.Errorf("no cache %+v", got)
	}
	os.Remove(filepath.Join(bin, "fail"))

	// --refresh runs and makes the next Get list again.
	d.TTL = time.Hour
	d.Get(context.Background())
	if err := d.RefreshOpenCode(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(bin, "refreshed")); string(b) != "refreshed\n" {
		t.Errorf("refreshed %q", b)
	}
	d.mu.Lock()
	expired := d.at.IsZero()
	d.mu.Unlock()
	if !expired {
		t.Error("refresh didn't expire the cached detection")
	}
	if got := d.Get(context.Background())[cli.OpenCode]; got.ModelsStale || len(got.ModelInfo) != 12 {
		t.Errorf("after refresh %+v", got)
	}
}

// Without OpenRouter models, OpenCode isn't asked for the verbose list.
func TestDetectorOpenCodeWithoutOpenRouter(t *testing.T) {
	bin := t.TempDir()
	oc := script(t, bin, "opencode", `case "$*" in --version) echo 1.19.6 ;; models) printf 'lmstudio/b/c\n' ;; *) echo called >> `+bin+`/verbose; exit 1 ;; esac`)
	d := &Detector{Only: []string{cli.OpenCode}, Home: t.TempDir(), Env: []string{"PATH=/usr/bin:/bin"}, Bins: map[string]string{cli.OpenCode: oc}, CacheDir: t.TempDir()}
	got := d.Get(context.Background())[cli.OpenCode]
	if !slices.Equal(got.Models, []string{"lmstudio/b/c"}) || got.ModelInfo != nil || got.ModelsStale {
		t.Errorf("%+v", got)
	}
	if _, err := os.Stat(filepath.Join(bin, "verbose")); err == nil {
		t.Error("the verbose list was asked for")
	}
}

// OpenCode 2: --standalone keeps the background service out of it, and the
// details of OpenRouter's models come from the catalog in the cache folder.
func TestDetectorOpenCode2Models(t *testing.T) {
	bin, home := t.TempDir(), t.TempDir()
	oc := script(t, bin, "opencode", `case "$*" in --version) echo "opencode v2.6.7" ;;
"models --standalone") printf 'opencode/a-free\nopenrouter/x/good\nopenrouter/x/old\nopenrouter/x/chat-only\n' ;; *) echo "$*" >> `+bin+`/other; exit 1 ;; esac`)
	d := &Detector{Only: []string{cli.OpenCode}, Home: home, Env: []string{"PATH=/usr/bin:/bin"}, Bins: map[string]string{cli.OpenCode: oc}, TTL: time.Nanosecond}
	// No catalog yet: the list without details.
	if i := d.Get(context.Background())[cli.OpenCode]; i.Version != "2.6.7" || len(i.Models) != 4 || len(i.ModelInfo) != 0 {
		t.Errorf("without a catalog: %+v", i)
	}
	cat := filepath.Join(home, ".cache", "opencode")
	if err := os.MkdirAll(cat, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cat, "models.json"), []byte(`{"openrouter":{"models":{
		"x/good":{"id":"x/good","name":"Good","reasoning":true,"tool_call":true,"release_date":"2026-01-02","limit":{"context":1000,"output":10},"cost":{"input":1.5,"output":3}},
		"x/old":{"name":"Old","tool_call":true,"status":"deprecated"},"x/chat-only":{"name":"Chat"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	i := d.Get(context.Background())[cli.OpenCode]
	if !slices.Equal(i.Models, []string{"opencode/a-free", "openrouter/x/good"}) || len(i.ModelInfo) != 1 {
		t.Fatalf("%+v", i)
	}
	if m := i.ModelInfo[0]; m.Name != "Good" || !m.Reasoning || m.Context != 1000 || m.Cost.Input != 1.5 || m.Released != "2026-01-02" {
		t.Errorf("%+v", m)
	}
	if err := d.RefreshOpenCode(context.Background()); err != nil {
		t.Error(err)
	}
	if b, err := os.ReadFile(filepath.Join(bin, "other")); err == nil {
		t.Errorf("also ran %q", b)
	}
}
