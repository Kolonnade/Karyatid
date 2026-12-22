package usage

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kolonnade/Karyatid/cli"
)

// The fixtures in testdata are real output, with ids, times and texts replaced:
//   - usage-claude-*.jsonl: claude -p … --output-format stream-json --verbose
//     (Claude Code 2.1.330 and 2.1.346, a claude.ai login);
//   - usage-codex-exec.jsonl: codex exec --json;
//   - usage-opencode-run.jsonl: opencode run --format json on an OpenRouter
//     model, without the tools' inputs and outputs.

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestClaudeUsageFromStreamJSON(t *testing.T) {
	u := FromClaude(fixture(t, "usage-claude-stream.jsonl"))
	if u == nil {
		t.Fatal("no usage")
	}
	if u.Model != "claude-haiku-5-5" || u.InputTokens != 2 || u.OutputTokens != 4 || u.CacheReadTokens != 11851 || u.CacheWriteTokens != 22197 {
		t.Fatalf("usage %+v", u)
	}
	if u.CostUSD == nil || !near(*u.CostUSD, 0.00456011) {
		t.Fatalf("cost %v", u.CostUSD)
	}
	// apiKeySource "none" is a claude.ai login: a subscription.
	if u.CostKind != CostAPIEquivalent || u.Turns != 1 {
		t.Fatalf("kind %q turns %d", u.CostKind, u.Turns)
	}
	if u.Tokens() != 2+4+11851+22197 {
		t.Fatalf("tokens %d", u.Tokens())
	}
}

func TestClaudeCostKindFromAPIKeySource(t *testing.T) {
	out := strings.Replace(string(fixture(t, "usage-claude-stream.jsonl")), `"apiKeySource":"none"`, `"apiKeySource":"ANTHROPIC_API_KEY"`, 1)
	u := FromClaude([]byte(out))
	if u == nil || u.CostKind != CostBilled {
		t.Fatalf("an API key is billed: %+v", u)
	}
	// No init event: who pays is unknown.
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if !strings.Contains(l, `"subtype":"init"`) {
			lines = append(lines, l)
		}
	}
	u = FromClaude([]byte(strings.Join(lines, "\n")))
	if u == nil || u.CostKind != CostUnknown {
		t.Fatalf("no init: %+v", u)
	}
}

func TestCodexUsageFromExecJSON(t *testing.T) {
	u := FromCodex(fixture(t, "usage-codex-exec.jsonl"))
	if u == nil || u.InputTokens != 20480 || u.OutputTokens != 5 || u.CacheReadTokens != 0 || u.Turns != 1 {
		t.Fatalf("usage %+v", u)
	}
	// Codex names no model: the agent's, priced at the table.
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, "auth.json"), []byte(`{"auth_mode":"chatgpt","tokens":{"access_token":"x"}}`), 0o600)
	CodexPriced(u, "gpt-6.2-sol", home, nil, "")
	if u.CostUSD == nil || !near(*u.CostUSD, (20480*2.0+5*10.0)/1e6) || u.CostKind != CostAPIEquivalent {
		t.Fatalf("priced %+v %v", u, u.CostUSD)
	}
	os.WriteFile(filepath.Join(home, "auth.json"), []byte(`{"auth_mode":"apikey"}`), 0o600)
	CodexPriced(u, "gpt-6.2-sol", home, nil, "")
	if u.CostKind != CostBilled {
		t.Fatalf("api key: %q", u.CostKind)
	}
	// An unknown model: tokens only, no guessed cost.
	CodexPriced(u, "gpt-someday", home, nil, "")
	if u.CostUSD != nil || u.CostKind != CostUnknown || u.Tokens() != 20485 {
		t.Fatalf("unknown model %+v", u)
	}
}

func TestCodexCachedInputAndSessionModel(t *testing.T) {
	out := `{"type":"thread.started","thread_id":"01aa-bb"}
{"type":"turn.completed","usage":{"input_tokens":1000,"cached_input_tokens":800,"output_tokens":50,"reasoning_output_tokens":20}}
{"type":"item.completed","item":{"id":"i1","type":"mcp_tool_call"}}
{"type":"turn.completed","usage":{"input_tokens":2200,"cached_input_tokens":1800,"output_tokens":60,"reasoning_output_tokens":20}}
{"type":"item.completed","item":{"id":"i2","type":"agent_message","text":"done"}}`
	u := FromCodex([]byte(out))
	if u.InputTokens != 400 || u.CacheReadTokens != 1800 || u.OutputTokens != 60 || u.ReasoningTokens != 20 || u.Turns != 2 || u.ToolCalls != 1 {
		t.Fatalf("usage %+v", u)
	}
	home := t.TempDir()
	dir := filepath.Join(home, "sessions", "2026", "11", "22")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "rollout-2026-11-22T23-17-08-01aa-bb.jsonl"),
		[]byte(`{"timestamp":"2026-11-22T23:17:08.1Z","type":"session_meta","payload":{}}`+"\n"+
			`{"timestamp":"2026-11-22T23:17:08.2Z","type":"turn_context","payload":{"cwd":"/x","model":"gpt-5.5"}}`+"\n"), 0o600)
	CodexPriced(u, "", home, []string{"CODEX_API_KEY=sk-test"}, "01aa-bb")
	want := (400*5.0 + 1800*0.5 + 60*30.0) / 1e6
	if u.Model != "gpt-5.5" || u.CostUSD == nil || !near(*u.CostUSD, want) || u.CostKind != CostBilled {
		t.Fatalf("session model %+v %v", u, u.CostUSD)
	}
}

func TestCodexPriceTable(t *testing.T) {
	for m, p := range codexPrices {
		if p.In <= 0 || p.Out <= 0 || p.Cached < 0 || p.Cached > p.In || p.Out < p.In {
			t.Errorf("%s: odd prices %+v", m, p)
		}
	}
	if CodexPricesDate == "" {
		t.Fatal("the table needs its date")
	}
	u := &Usage{Model: "openai/GPT-5.5", InputTokens: 1_000_000}
	if c := CodexCost(u); c == nil || !near(*c, 5) {
		t.Fatalf("openai/ prefix and case: %v", c)
	}
}

func TestOpenCodeUsageFromRunJSON(t *testing.T) {
	u := FromOpenCode(fixture(t, "usage-opencode-run.jsonl"))
	if u == nil || u.InputTokens != 19930 || u.OutputTokens != 773 || u.ReasoningTokens != 321 || u.CacheReadTokens != 74240 || u.Turns != 5 || u.ToolCalls != 4 {
		t.Fatalf("usage %+v", u)
	}
	if u.CostUSD == nil || !near(*u.CostUSD, 0.00122043904) {
		t.Fatalf("cost %v", u.CostUSD)
	}
	u.Model = "openrouter/deepseek/deepseek-v4.1-flash"
	if OpenCodeCostKind(u) != CostBilled {
		t.Fatal("openrouter is billed")
	}
	u.Model = "anthropic/claude-sonnet-5"
	if OpenCodeCostKind(u) != CostAPIEquivalent {
		t.Fatal("a provider login is API-equivalent")
	}
	// A free model reports cost 0: no cost is claimed.
	free := &Usage{Model: "opencode/big-pickle", InputTokens: 10, CostUSD: f64(0)}
	if OpenCodeCostKind(free) != CostUnknown || free.CostUSD != nil {
		t.Fatalf("free %+v", free)
	}
}

func TestOpenCodeStepSentTwiceCountsOnce(t *testing.T) {
	line := `{"type":"step_finish","sessionID":"s","part":{"id":"p1","type":"step-finish","tokens":{"input":10,"output":2,"reasoning":0,"cache":{"read":0,"write":0}},"cost":0.5}}`
	u := FromOpenCode([]byte(line + "\n" + line))
	if u.InputTokens != 10 || !near(*u.CostUSD, 0.5) {
		t.Fatalf("%+v", u)
	}
}

func TestUsageAddsAttempts(t *testing.T) {
	a := &Usage{Runtime: cli.Claude}
	a.Add(&Usage{InputTokens: 5, OutputTokens: 1, CostUSD: f64(0.1), CostKind: CostBilled, Model: "m"})
	a.Add(&Usage{InputTokens: 7, CostUSD: f64(0.2), CostKind: CostBilled})
	if a.InputTokens != 12 || !near(*a.CostUSD, 0.3) || a.CostKind != CostBilled || a.Model != "m" {
		t.Fatalf("%+v", a)
	}
}

// dropSince removes model_usage_since_last_result, as an older Claude Code
// printed results.
func dropSince(t *testing.T, b []byte) []byte {
	t.Helper()
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var m map[string]json.RawMessage
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		delete(m, "model_usage_since_last_result")
		nb, _ := json.Marshal(m)
		out = append(out, string(nb))
	}
	return []byte(strings.Join(out, "\n"))
}

// Real output of three claude -p runs (Claude Code 2.1.346, haiku, a
// claude.ai login) in one session: run 1 fresh, run 2 --resume, and
// a resumed queue run of two turns (stream-json input, two results).
// modelUsage and total_cost_usd are the session's running totals; a run
// reports only its own turns.
func TestClaudeUsageResumedSession(t *testing.T) {
	type want struct {
		in, out, read, write int64
		cost                 float64
		turns                int
	}
	for _, c := range []struct {
		file string
		want want
	}{
		{"usage-claude-resume-1.jsonl", want{2, 4, 12066, 16617, 0.00344626, 1}},
		// The session's totals here: 4 in, 10 out, 28907 read, 28541
		// written, $0.00600267.
		{"usage-claude-resume-2.jsonl", want{2, 6, 16841, 11924, 0.00255641, 1}},
		// Totals after the second result: 8 in, 16 out, 86388 read,
		// 28818 written, $0.00663628.
		{"usage-claude-resume-queue.jsonl", want{4, 6, 28702 + 28779, 140 + 137, 0.00031672 + 0.00031689, 2}},
	} {
		u := FromClaude(fixture(t, c.file))
		if u == nil {
			t.Fatalf("%s: no usage", c.file)
		}
		got := want{u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens, 0, u.Turns}
		if u.CostUSD != nil {
			got.cost = *u.CostUSD
		}
		w := c.want
		if got.in != w.in || got.out != w.out || got.read != w.read || got.write != w.write || got.turns != w.turns || !near(got.cost, w.cost) {
			t.Errorf("%s: usage %+v, want %+v", c.file, got, w)
		}
		if u.Model != "claude-haiku-5-5" || u.CostKind != CostAPIEquivalent {
			t.Errorf("%s: model %q kind %q", c.file, u.Model, u.CostKind)
		}
	}
}

// Without model_usage_since_last_result (an older Claude Code), a resumed
// run's tokens come from each result's usage; its cost can't be told apart
// from the session's earlier cost, so none is claimed. A fresh run's first
// result is the whole session, so its total is its cost.
func TestClaudeUsageResumedWithoutSince(t *testing.T) {
	u := FromClaude(dropSince(t, fixture(t, "usage-claude-resume-2.jsonl")))
	if u == nil || u.InputTokens != 2 || u.OutputTokens != 6 || u.CacheReadTokens != 16841 || u.CacheWriteTokens != 11924 {
		t.Fatalf("usage %+v", u)
	}
	if u.CostUSD != nil || u.CostKind != CostUnknown {
		t.Fatalf("cost %v kind %q: a resumed run's share of the running total is unknown", u.CostUSD, u.CostKind)
	}
	u = FromClaude(dropSince(t, fixture(t, "usage-claude-resume-queue.jsonl")))
	if u == nil || u.CacheReadTokens != 28702+28779 || u.Turns != 2 || u.CostUSD != nil {
		t.Fatalf("queue %+v", u)
	}
	u = FromClaude(dropSince(t, fixture(t, "usage-claude-resume-1.jsonl")))
	if u == nil || u.CostUSD == nil || !near(*u.CostUSD, 0.00344626) || u.CostKind != CostAPIEquivalent {
		t.Fatalf("fresh %+v", u)
	}
}

// Real output of two codex exec runs (codex-cli 0.177.1, gpt-6-luna) in
// one thread: turn.completed holds the thread's running totals, so
// the resumed run's own usage is its total less the rollout's total before
// its turn.
func TestCodexResumedRunUsage(t *testing.T) {
	const thread = "00000000-0000-4000-8000-0000000000aa"
	out := `{"type":"thread.started","thread_id":"` + thread + `"}
{"type":"turn.started"}
{"type":"item.completed","item":{"id":"item_0","type":"agent_message","text":"tangerine","phase":"final_answer"}}
{"type":"turn.completed","usage":{"input_tokens":27427,"cached_input_tokens":13568,"cache_write_input_tokens":0,"output_tokens":12,"reasoning_output_tokens":0}}`
	u := FromCodex([]byte(out))
	if u == nil || u.InputTokens != 27427-13568 || u.CacheReadTokens != 13568 || u.OutputTokens != 12 {
		t.Fatalf("thread totals %+v", u)
	}
	home := t.TempDir()
	dir := filepath.Join(home, "sessions", "2026", "12", "13")
	os.MkdirAll(dir, 0o700)
	// The rollout's events, payloads cut to what matters.
	tc := func(total, last string) string {
		return `{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":` + total + `,"last_token_usage":` + last + `}}}`
	}
	t1 := `{"input_tokens":13702,"cached_input_tokens":0,"cache_write_input_tokens":0,"output_tokens":5,"reasoning_output_tokens":0,"total_tokens":13707}`
	t2 := `{"input_tokens":27427,"cached_input_tokens":13568,"cache_write_input_tokens":0,"output_tokens":12,"reasoning_output_tokens":0,"total_tokens":27439}`
	l2 := `{"input_tokens":13725,"cached_input_tokens":13568,"cache_write_input_tokens":0,"output_tokens":7,"reasoning_output_tokens":0,"total_tokens":13732}`
	rollout := strings.Join([]string{
		`{"type":"session_meta","payload":{"id":"` + thread + `"}}`,
		`{"type":"event_msg","payload":{"type":"task_started"}}`,
		`{"type":"turn_context","payload":{"model":"gpt-6-luna"}}`,
		tc(t1, t1),
		`{"type":"event_msg","payload":{"type":"task_complete"}}`,
		`{"type":"event_msg","payload":{"type":"task_started"}}`,
		`{"type":"turn_context","payload":{"model":"gpt-6-luna"}}`,
		tc(t2, l2),
		`{"type":"event_msg","payload":{"type":"task_complete"}}`,
	}, "\n")
	os.WriteFile(filepath.Join(dir, "rollout-2026-12-13T01-00-00-"+thread+".jsonl"), []byte(rollout), 0o600)
	if !CodexRunUsage(u, home, thread) {
		t.Fatal("rollout not found")
	}
	if u.InputTokens != 13725-13568 || u.CacheReadTokens != 13568 || u.OutputTokens != 7 || u.Turns != 1 {
		t.Fatalf("run's own usage %+v, want the last call's (157 in, 13568 read, 7 out)", u)
	}
	CodexPriced(u, "", home, nil, thread)
	if u.Model != "gpt-6-luna" || u.CostUSD == nil || !near(*u.CostUSD, (157*0.1+13568*0.01+7*0.5)/1e6) {
		t.Fatalf("priced %+v %v", u, u.CostUSD)
	}
	// No rollout: the totals stay, and the caller is told.
	v := &Usage{InputTokens: 5, Turns: 1}
	if CodexRunUsage(v, t.TempDir(), thread) || v.InputTokens != 5 {
		t.Fatalf("no rollout: %+v", v)
	}
}

func TestClaudeLiveUsageFallbackOnCancel(t *testing.T) {
	var live ClaudeLive
	lines := []string{
		`{"type":"system","subtype":"init","apiKeySource":"none","model":"claude-haiku-5-5"}`,
		`{"type":"assistant","message":{"id":"msg_1","model":"claude-haiku-5-5","content":[{"type":"tool_use","id":"tu_1","name":"Read","input":{"file_path":"a.go"}}],"usage":{"input_tokens":100,"output_tokens":50,"cache_read_input_tokens":500,"cache_creation_input_tokens":200}}}`,
		`{"type":"assistant","message":{"id":"msg_2","model":"claude-haiku-5-5","content":[{"type":"text","text":"working"}],"usage":{"input_tokens":40,"output_tokens":30,"cache_read_input_tokens":600,"cache_creation_input_tokens":0}}}`,
	}
	for _, l := range lines {
		live.Feed([]byte(l))
	}
	u := live.Usage()
	if u == nil {
		t.Fatal("expected partial usage, got nil")
	}
	if u.InputTokens != 140 || u.OutputTokens != 80 || u.CacheReadTokens != 1100 || u.CacheWriteTokens != 200 {
		t.Errorf("tokens = %+v", u)
	}
	if u.Turns != 2 || u.ToolCalls != 1 || u.Model != "claude-haiku-5-5" || u.CostKind != CostUnknown {
		// CostUSD is nil when Claude is killed before result, so CostKind is unknown.
		t.Errorf("meta = %+v", u)
	}
}

func TestUsageJSON(t *testing.T) {
	b, _ := json.Marshal(Usage{Runtime: cli.Claude, Model: "m", InputTokens: 1, CostKind: CostUnknown, Fresh: true, FreshReason: FreshNoSession,
		Prompt: map[string]int{"system": 2}, Context: 9})
	want := `{"runtime":"claude","model":"m","input_tokens":1,"output_tokens":0,"reasoning_tokens":0,"cache_read_tokens":0,"cache_write_tokens":0,` +
		`"cost_usd":null,"cost_kind":"unknown","fresh":true,"fresh_reason":"no_session","session_turns":0,"session_chars":0,"prompt_chars":0,"prompt_parts":{"system":2}}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
}

// Output with nothing in it, and an error or a killed run, give no usage.
func TestNoUsage(t *testing.T) {
	for _, out := range []string{"", "not json\n", `{"type":"system","subtype":"init","apiKeySource":"none"}`} {
		if u := FromClaude([]byte(out)); u != nil {
			t.Errorf("claude %q: %+v", out, u)
		}
		if u := FromCodex([]byte(out)); u != nil {
			t.Errorf("codex %q: %+v", out, u)
		}
		if u := FromOpenCode([]byte(out)); u != nil {
			t.Errorf("opencode %q: %+v", out, u)
		}
	}
	var live *ClaudeLive
	if live.Usage() != nil {
		t.Error("nil ClaudeLive")
	}
	// --output-format json, pretty-printed.
	u := FromClaude([]byte("{\n \"type\": \"result\",\n \"num_turns\": 1,\n \"usage\": {\"input_tokens\": 3}\n}\n"))
	if u == nil || u.InputTokens != 3 || u.Turns != 1 {
		t.Errorf("pretty-printed: %+v", u)
	}
}
