package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kolonnade/Karyatid/usage"
)

// Lines recorded from Claude Code 2.1.346 (haiku) in stream-json mode,
// trimmed to the fields that matter.
const (
	recInit      = `{"type":"system","subtype":"init","cwd":"/w","session_id":"11111111-2222-4333-8444-000000000001","tools":["mcp__app__whisper"],"mcp_servers":[{"name":"app","status":"connected"}],"model":"claude-haiku-5-5","permissionMode":"dontAsk","apiKeySource":"none","claude_code_version":"2.1.346"}`
	recReplay    = `{"type":"user","message":{"role":"user","content":"Remember the word tangerine."},"session_id":"11111111-2222-4333-8444-000000000001","parent_tool_use_id":null,"isReplay":true}`
	recToolUse   = `{"type":"assistant","message":{"model":"claude-haiku-5-5","id":"msg_1","type":"message","role":"assistant","content":[{"type":"tool_use","id":"toolu_01","name":"mcp__app__whisper","input":{}}],"usage":{"input_tokens":2,"cache_creation_input_tokens":12116,"cache_read_input_tokens":6000,"output_tokens":40}},"parent_tool_use_id":null,"session_id":"11111111-2222-4333-8444-000000000001"}`
	recSubagent  = `{"type":"assistant","message":{"model":"claude-haiku-5-5","id":"msg_s","type":"message","role":"assistant","content":[{"type":"text","text":"subagent says hi"}],"usage":{"input_tokens":1,"output_tokens":1}},"parent_tool_use_id":"toolu_99","session_id":"11111111-2222-4333-8444-000000000001"}`
	recText      = `{"type":"assistant","message":{"model":"claude-haiku-5-5","id":"msg_2","type":"message","role":"assistant","content":[{"type":"text","text":"periwinkle Marigold"}],"usage":{"input_tokens":2,"cache_creation_input_tokens":0,"cache_read_input_tokens":12033,"output_tokens":14}},"parent_tool_use_id":null,"session_id":"11111111-2222-4333-8444-000000000001"}`
	recRateLimit = `{"type":"rate_limit_event","rate_limit_info":{"status":"allowed"},"session_id":"11111111-2222-4333-8444-000000000001"}`
	// A turn's result: usage and model_usage_since_last_result are this
	// turn's; modelUsage and total_cost_usd the session's running total.
	recResult = `{"type":"result","subtype":"success","is_error":false,"result":"periwinkle Marigold","session_id":"11111111-2222-4333-8444-000000000001","num_turns":2,"result_index":0,"queued_turn_count":0,"terminal_reason":"completed",` +
		`"usage":{"input_tokens":4,"cache_creation_input_tokens":12116,"cache_read_input_tokens":12033,"output_tokens":54,"output_tokens_details":{"thinking_tokens":0}},` +
		`"modelUsage":{"claude-haiku-5-5":{"inputTokens":40,"outputTokens":5400,"cacheReadInputTokens":120330,"cacheCreationInputTokens":121160,"costUSD":0.5}},"total_cost_usd":0.5,` +
		`"model_usage_since_last_result":{"claude-haiku-5-5":{"inputTokens":4,"outputTokens":54,"cacheReadInputTokens":12033,"cacheCreationInputTokens":12116,"thinkingTokens":0,"costUSD":0.0165}}}`
	recResult2    = `{"type":"result","subtype":"success","is_error":false,"result":"STEERED","session_id":"11111111-2222-4333-8444-000000000001","num_turns":1,"result_index":1,"usage":{"input_tokens":2,"cache_creation_input_tokens":154,"cache_read_input_tokens":12150,"output_tokens":6},"model_usage_since_last_result":{"claude-haiku-5-5":{"inputTokens":2,"outputTokens":6,"cacheReadInputTokens":12150,"cacheCreationInputTokens":154,"costUSD":0.0003}}}`
	recCtrlResp   = `{"type":"control_response","response":{"subtype":"success","request_id":"interrupt-1","response":{"still_queued":[]}}}`
	recInterrupt  = `{"type":"user","message":{"role":"user","content":[{"type":"text","text":"[Request interrupted by user]"}]},"parent_tool_use_id":null,"session_id":"11111111-2222-4333-8444-000000000001"}`
	recAborted    = `{"type":"result","subtype":"error_during_execution","is_error":true,"result":"","session_id":"11111111-2222-4333-8444-000000000001","num_turns":2,"result_index":0,"terminal_reason":"aborted_streaming","usage":{"input_tokens":2,"output_tokens":468},"model_usage_since_last_result":{"claude-haiku-5-5":{"inputTokens":2,"outputTokens":468,"cacheReadInputTokens":658,"cacheCreationInputTokens":5326,"costUSD":0.0013}}}`
	recCompacting = `{"type":"system","subtype":"status","status":"compacting","session_id":"11111111-2222-4333-8444-000000000001"}`
	recBoundary   = `{"type":"system","subtype":"compact_boundary","compact_metadata":{"trigger":"manual","pre_tokens":8258,"post_tokens":2070},"session_id":"11111111-2222-4333-8444-000000000001"}`
	// The /compact result: zero usage, but the compaction's own tokens in
	// model_usage_since_last_result.
	recCompactResult = `{"type":"result","subtype":"success","is_error":false,"result":"","session_id":"11111111-2222-4333-8444-000000000001","num_turns":0,"result_index":1,"terminal_reason":null,"usage":{"input_tokens":0,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":0},"model_usage_since_last_result":{"claude-haiku-5-5":{"inputTokens":1733,"outputTokens":547,"cacheReadInputTokens":4646,"cacheCreationInputTokens":1376,"costUSD":0.00066526}}}`
	recFailed        = `{"type":"result","subtype":"error_max_turns","is_error":true,"result":"","session_id":"11111111-2222-4333-8444-000000000001","num_turns":9,"terminal_reason":"max_turns","errors":["Reached maximum number of turns"]}`
	recPermission    = `{"type":"control_request","request_id":"req-7","request":{"subtype":"can_use_tool","tool_name":"Bash"}}`
)

func TestClaudeArgs(t *testing.T) {
	state := t.TempDir()
	spec := &Spec{Runtime: Claude, WorkDir: t.TempDir(), StateDir: state, Access: AccessChat,
		Model: "haiku", System: "Your codename is Marigold.", MCPURL: "http://127.0.0.1:1/mcp", MCPSecret: "s3cret-bearer",
		SessionID: "11111111-2222-4333-8444-555555555555"}
	args, env, sid, err := claudeArgs(spec, "/bin/claude")
	if err != nil {
		t.Fatal(err)
	}
	if sid != spec.SessionID {
		t.Errorf("session %q, want %q", sid, spec.SessionID)
	}
	if want := []string{"-p", "--input-format", "stream-json", "--replay-user-messages"}; !slices.Equal(args[:4], want) {
		t.Errorf("args start %q, want %q", args[:4], want)
	}
	if args[4] == "" {
		t.Error("the one-shot prompt argument is still there")
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"--output-format stream-json", "--verbose", "--forward-subagent-text", "--model haiku",
		"--session-id " + spec.SessionID, "--strict-mcp-config", "--mcp-config", "--append-system-prompt",
		"--permission-mode dontAsk", "--permission-prompts none"} {
		if !strings.Contains(joined, want) {
			t.Errorf("args lack %q: %q", want, args)
		}
	}
	if strings.Contains(joined, "--resume") || strings.Contains(joined, spec.MCPSecret) {
		t.Errorf("args have --resume or the bearer: %q", args)
	}
	if !slices.Contains(env, "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1") || !slices.Contains(env, "CLAUDE_CODE_SUBAGENT_MODEL=haiku") {
		t.Errorf("env %q lacks Build's additions", env)
	}
	cfg := args[slices.Index(args, "--mcp-config")+1]
	b, err := os.ReadFile(cfg)
	if err != nil || !bytes.Contains(b, []byte("Bearer "+spec.MCPSecret)) || !strings.HasPrefix(cfg, state) {
		t.Errorf("MCP config %s (%v): %s", cfg, err, b)
	}

	spec.SessionID, spec.ResumeID = "", "99999999-2222-4333-8444-555555555555"
	args, _, sid, err = claudeArgs(spec, "/bin/claude")
	if err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(args, " ")
	if sid != spec.ResumeID || !strings.Contains(joined, "--resume "+spec.ResumeID) || strings.Contains(joined, "--session-id") {
		t.Errorf("resume: session %q, args %q", sid, args)
	}
}

func TestClaudeTurnUsage(t *testing.T) {
	u := claudeTurnUsage([]byte(recResult))
	if u.InputTokens != 4 || u.OutputTokens != 54 || u.CacheReadTokens != 12033 || u.CacheWriteTokens != 12116 {
		t.Errorf("tokens %+v, want this turn's (not modelUsage's running total)", u)
	}
	if u.CostUSD == nil || *u.CostUSD != 0.0165 {
		t.Errorf("cost %v, want 0.0165 (not total_cost_usd)", u.CostUSD)
	}
	if u.Model != "claude-haiku-5-5" || u.Turns != 2 || u.Runtime != Claude {
		t.Errorf("model %q turns %d runtime %q", u.Model, u.Turns, u.Runtime)
	}
	// Two models (a subagent on another): summed, the costlier named.
	two := `{"type":"result","num_turns":3,"model_usage_since_last_result":{"claude-haiku-5-5":{"inputTokens":1,"outputTokens":2,"costUSD":0.001},"claude-sonnet-5":{"inputTokens":10,"outputTokens":20,"cacheReadInputTokens":5,"thinkingTokens":7,"costUSD":0.01}}}`
	u = claudeTurnUsage([]byte(two))
	if u.InputTokens != 11 || u.OutputTokens != 22 || u.CacheReadTokens != 5 || u.ReasoningTokens != 7 || u.Model != "claude-sonnet-5" || *u.CostUSD != 0.011 {
		t.Errorf("two models: %+v cost %v", u, *u.CostUSD)
	}
	// Without model_usage_since_last_result: the result's usage, no cost.
	old := `{"type":"result","num_turns":1,"usage":{"input_tokens":3,"output_tokens":5,"cache_read_input_tokens":7,"cache_creation_input_tokens":11},"modelUsage":{"x":{"inputTokens":999}},"total_cost_usd":9}`
	u = claudeTurnUsage([]byte(old))
	if u.InputTokens != 3 || u.OutputTokens != 5 || u.CacheReadTokens != 7 || u.CacheWriteTokens != 11 || u.CostUSD != nil {
		t.Errorf("fallback: %+v", u)
	}
}

// testClaude is an adapter wired to a buffer instead of a process: lines
// are fed to handle as the reader would.
type testClaude struct {
	*claude
	out *syncBuf
	ev  chan Event
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) lines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Split(strings.TrimSpace(s.b.String()), "\n")
}

func newTestClaude(t *testing.T) *testClaude {
	c := newClaude()
	out := &syncBuf{}
	c.w = NewLineWriter(out)
	c.readDone = make(chan struct{})
	c.spec = Spec{Runtime: Claude, WorkDir: "/w", Home: "/h", Logf: t.Logf}
	c.sid = "11111111-2222-4333-8444-000000000001"
	return &testClaude{claude: c, out: out}
}

func (c *testClaude) feed(lines ...string) {
	ext := c.spec.Extractor()
	for _, l := range lines {
		for _, st := range ext.Feed([]byte(l)) {
			c.turns.Emit(Event{Kind: KindStep, TurnID: c.turns.Running(), Step: st})
		}
		c.handle([]byte(l))
	}
}

// drain takes the events emitted so far.
func (c *testClaude) drain() []Event {
	var out []Event
	for {
		select {
		case e, ok := <-c.turns.Events():
			if !ok {
				return out
			}
			out = append(out, e)
		default:
			return out
		}
	}
}

func kinds(evs []Event) string {
	var s []string
	for _, e := range evs {
		k := string(e.Kind)
		if e.TurnID != "" {
			k += ":" + e.TurnID
		}
		if e.Status != "" {
			k += ":" + string(e.Status)
		}
		s = append(s, k)
	}
	return strings.Join(s, " ")
}

func send(t *testing.T, c *testClaude, id, text string) Delivery {
	t.Helper()
	d, err := c.Send(context.Background(), Turn{ID: id, Text: text})
	if err != nil {
		t.Fatalf("Send %s: %v", id, err)
	}
	return d
}

func TestClaudeTurn(t *testing.T) {
	c := newTestClaude(t)
	if d := send(t, c, "t1", "Remember the word tangerine."); d != Started {
		t.Fatalf("Send idle: %s", d)
	}
	if got := c.out.lines(); len(got) != 1 || got[0] != `{"message":{"content":"Remember the word tangerine.","role":"user"},"type":"user"}` {
		t.Errorf("wrote %q", got)
	}
	c.feed(recInit, recReplay, recToolUse, recSubagent, recText, recRateLimit, recResult)
	evs := c.drain()
	if got, want := kinds(evs), "step:t1 text:t1 usage:t1 turn_end:t1:completed"; got != want {
		t.Fatalf("events %q, want %q", got, want)
	}
	if evs[0].Step.Tool != "whisper" {
		t.Errorf("step %+v", evs[0].Step)
	}
	if evs[1].Text != "periwinkle Marigold" {
		t.Errorf("text %q (a subagent's text must not be the reply)", evs[1].Text)
	}
	end := evs[3]
	u := end.Usage
	if end.Text != "periwinkle Marigold" || u.Tokens() != 4+54+12033+12116 || u.ToolCalls != 1 || u.Turns != 2 {
		t.Errorf("turn end %q usage %+v", end.Text, u)
	}
	if u.CostKind != usage.CostAPIEquivalent {
		t.Errorf("cost kind %q, want api_equivalent for apiKeySource none", u.CostKind)
	}
	if u.Context != 2+12033+14 {
		t.Errorf("context %d, want the last main call's", u.Context)
	}
	if !c.Idle() {
		t.Error("not idle after the result")
	}
	// The next turn's init doesn't reset anything; its tool calls start at 0.
	send(t, c, "t2", "again")
	c.feed(recInit, recResult2)
	evs = c.drain()
	if evs[len(evs)-1].Usage.ToolCalls != 0 || evs[len(evs)-1].Usage.CostKind != usage.CostAPIEquivalent {
		t.Errorf("second turn usage %+v", evs[len(evs)-1].Usage)
	}
}

func TestClaudeHeldTurn(t *testing.T) {
	c := newTestClaude(t)
	send(t, c, "t1", "Count from 1 to 40.")
	if d := send(t, c, "t2", "Reply STEERED."); d != Queued {
		t.Fatalf("Send during a turn: %s, want queued", d)
	}
	if d := send(t, c, "t3", "Reply THIRD."); d != Queued {
		t.Fatalf("Send during a turn: %s, want queued", d)
	}
	// Held, not written: Claude Code merges queued messages into one turn.
	if n := len(c.out.lines()); n != 1 {
		t.Fatalf("%d lines written during the turn, want 1 (the rest held)", n)
	}
	c.feed(recInit, recResult)
	if got := c.out.lines(); len(got) != 2 || !strings.Contains(got[1], "STEERED") {
		t.Fatalf("after the first result wrote %q, want the held t2", got)
	}
	c.feed(recInit, recResult2)
	if got := c.out.lines(); len(got) != 3 || !strings.Contains(got[2], "THIRD") {
		t.Fatalf("after the second result wrote %q, want the held t3", got)
	}
	c.feed(recInit, recResult2)
	if got, want := kinds(c.drain()), "usage:t1 turn_end:t1:completed usage:t2 turn_end:t2:completed usage:t3 turn_end:t3:completed"; got != want {
		t.Errorf("events %q, want %q", got, want)
	}
	if !c.Idle() {
		t.Error("not idle")
	}
}

func TestClaudeInterrupt(t *testing.T) {
	c := newTestClaude(t)
	if err := c.Interrupt(context.Background()); err != nil {
		t.Fatalf("Interrupt idle: %v", err)
	}
	if got := c.out.lines(); got[0] != "" {
		t.Fatalf("Interrupt idle wrote %q", got)
	}
	send(t, c, "t1", "Write every number from 1 to 3000.")
	send(t, c, "t2", "held")
	if err := c.Compact(context.Background()); !errors.Is(err, ErrBusy) {
		t.Errorf("Compact during a turn: %v, want ErrBusy", err)
	}
	if err := c.Interrupt(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := c.out.lines()
	if len(got) != 2 || got[1] != `{"request":{"subtype":"interrupt"},"request_id":"interrupt-1","type":"control_request"}` {
		t.Fatalf("wrote %q, want the interrupt control request", got)
	}
	c.feed(recCtrlResp, recInterrupt, recAborted, recInit)
	if got, want := kinds(c.drain()), "usage:t2 turn_end:t2:interrupted usage:t1 turn_end:t1:interrupted"; got != want {
		t.Errorf("events %q, want %q (each turn ends once, interrupted; the held one never sent)", got, want)
	}
	if n := len(c.out.lines()); n != 2 {
		t.Errorf("the held turn was written after the interrupt")
	}
	if !c.Idle() {
		t.Error("not idle after the interrupt")
	}
	// A real failure is failed, with Claude Code's error.
	send(t, c, "t3", "loop")
	c.feed(recFailed)
	evs := c.drain()
	if e := evs[len(evs)-1]; e.Status != StatusFailed || e.Err != "Reached maximum number of turns" {
		t.Errorf("failed turn: %s %q", e.Status, e.Err)
	}
}

func TestClaudeCompact(t *testing.T) {
	c := newTestClaude(t)
	done := make(chan error, 1)
	go func() { done <- c.Compact(context.Background()) }()
	deadline := time.Now().Add(5 * time.Second)
	for len(c.out.lines()) < 1 || c.out.lines()[0] == "" {
		if time.Now().After(deadline) {
			t.Fatal("Compact wrote nothing")
		}
		time.Sleep(time.Millisecond)
	}
	if got := c.out.lines()[0]; got != `{"message":{"content":"/compact","role":"user"},"type":"user"}` {
		t.Errorf("wrote %q", got)
	}
	// A Send during the compaction waits for it.
	sent := make(chan Delivery, 1)
	go func() { d, _ := c.Send(context.Background(), Turn{ID: "t1", Text: "after"}); sent <- d }()
	time.Sleep(20 * time.Millisecond)
	if len(c.out.lines()) != 1 {
		t.Error("a turn was written behind the /compact")
	}
	c.feed(recCompacting, recInit, recBoundary, recCompactResult)
	if err := <-done; err != nil {
		t.Fatalf("Compact: %v", err)
	}
	if d := <-sent; d != Started {
		t.Errorf("Send after the compaction: %s", d)
	}
	evs := c.drain()
	if got := kinds(evs); got != "compacted" {
		t.Fatalf("events %q, want one compacted and no turn end", got)
	}
	if u := evs[0].Usage; u == nil || u.InputTokens != 1733 || u.OutputTokens != 547 {
		t.Errorf("compaction usage %+v", u)
	}
	// An automatic compaction during a turn: compacted, the turn goes on.
	c.feed(recBoundary, recResult2)
	if got := kinds(c.drain()); got != "compacted usage:t1 turn_end:t1:completed" {
		t.Errorf("auto compaction: %q", got)
	}
}

func TestClaudeControlRequestRefused(t *testing.T) {
	c := newTestClaude(t)
	c.feed(recPermission)
	var m map[string]any
	if err := json.Unmarshal([]byte(c.out.lines()[0]), &m); err != nil {
		t.Fatal(err)
	}
	r, _ := m["response"].(map[string]any)
	if m["type"] != "control_response" || r["subtype"] != "error" || r["request_id"] != "req-7" {
		t.Errorf("answered %v", m)
	}
}

func TestClaudeRightsAndExit(t *testing.T) {
	c := newTestClaude(t)
	if _, err := c.Send(context.Background(), Turn{ID: "r", Text: "x", Tools: map[string]bool{"Bash": false}}); !errors.Is(err, ErrRightsPerTurn) {
		t.Errorf("per-turn tools: %v, want ErrRightsPerTurn", err)
	}
	if c := newClaude().Capabilities(); c != (Capabilities{Subagents: true}) {
		t.Errorf("capabilities %+v", c)
	}
	send(t, c, "t1", "x")
	send(t, c, "t2", "y")
	c.turns.Fail("the process exited")
	c.turns.Exit(1, "boom", c.SessionID())
	if got := kinds(c.drain()); got != "usage:t1 turn_end:t1:failed usage:t2 turn_end:t2:failed exited" {
		t.Errorf("exit: %q", got)
	}
	if _, err := c.Send(context.Background(), Turn{ID: "t3", Text: "z"}); !errors.Is(err, ErrExited) {
		t.Errorf("Send after exit: %v", err)
	}
	if f, ok := Lookup(Claude); !ok || f().Capabilities() != claudeCaps {
		t.Error("claude adapter not registered")
	}
}
