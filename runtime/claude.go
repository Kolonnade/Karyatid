package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/Kolonnade/Karyatid/detect"
	"github.com/Kolonnade/Karyatid/usage"
)

// The Claude Code adapter: one `claude -p --input-format stream-json
// --output-format stream-json` process holding one session. A turn is a user
// message on stdin and ends at the `result` line it causes; the stream in
// between is the one-shot stream-json, so steps come from
// StepExtractor.Feed.
//
// What the stream doesn't make obvious (Claude Code 2.1.346):
//
//   - Messages written while a turn runs are queued by Claude Code, but
//     two or more of them are merged into ONE user message with one
//     `result` ("SECOND\nTHIRD"). And an interrupt does not cancel what is
//     queued (`still_queued` is empty, the queued message runs after the
//     interrupted turn, with or without "cancelQueued"). Both break the
//     contract's "one turn end per turn" and "waiting turns end
//     interrupted and never start", so this adapter holds a message sent
//     during a turn (Turns.Hold) and writes it at the turn's `result`:
//     Claude Code never has more than the running turn in hand.
//     NativeQueue is therefore false.
//   - The `/compact` result has zero `usage` but its
//     `model_usage_since_last_result` carries the compaction's own tokens;
//     they go on the compacted event and never into a turn.
func init() {
	Register(Claude, func() Runtime { return newClaude() })
}

// claudeCaps: no steering (a message during a turn runs as the next
// turn), held for the boundary (see above), rights per turn need a
// restart, subagents run in the process (Agent), one process per session.
var claudeCaps = Capabilities{Steer: false, NativeQueue: false, RightsPerTurn: false, Subagents: true}

type claude struct {
	turns *Turns

	mu   sync.Mutex
	spec Spec
	proc *Process
	w    *LineWriter
	sid  string
	// compactDone is non-nil while a /compact is in flight: its result is
	// the compaction's, not a turn's. Closed when it ends.
	compactDone chan struct{}
	readDone    chan struct{}
	// interrupted is the turn an interrupt was sent for, so its
	// error_during_execution result ends it interrupted, not failed.
	interrupted string
	reqN        int
	// turnMu makes Send's Begin-or-Hold and the reader's End one step
	// each: without it a turn could be held just after the running one
	// ended, and wait forever. Order: mu, then turnMu.
	turnMu sync.Mutex

	// The running turn's accumulators (reader goroutine only).
	keySource string
	toolCalls int
	context   int64
}

func newClaude() *claude { return &claude{turns: NewTurns(256)} }

func (c *claude) Capabilities() Capabilities { return claudeCaps }
func (c *claude) Events() <-chan Event       { return c.turns.Events() }
func (c *claude) Idle() bool                 { return c.turns.Idle() }

func (c *claude) SessionID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sid
}

// claudeArgs builds the process's arguments and the environment it needs
// after the scrub from Build, so the flags, tool lists, settings,
// MCP config (bearer MCPSecret, a 0600 file in StateDir), permission rules
// and subagent model are exactly a one-shot run's. It returns the session
// id the process will hold.
func claudeArgs(spec *Spec, bin string) (args, env []string, sid string, err error) {
	inv, err := Build(Claude, bin, spec.Job())
	if err != nil {
		return nil, nil, "", err
	}
	args = slices.Clone(inv.Args)
	// Build starts with -p <prompt>; the prompt is empty (turns carry it).
	if len(args) < 2 || args[0] != "-p" {
		return nil, nil, "", fmt.Errorf("claude: unexpected one-shot arguments %q", args)
	}
	args = append([]string{"-p", "--input-format", "stream-json", "--replay-user-messages"}, args[2:]...)
	if spec.ResumeID != "" {
		sid = spec.ResumeID // Build added --resume
	} else {
		sid = spec.SessionID
		if sid == "" {
			sid = NewSessionID()
		}
		args = append(args, "--session-id", sid)
	}
	return args, inv.Env, sid, nil
}

func (c *claude) Start(ctx context.Context, spec Spec) error {
	c.mu.Lock()
	if c.proc != nil {
		c.mu.Unlock()
		return ErrStarted
	}
	spec.Runtime = Claude
	bin := spec.Bin
	if bin == "" {
		bin = (&detect.Detector{}).Bin(Claude)
	}
	args, env, sid, err := claudeArgs(&spec, bin)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	c.spec = spec
	c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	p, err := StartProcess(&c.spec, bin, args, env, true)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.proc, c.w, c.sid = p, NewLineWriter(p.Stdin), sid
	c.readDone = make(chan struct{})
	c.mu.Unlock()
	// Claude Code prints nothing until the first line on stdin: it can
	// take a turn now. A start that fails (a bad flag, no login) shows as
	// the exit, failing the first turn with the stderr tail.
	go c.read()
	return nil
}

// read maps the stream onto events until the process exits.
func (c *claude) read() {
	defer close(c.readDone)
	ext := c.spec.Extractor()
	_ = ReadLines(c.proc.Stdout, func(line []byte) {
		for _, st := range ext.Feed(line) {
			c.turns.Emit(Event{Kind: KindStep, TurnID: c.turns.Running(), Step: st})
		}
		c.handle(line)
	})
	err := c.proc.Err()
	reason := ""
	if err != nil {
		reason = fmt.Sprintf("%v: %s", err, c.proc.StderrTail())
	} else if c.turns.Running() != "" {
		reason = c.proc.StderrTail()
	}
	c.turns.Fail(strings.TrimSpace("the process exited " + reason))
	c.turns.Exit(c.proc.ExitCode(), reason, c.SessionID())
}

// claudeLine is what the adapter reads from a stream-json line (steps are
// the extractor's).
type claudeLine struct {
	Type         string          `json:"type"`
	Subtype      string          `json:"subtype"`
	SessionID    string          `json:"session_id"`
	APIKeySource string          `json:"apiKeySource"`
	ParentToolID *string         `json:"parent_tool_use_id"`
	Message      json.RawMessage `json:"message"`
	Result       string          `json:"result"`
	IsError      bool            `json:"is_error"`
	Errors       []string        `json:"errors"`
	Terminal     string          `json:"terminal_reason"`
	RequestID    string          `json:"request_id"`
}

// handle processes one line (the reader goroutine).
func (c *claude) handle(line []byte) {
	var m claudeLine
	if json.Unmarshal(line, &m) != nil {
		return
	}
	if m.SessionID != "" {
		c.mu.Lock()
		c.sid = m.SessionID
		c.mu.Unlock()
	}
	switch m.Type {
	case "system":
		switch m.Subtype {
		case "init":
			// Comes at every turn (and after a compaction): never reset
			// per-process state here.
			if m.APIKeySource != "" {
				c.keySource = m.APIKeySource
			}
		case "compact_boundary":
			// A compaction Claude Code started on its own (--autocompact)
			// during a turn. A /compact Compact sent reports at its result.
			c.mu.Lock()
			manual := c.compactDone != nil
			c.mu.Unlock()
			if !manual {
				c.turns.Emit(Event{Kind: KindCompacted})
			}
		}
	case "assistant":
		c.assistant(m)
	case "control_request":
		// Claude Code asking its host something (a permission prompt, an
		// elicitation). It runs with --permission-prompts none, so none
		// should come; refuse any rather than leave the turn waiting.
		_ = c.write(map[string]any{"type": "control_response", "response": map[string]any{
			"subtype": "error", "request_id": m.RequestID, "error": "this host answers no control requests"}})
	case "result":
		c.result(m, line)
	}
}

func (c *claude) assistant(m claudeLine) {
	var msg struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Usage struct {
			Input      int64 `json:"input_tokens"`
			Output     int64 `json:"output_tokens"`
			CacheRead  int64 `json:"cache_read_input_tokens"`
			CacheWrite int64 `json:"cache_creation_input_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(m.Message, &msg) != nil {
		return
	}
	var text []string
	for _, b := range msg.Content {
		switch b.Type {
		case "tool_use":
			c.toolCalls++
		case "text":
			if b.Text != "" {
				text = append(text, b.Text)
			}
		}
	}
	if m.ParentToolID != nil && *m.ParentToolID != "" {
		return // a subagent's message: its tool calls count, its text isn't the reply
	}
	if u := msg.Usage; u.Input+u.Output+u.CacheRead+u.CacheWrite > 0 {
		c.context = u.Input + u.CacheRead + u.CacheWrite + u.Output
	}
	if len(text) > 0 {
		c.turns.Emit(Event{Kind: KindText, TurnID: c.turns.Running(), Text: strings.Join(text, "\n")})
	}
}

func (c *claude) result(m claudeLine, line []byte) {
	u := claudeTurnUsage(line)
	u.ToolCalls, u.Context = c.toolCalls, c.context
	u.CostKind = usage.ClaudeCostKind(u, c.keySource)
	c.toolCalls, c.context = 0, 0

	c.mu.Lock()
	done := c.compactDone
	running := c.turns.Running()
	if done != nil && running == "" {
		// The /compact's result: not a turn.
		c.compactDone = nil
		c.mu.Unlock()
		if m.Subtype != "success" {
			c.spec.logf("claude: /compact ended %s: %s", m.Subtype, claudeErr(m))
		}
		u.ToolCalls, u.Context = 0, 0
		c.turns.Emit(Event{Kind: KindCompacted, Usage: u})
		close(done)
		return
	}
	interrupted := c.interrupted != "" && c.interrupted == running
	if interrupted {
		c.interrupted = ""
	}
	c.mu.Unlock()

	var status Status
	errText := ""
	switch {
	case m.Subtype == "success" && !m.IsError:
		status = StatusCompleted
	case interrupted || strings.HasPrefix(m.Terminal, "aborted"):
		status = StatusInterrupted
	default:
		status, errText = StatusFailed, claudeErr(m)
	}
	// c.w is set before the reader starts and never changes; c.mu is not
	// taken under turnMu.
	c.turnMu.Lock()
	defer c.turnMu.Unlock()
	if next := c.turns.End(status, m.Result, errText, u); next != nil {
		if err := c.w.Write(claudeUser(next.Text)); err != nil {
			c.spec.logf("claude: sending held turn %s: %v", next.ID, err)
		}
	}
}

// claudeUser is a user message line.
func claudeUser(text string) map[string]any {
	return map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": text}}
}

func claudeErr(m claudeLine) string {
	switch {
	case len(m.Errors) > 0:
		return strings.Join(m.Errors, "; ")
	case m.IsError && m.Result != "":
		return m.Result
	}
	return m.Subtype
}

// claudeTurnUsage is one turn's usage from its `result` line:
// model_usage_since_last_result (per model, subagents included, with
// Claude Code's own cost) or, without it, `usage` (the main model's).
// Never `modelUsage` or `total_cost_usd`: those are the session's running
// totals, carried across --resume (usage.FromClaude reads them for
// one-shot runs).
func claudeTurnUsage(line []byte) *usage.Usage {
	var r struct {
		Turns int `json:"num_turns"`
		Usage struct {
			Input      int64 `json:"input_tokens"`
			Output     int64 `json:"output_tokens"`
			CacheRead  int64 `json:"cache_read_input_tokens"`
			CacheWrite int64 `json:"cache_creation_input_tokens"`
			Details    struct {
				Thinking int64 `json:"thinking_tokens"`
			} `json:"output_tokens_details"`
		} `json:"usage"`
		Since map[string]struct {
			Input      int64    `json:"inputTokens"`
			Output     int64    `json:"outputTokens"`
			CacheRead  int64    `json:"cacheReadInputTokens"`
			CacheWrite int64    `json:"cacheCreationInputTokens"`
			Thinking   int64    `json:"thinkingTokens"`
			Cost       *float64 `json:"costUSD"`
		} `json:"model_usage_since_last_result"`
	}
	u := &usage.Usage{Runtime: Claude}
	if json.Unmarshal(line, &r) != nil {
		return u
	}
	u.Turns = r.Turns
	if len(r.Since) == 0 {
		u.InputTokens, u.OutputTokens = r.Usage.Input, r.Usage.Output
		u.CacheReadTokens, u.CacheWriteTokens = r.Usage.CacheRead, r.Usage.CacheWrite
		u.ReasoningTokens = r.Usage.Details.Thinking
		return u
	}
	names := make([]string, 0, len(r.Since))
	for n := range r.Since {
		names = append(names, n)
	}
	slices.Sort(names) // a stable Model when costs tie
	best := -1.0
	var cost float64
	priced := false
	for _, n := range names {
		mu := r.Since[n]
		u.InputTokens += mu.Input
		u.OutputTokens += mu.Output
		u.CacheReadTokens += mu.CacheRead
		u.CacheWriteTokens += mu.CacheWrite
		u.ReasoningTokens += mu.Thinking
		c := 0.0
		if mu.Cost != nil {
			c, priced = *mu.Cost, true
			cost += c
		}
		if c > best {
			best, u.Model = c, n
		}
	}
	if priced {
		u.CostUSD = &cost
	}
	return u
}

func (c *claude) write(v any) error {
	c.mu.Lock()
	w := c.w
	c.mu.Unlock()
	if w == nil {
		return ErrNotStarted
	}
	return w.Write(v)
}

// startedLocked: c.mu held.
func (c *claude) startedLocked() error {
	if c.w == nil {
		return ErrNotStarted
	}
	if c.turns.Exited() || (c.proc != nil && c.proc.Exited()) {
		return ErrExited
	}
	return nil
}

func (c *claude) Send(ctx context.Context, t Turn) (Delivery, error) {
	if NeedsRestart(claudeCaps, t) {
		c.mu.Lock()
		err := c.startedLocked()
		c.mu.Unlock()
		if err != nil {
			return 0, err
		}
		return 0, ErrRightsPerTurn
	}
	for {
		c.mu.Lock()
		if err := c.startedLocked(); err != nil {
			c.mu.Unlock()
			return 0, err
		}
		if done := c.compactDone; done != nil {
			// A turn written now would sit behind the /compact, where an
			// interrupt meant for it would stop the compaction. Wait.
			readDone := c.readDone
			c.mu.Unlock()
			select {
			case <-done:
				continue
			case <-readDone:
				return 0, ErrExited
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		defer c.mu.Unlock()
		c.turnMu.Lock()
		defer c.turnMu.Unlock()
		if c.turns.Begin(t.ID) {
			return Started, c.w.Write(claudeUser(t.Text))
		}
		// Held for the boundary, not written: see the note at the top on
		// merged queued messages.
		c.turns.Hold(t)
		return Queued, nil
	}
}

func (c *claude) Interrupt(ctx context.Context) error {
	c.mu.Lock()
	if err := c.startedLocked(); err != nil {
		c.mu.Unlock()
		return err
	}
	running := c.turns.Running()
	if running == "" {
		c.mu.Unlock()
		return nil
	}
	c.interrupted = running
	c.reqN++
	id := fmt.Sprintf("interrupt-%d", c.reqN)
	c.mu.Unlock()
	// Held turns never reach Claude Code: end them here. Then the control
	// request (SIGINT would end the process); the running turn's result
	// follows in 10-20 ms as error_during_execution.
	c.turnMu.Lock()
	defer c.turnMu.Unlock()
	c.turns.DropWaiting(StatusInterrupted, "")
	return c.w.Write(map[string]any{"type": "control_request", "request_id": id,
		"request": map[string]any{"subtype": "interrupt"}})
}

func (c *claude) Compact(ctx context.Context) error {
	c.mu.Lock()
	if err := c.startedLocked(); err != nil {
		c.mu.Unlock()
		return err
	}
	if c.compactDone != nil || !c.turns.Idle() {
		c.mu.Unlock()
		return ErrBusy
	}
	done := make(chan struct{})
	c.compactDone = done
	readDone := c.readDone
	err := c.w.Write(claudeUser("/compact"))
	if err != nil {
		c.compactDone = nil
	}
	c.mu.Unlock()
	if err != nil {
		return err
	}
	select {
	case <-done:
		return nil
	case <-readDone:
		return ErrExited
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *claude) Stop(ctx context.Context) error {
	c.mu.Lock()
	p := c.proc
	done := c.compactDone
	c.mu.Unlock()
	if p == nil {
		return ErrNotStarted
	}
	_ = c.turns.WaitIdle(ctx)
	if done != nil {
		select {
		case <-done:
		case <-p.Done():
		case <-ctx.Done():
		}
	}
	// Closing stdin at a turn boundary exits 0 in 0.2-0.3 s.
	err := p.Stop(ctx, p.Stdin.Close)
	<-c.readDone
	return err
}
