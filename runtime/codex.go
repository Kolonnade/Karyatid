package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kolonnade/Karyatid/codexhome"
	"github.com/Kolonnade/Karyatid/usage"
)

// The Codex adapter keeps one `codex app-server` process with one thread:
// JSON-RPC 2.0 over stdio, one object per line. The thread gets the settings
// a one-shot codex exec run's profile has (codexThreadSettings): the system
// prompt as developerInstructions, the app's MCP server with the bearer in
// Spec.TokenEnv, the user's MCP servers and ChatGPT apps off, approvals never
// asked, Codex's own sandbox off under the outer one.
//
// A message during a turn steers it (turn/steer). A compaction runs as a
// Codex turn of its own, which the adapter swallows. Usage arrives per
// model call (thread/tokenUsage/updated "last") and is summed per turn.
// The app server can hold many threads (SharedProcess); this adapter runs
// one per process, as the contract has it.

func init() {
	Register(Codex, func() Runtime { return newCodex() })
}

func newCodex() *codex {
	return &codex{turns: NewTurns(256), pending: map[string]*rpcCall{}, acc: map[string]*codexTurnAcc{}}
}

type codex struct {
	turns *Turns
	// sendMu serializes Send, so a message during a turn always sees the
	// running turn's Codex id.
	sendMu sync.Mutex

	mu       sync.Mutex
	spec     Spec
	proc     *Process
	w        *LineWriter
	stdin    io.Closer // closing it stops the server
	started  bool
	readDone chan struct{}
	mirror   string // CODEX_HOME the process runs with
	nextID   int64
	pending  map[string]*rpcCall
	thread   string // the thread (session) id
	model    string // the thread's model, as the server reports it
	// cur is the Codex id of the running turn ("" until turn/start
	// answers or turn/started arrives).
	cur string
	// interrupting: Interrupt was called for the running turn.
	interrupting bool
	// compacting is closed when the compaction Compact asked for ends.
	compacting chan struct{}
	acc        map[string]*codexTurnAcc // per Codex turn id
	// total is the thread's running token total from the last usage
	// update (haveTotal: one has come; a fresh thread starts at zero).
	total     codexTokens
	haveTotal bool
}

// codexTurnAcc is what one Codex turn has reported so far.
type codexTurnAcc struct {
	u usage.Usage
	// final is the last final answer (or message without a phase), last
	// the last message of any phase (commentary before a tool call).
	final, last string
	tools       int
}

func (c *codex) Capabilities() Capabilities {
	return Capabilities{Steer: true, Subagents: false, SharedProcess: true}
}
func (c *codex) Events() <-chan Event { return c.turns.Events() }
func (c *codex) Idle() bool           { return c.turns.Idle() }

func (c *codex) SessionID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.thread
}

// JSON-RPC.

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *rpcError) Error() string { return fmt.Sprintf("%s (%d)", e.Message, e.Code) }

type rpcMsg struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *rpcError       `json:"error,omitempty"`
}

type rpcReply struct {
	result json.RawMessage
	err    error
}

// rpcCall is a request waiting for its answer; hook runs on the reader
// goroutine with the result (see call).
type rpcCall struct {
	ch   chan rpcReply
	hook func(json.RawMessage)
}

// Start launches `codex app-server`, initializes it and starts the thread
// (or resumes Spec.ResumeID).
func (c *codex) Start(ctx context.Context, spec Spec) error {
	if err := spec.Job().check(); err != nil {
		return err
	}
	c.mu.Lock()
	if c.started {
		c.mu.Unlock()
		return ErrStarted
	}
	c.started = true
	c.mu.Unlock()

	bin := spec.Bin
	if bin == "" {
		p, err := exec.LookPath("codex")
		if err != nil {
			return fmt.Errorf("codex: %w", err)
		}
		bin = p
	}
	if spec.CodexHome == "" {
		spec.CodexHome = codexhome.Dir(spec.Home, nil) // from this process's own CODEX_HOME
	}
	mirror := spec.CodexEnvHome
	if mirror == "" && spec.CodexHome != "" && spec.StateDir != "" {
		// Normally the caller links it (and confines the process with it);
		// otherwise a mirror in the process's state folder.
		m := filepath.Join(spec.StateDir, "codex-home")
		if err := (codexhome.Mirror{Real: spec.CodexHome, Dir: m}).Link(); err != nil {
			return fmt.Errorf("codex: linking CODEX_HOME: %w", err)
		}
		mirror, spec.CodexEnvHome = m, m
	}
	env := []string{spec.tokenEnv() + "=" + spec.MCPSecret}
	if mirror != "" {
		env = append(env, "CODEX_HOME="+mirror)
	}
	p, err := StartProcess(&spec, bin, []string{"app-server"}, env, true)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.spec, c.proc, c.mirror = spec, p, mirror
	c.mu.Unlock()
	c.attach(p.Stdin, p.Stdout)

	if err := c.handshake(ctx); err != nil {
		_ = p.Stop(context.Background(), p.Stdin.Close)
		<-c.readDone
		if tail := p.StderrTail(); tail != "" {
			return fmt.Errorf("%w: %s", err, tail)
		}
		return err
	}
	return nil
}

// attach starts the reader on the server's stdout, writing to its stdin.
// Split from Start so tests drive the adapter over pipes.
func (c *codex) attach(in io.WriteCloser, out io.Reader) {
	c.mu.Lock()
	c.w, c.stdin = NewLineWriter(in), in
	c.readDone = make(chan struct{})
	c.started = true
	c.mu.Unlock()
	go c.read(out)
}

func (c *codex) handshake(ctx context.Context) error {
	if _, err := c.call(ctx, "initialize", map[string]any{
		"clientInfo":   map[string]any{"name": c.spec.clientName(), "title": c.spec.clientName(), "version": "1"},
		"capabilities": map[string]any{"experimentalApi": true},
	}, nil); err != nil {
		return fmt.Errorf("codex app-server initialize: %w", err)
	}
	if err := c.notify("initialized", nil); err != nil {
		return err
	}
	c.mu.Lock()
	spec := c.spec
	c.mu.Unlock()
	ts := codexThreadSettings(spec.Job())
	params := map[string]any{"cwd": spec.Dir(), "approvalPolicy": "never", "sandbox": ts.Sandbox, "config": ts.Config}
	if m := strings.TrimSpace(spec.Model); m != "" {
		params["model"] = m
	}
	if spec.System != "" {
		params["developerInstructions"] = spec.System
	}
	method := "thread/start"
	if spec.ResumeID != "" {
		// Full-history hydration is deprecated; the turns aren't needed.
		method = "thread/resume"
		params["threadId"], params["excludeTurns"] = spec.ResumeID, true
	}
	res, err := c.call(ctx, method, params, nil)
	if err != nil {
		return fmt.Errorf("codex app-server %s: %w", method, err)
	}
	var r struct {
		Thread struct {
			ID string `json:"id"`
		} `json:"thread"`
		Model   string          `json:"model"`
		Sandbox json.RawMessage `json:"sandbox"`
	}
	if json.Unmarshal(res, &r) != nil || r.Thread.ID == "" {
		return fmt.Errorf("codex app-server %s: no thread id in %s", method, excerptJSON(res))
	}
	c.mu.Lock()
	c.thread, c.model = r.Thread.ID, r.Model
	if spec.ResumeID == "" {
		c.haveTotal = true // a new thread's total starts at zero
	}
	c.mu.Unlock()
	spec.logf("codex: %s %s (model %s, sandbox %s)", method, r.Thread.ID, r.Model, r.Sandbox)
	return nil
}

// call sends a request and waits for its answer. hook, when set, runs on
// the reader goroutine with the result before any later message is read,
// so state the next notifications depend on is in place.
func (c *codex) call(ctx context.Context, method string, params any, hook func(json.RawMessage)) (json.RawMessage, error) {
	c.mu.Lock()
	if c.w == nil {
		c.mu.Unlock()
		return nil, ErrNotStarted
	}
	c.nextID++
	n := c.nextID
	id := strconv.FormatInt(n, 10)
	ch := make(chan rpcReply, 1)
	c.pending[id] = &rpcCall{ch: ch, hook: hook}
	w, done := c.w, c.readDone
	c.mu.Unlock()
	msg := map[string]any{"jsonrpc": "2.0", "id": n, "method": method}
	if params != nil {
		msg["params"] = params
	}
	if err := w.Write(msg); err != nil {
		c.drop(id)
		return nil, err
	}
	select {
	case r := <-ch:
		return r.result, r.err
	case <-done:
		// The reader fails pending calls when the server exits; take
		// that answer if it raced with done.
		select {
		case r := <-ch:
			return r.result, r.err
		default:
			return nil, ErrExited
		}
	case <-ctx.Done():
		c.drop(id)
		return nil, ctx.Err()
	}
}

func (c *codex) drop(id string) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}

func (c *codex) notify(method string, params any) error {
	c.mu.Lock()
	w := c.w
	c.mu.Unlock()
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		msg["params"] = params
	}
	return w.Write(msg)
}

func (c *codex) reply(id json.RawMessage, result any, rerr *rpcError) {
	c.mu.Lock()
	w := c.w
	c.mu.Unlock()
	msg := map[string]any{"jsonrpc": "2.0", "id": id}
	if rerr != nil {
		msg["error"] = rerr
	} else {
		msg["result"] = result
	}
	_ = w.Write(msg)
}

// read maps the server's messages onto events until its stdout ends.
func (c *codex) read(out io.Reader) {
	defer close(c.readDone)
	_ = ReadLines(out, func(line []byte) {
		var m rpcMsg
		if json.Unmarshal(line, &m) != nil {
			return
		}
		hasID := len(m.ID) > 0 && string(m.ID) != "null"
		switch {
		case hasID && m.Method != "":
			c.serverRequest(m)
		case hasID:
			c.deliver(m)
		case m.Method != "":
			c.notification(m.Method, m.Params)
		}
	})
	c.exited()
}

// exited fails what waits on the server, repairs the CODEX_HOME mirror and
// emits the exit.
func (c *codex) exited() {
	c.mu.Lock()
	pending := c.pending
	c.pending = map[string]*rpcCall{}
	p, spec, mirror := c.proc, c.spec, c.mirror
	if c.compacting != nil {
		close(c.compacting)
		c.compacting = nil
	}
	c.mu.Unlock()
	for _, pc := range pending {
		pc.ch <- rpcReply{err: ErrExited}
	}
	code, reason := 0, ""
	if p != nil {
		if err := p.Err(); err != nil {
			reason = fmt.Sprintf("%v: %s", err, p.StderrTail())
		}
		code = p.ExitCode()
	}
	if mirror != "" && spec.CodexHome != "" {
		// A token Codex refreshed in the mirror reaches the user's own
		// CODEX_HOME, as after one-shot runs.
		if err := (codexhome.Mirror{Real: spec.CodexHome, Dir: mirror}).Relink(); err != nil {
			spec.logf("codex: relinking CODEX_HOME: %v", err)
		}
	}
	c.turns.Fail("the process exited " + strings.TrimSpace("early "+reason))
	c.turns.Exit(code, reason, c.SessionID())
}

func (c *codex) deliver(m rpcMsg) {
	id := strings.Trim(string(m.ID), `"`)
	c.mu.Lock()
	pc, ok := c.pending[id]
	delete(c.pending, id)
	c.mu.Unlock()
	if !ok {
		return
	}
	if m.Error != nil {
		pc.ch <- rpcReply{err: m.Error}
		return
	}
	if pc.hook != nil {
		pc.hook(m.Result)
	}
	pc.ch <- rpcReply{result: m.Result}
}

// serverRequest answers what the server asks of its client. With
// approvalPolicy never none come; any that does is declined, so a
// turn never waits on an answer nobody gives.
func (c *codex) serverRequest(m rpcMsg) {
	c.spec.logf("codex: declining server request %s", m.Method)
	switch m.Method {
	case "item/commandExecution/requestApproval", "item/fileChange/requestApproval":
		c.reply(m.ID, map[string]any{"decision": "decline"}, nil)
	case "execCommandApproval", "applyPatchApproval":
		c.reply(m.ID, map[string]any{"decision": "denied"}, nil)
	case "mcpServer/elicitation/request":
		c.reply(m.ID, map[string]any{"action": "decline"}, nil)
	case "item/tool/requestUserInput":
		c.reply(m.ID, map[string]any{"answers": map[string]any{}}, nil)
	case "item/permissions/requestApproval":
		c.reply(m.ID, map[string]any{"permissions": map[string]any{}}, nil)
	default:
		c.reply(m.ID, nil, &rpcError{Code: -32601, Message: "this client does not handle " + m.Method})
	}
}

// Notifications.

type codexItem struct {
	ID        string          `json:"id"`
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	Phase     string          `json:"phase"`
	Command   string          `json:"command"`
	Server    string          `json:"server"`
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments"`
	Query     string          `json:"query"`
	Changes   []struct {
		Path string `json:"path"`
	} `json:"changes"`
}

type codexTokens struct {
	Input      int64 `json:"inputTokens"`
	Cached     int64 `json:"cachedInputTokens"`
	CacheWrite int64 `json:"cacheWriteInputTokens"`
	Output     int64 `json:"outputTokens"`
	Reasoning  int64 `json:"reasoningOutputTokens"`
}

func (c *codex) notification(method string, raw json.RawMessage) {
	var p struct {
		ThreadID string `json:"threadId"`
		TurnID   string `json:"turnId"`
		Turn     struct {
			ID     string      `json:"id"`
			Status string      `json:"status"`
			Error  *rpcError   `json:"error"`
			Items  []codexItem `json:"items"`
		} `json:"turn"`
		Item       codexItem `json:"item"`
		TokenUsage struct {
			Last  codexTokens `json:"last"`
			Total codexTokens `json:"total"`
		} `json:"tokenUsage"`
		// mcpServer/startupStatus/updated
		Name   string `json:"name"`
		Status any    `json:"status"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return
	}
	c.mu.Lock()
	thread := c.thread
	c.mu.Unlock()
	if p.ThreadID != "" && thread != "" && p.ThreadID != thread {
		return // another thread's (a shared server)
	}
	switch method {
	case "turn/started":
		c.mu.Lock()
		if c.compacting == nil && c.cur == "" && c.turns.Running() != "" {
			c.cur = p.Turn.ID
		}
		c.mu.Unlock()
	case "item/started":
		c.itemStarted(p.TurnID, p.Item)
	case "item/completed":
		c.itemCompleted(p.TurnID, p.Item)
	case "thread/tokenUsage/updated":
		c.mu.Lock()
		c.addUsage(p.TurnID, p.TokenUsage.Last, p.TokenUsage.Total)
		c.mu.Unlock()
	case "turn/completed":
		c.turnCompleted(p.Turn.ID, p.Turn.Status, p.Turn.Error, p.Turn.Items)
	case "mcpServer/startupStatus/updated":
		b, _ := json.Marshal(p.Status)
		c.spec.logf("codex: MCP server %s: %s", p.Name, b)
	case "error":
		c.spec.logf("codex: error notification: %s", excerptJSON(raw))
	}
}

// addUsage adds one thread/tokenUsage/updated to its turn; c.mu held.
//
// The turn's usage is the growth of the thread's running total, not the
// sum of "last" (one model call): after turn/interrupt Codex sends the
// interrupted turn an update whose "last" repeats the previous turn's
// call with the total unchanged, which summing "last" would count
// twice. Without a total to diff from (a resumed thread before its first
// update) or if the total shrank, "last" stands in.
func (c *codex) addUsage(turnID string, last, total codexTokens) {
	d := last
	if c.haveTotal && total.Input >= c.total.Input && total.Output >= c.total.Output &&
		total.Cached >= c.total.Cached && total.CacheWrite >= c.total.CacheWrite {
		d = codexTokens{Input: total.Input - c.total.Input, Cached: total.Cached - c.total.Cached,
			CacheWrite: total.CacheWrite - c.total.CacheWrite, Output: total.Output - c.total.Output,
			Reasoning: max(0, total.Reasoning-c.total.Reasoning)}
	}
	c.total, c.haveTotal = total, true
	if d.Input+d.Output == 0 {
		return
	}
	a := c.accFor(turnID)
	// Input includes the cached part (as usage.FromCodex reads exec --json).
	a.u.InputTokens += max(0, d.Input-d.Cached-d.CacheWrite)
	a.u.CacheReadTokens += d.Cached
	a.u.CacheWriteTokens += d.CacheWrite
	a.u.OutputTokens += d.Output
	a.u.ReasoningTokens += d.Reasoning
	a.u.Turns++
	// The next turn reads this call's context again.
	a.u.Context = last.Input + last.Output
}

// accFor is turn id's accumulator; c.mu held.
func (c *codex) accFor(turnID string) *codexTurnAcc {
	a := c.acc[turnID]
	if a == nil {
		a = &codexTurnAcc{}
		c.acc[turnID] = a
	}
	return a
}

func (c *codex) itemStarted(turnID string, it codexItem) {
	var name string
	var input map[string]json.RawMessage
	switch it.Type {
	case "commandExecution":
		raw, _ := json.Marshal(it.Command)
		name, input = "command_execution", map[string]json.RawMessage{"command": raw}
	case "mcpToolCall":
		name, input = it.Tool, ToolInput(it.Arguments)
		if it.Server != "" && it.Tool != "" {
			name = it.Server + ":" + it.Tool
		}
	case "fileChange":
		name, input = "edit", map[string]json.RawMessage{}
		if len(it.Changes) > 0 {
			raw, _ := json.Marshal(it.Changes[0].Path)
			input["path"] = raw
		}
	case "webSearch":
		raw, _ := json.Marshal(it.Query)
		name, input = "web_search", map[string]json.RawMessage{"query": raw}
	case "dynamicToolCall":
		name, input = it.Tool, ToolInput(it.Arguments)
	default:
		return
	}
	c.mu.Lock()
	c.accFor(turnID).tools++
	ext := c.spec.Extractor()
	c.mu.Unlock()
	if st, ok := ext.ToolStep(it.ID, name, input, ""); ok {
		c.turns.Emit(Event{Kind: KindStep, TurnID: c.turns.Running(), Step: st})
	}
}

func (c *codex) itemCompleted(turnID string, it codexItem) {
	switch it.Type {
	case "agentMessage":
		if strings.TrimSpace(it.Text) == "" {
			return
		}
		c.mu.Lock()
		a := c.accFor(turnID)
		a.last = it.Text
		if it.Phase != "commentary" {
			a.final = it.Text
		}
		compaction := c.compacting != nil
		c.mu.Unlock()
		if !compaction {
			c.turns.Emit(Event{Kind: KindText, TurnID: c.turns.Running(), Text: it.Text})
		}
	case "contextCompaction":
		c.mu.Lock()
		explicit := c.compacting != nil
		c.mu.Unlock()
		if !explicit && c.turns.Running() != "" {
			// Codex compacted on its own during a turn.
			c.turns.Emit(Event{Kind: KindCompacted})
		}
	}
}

func (c *codex) turnCompleted(turnID, status string, terr *rpcError, items []codexItem) {
	c.mu.Lock()
	a := c.acc[turnID]
	delete(c.acc, turnID)
	if a == nil {
		a = &codexTurnAcc{}
	}
	running := c.turns.Running()
	if c.compacting != nil && running == "" {
		// The compaction Compact asked for: a turn to Codex, not to us.
		done := c.compacting
		c.compacting = nil
		c.mu.Unlock()
		u := a.u
		c.turns.Emit(Event{Kind: KindCompacted, Usage: &u})
		close(done)
		return
	}
	if running == "" || (c.cur != "" && turnID != c.cur) {
		c.mu.Unlock()
		c.spec.logf("codex: turn/completed for turn %s that isn't running (%s)", turnID, status)
		return
	}
	interrupted := c.interrupting
	c.cur, c.interrupting = "", false
	spec, model, thread, mirror := c.spec, c.model, c.thread, c.mirror
	c.mu.Unlock()

	reply := a.final
	for _, it := range items {
		if it.Type == "agentMessage" && strings.TrimSpace(it.Text) != "" && it.Phase != "commentary" {
			reply = it.Text
		}
	}
	if reply == "" {
		reply = a.last
	}
	st, errText := StatusFailed, ""
	switch status {
	case "completed":
		st = StatusCompleted
	case "interrupted":
		st = StatusInterrupted
	}
	if terr != nil && terr.Message != "" {
		errText = terr.Message
	}
	if interrupted && st == StatusFailed {
		st = StatusInterrupted
	}
	if st == StatusFailed && errText == "" {
		errText = "codex turn " + status
	}
	u := a.u
	u.Runtime = Codex
	u.ToolCalls = a.tools
	m := strings.TrimSpace(spec.Model)
	if m == "" {
		m = model
	}
	home := spec.CodexHome
	if mirror != "" {
		home = mirror
	}
	usage.CodexPriced(&u, m, home, spec.Env, thread)
	if next := c.turns.End(st, reply, errText, &u); next != nil {
		// Steering holds nothing; kept for the contract's sake.
		go func(t Turn) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			if err := c.startTurn(ctx, t); err != nil {
				c.turns.End(StatusFailed, "", err.Error(), nil)
			}
		}(*next)
	}
}

// Turns.

func (c *codex) ready() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.w == nil || c.thread == "" {
		return ErrNotStarted
	}
	if c.turns.Exited() {
		return ErrExited
	}
	select {
	case <-c.readDone:
		return ErrExited
	default:
	}
	return nil
}

func textInput(text string) []map[string]any {
	return []map[string]any{{"type": "text", "text": text}}
}

// startTurn sends turn/start for the turn Turns made running.
func (c *codex) startTurn(ctx context.Context, t Turn) error {
	c.mu.Lock()
	thread, effort := c.thread, strings.TrimSpace(c.spec.Effort)
	c.mu.Unlock()
	params := map[string]any{"threadId": thread, "input": textInput(t.Text)}
	if effort != "" {
		params["effort"] = effort
	}
	_, err := c.call(ctx, "turn/start", params, func(res json.RawMessage) {
		var r struct {
			Turn struct {
				ID string `json:"id"`
			} `json:"turn"`
		}
		if json.Unmarshal(res, &r) == nil && r.Turn.ID != "" {
			c.mu.Lock()
			if c.turns.Running() == t.ID {
				c.cur = r.Turn.ID
			}
			c.mu.Unlock()
		}
	})
	return err
}

// waitCompaction waits for a compaction Compact asked for to end.
func (c *codex) waitCompaction(ctx context.Context) error {
	c.mu.Lock()
	ch := c.compacting
	c.mu.Unlock()
	if ch == nil {
		return nil
	}
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *codex) Send(ctx context.Context, t Turn) (Delivery, error) {
	if err := c.ready(); err != nil {
		return 0, err
	}
	if NeedsRestart(c.Capabilities(), t) {
		return 0, ErrRightsPerTurn
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if err := c.waitCompaction(ctx); err != nil {
		return 0, err
	}
	if c.turns.Begin(t.ID) {
		return c.begin(ctx, t)
	}
	c.mu.Lock()
	thread, cur := c.thread, c.cur
	c.mu.Unlock()
	_, err := c.call(ctx, "turn/steer", map[string]any{"threadId": thread, "expectedTurnId": cur, "input": textInput(t.Text)}, nil)
	if err == nil {
		return Steered, nil
	}
	// The turn may have ended just before the steer reached it: then the
	// message is a turn of its own.
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if c.turns.WaitIdle(wctx) == nil && c.turns.Begin(t.ID) {
		c.spec.logf("codex: turn/steer failed (%v); the turn had ended, so it starts one", err)
		return c.begin(ctx, t)
	}
	return 0, fmt.Errorf("codex turn/steer: %w", err)
}

// begin starts the turn Begin made running. If Codex refuses it, the turn
// ends failed (its events say so) and Send returns the error.
func (c *codex) begin(ctx context.Context, t Turn) (Delivery, error) {
	if err := c.startTurn(ctx, t); err != nil {
		c.mu.Lock()
		c.cur = ""
		c.mu.Unlock()
		c.turns.End(StatusFailed, "", err.Error(), nil)
		return 0, fmt.Errorf("codex turn/start: %w", err)
	}
	return Started, nil
}

// codexInterruptWait is how long Interrupt repeats a request Codex refuses.
var codexInterruptWait = 10 * time.Second

func (c *codex) Interrupt(ctx context.Context) error {
	if err := c.ready(); err != nil {
		return err
	}
	running := c.turns.Running()
	if running == "" {
		return nil
	}
	c.turns.DropWaiting(StatusInterrupted, "")
	c.mu.Lock()
	c.interrupting = true
	c.mu.Unlock()
	// Codex answers turn/start a little before it lets the turn be
	// interrupted, and refuses until then: ask again while the turn runs.
	limit := time.NewTimer(codexInterruptWait)
	defer limit.Stop()
	for {
		c.mu.Lock()
		thread, cur := c.thread, c.cur
		c.mu.Unlock()
		// Asked after cur was read, so that cur is not a later turn's.
		if c.turns.Running() != running {
			return nil // it ended meanwhile
		}
		err := errors.New("the turn has not started yet")
		if cur != "" {
			_, err = c.call(ctx, "turn/interrupt", map[string]any{"threadId": thread, "turnId": cur}, nil)
			if err == nil || c.turns.Running() != running {
				return nil
			}
			if re := (*rpcError)(nil); !errors.As(err, &re) {
				return fmt.Errorf("codex turn/interrupt: %w", err)
			}
		}
		select {
		case <-time.After(25 * time.Millisecond):
		case <-limit.C:
			return fmt.Errorf("codex turn/interrupt: %w", err)
		case <-ctx.Done():
			return fmt.Errorf("codex turn/interrupt: %w (%v)", ctx.Err(), err)
		}
	}
}

func (c *codex) Compact(ctx context.Context) error {
	if err := c.ready(); err != nil {
		return err
	}
	c.sendMu.Lock()
	if !c.turns.Idle() {
		c.sendMu.Unlock()
		return ErrBusy
	}
	c.mu.Lock()
	if c.compacting != nil {
		c.mu.Unlock()
		c.sendMu.Unlock()
		return ErrBusy
	}
	done := make(chan struct{})
	c.compacting = done
	thread, readDone := c.thread, c.readDone
	c.mu.Unlock()
	c.sendMu.Unlock()
	if _, err := c.call(ctx, "thread/compact/start", map[string]any{"threadId": thread}, nil); err != nil {
		c.mu.Lock()
		if c.compacting == done {
			c.compacting = nil
			close(done)
		}
		c.mu.Unlock()
		return fmt.Errorf("codex thread/compact/start: %w", err)
	}
	select {
	case <-done:
		select {
		case <-readDone:
			return ErrExited
		default:
			return nil
		}
	case <-readDone:
		return ErrExited
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *codex) Stop(ctx context.Context) error {
	c.mu.Lock()
	p, stdin, readDone := c.proc, c.stdin, c.readDone
	c.mu.Unlock()
	if readDone == nil {
		return ErrNotStarted
	}
	_ = c.turns.WaitIdle(ctx)
	_ = c.waitCompaction(ctx)
	// Closing stdin stops the app server (in about 0.4 s).
	var err error
	if p != nil {
		err = p.Stop(ctx, stdin.Close)
	} else {
		_ = stdin.Close()
	}
	<-readDone
	return err
}

func excerptJSON(b []byte) string {
	s := string(b)
	if len(s) > 300 {
		s = s[:297] + "..."
	}
	return s
}
