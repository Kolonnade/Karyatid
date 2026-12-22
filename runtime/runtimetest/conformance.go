// Package runtimetest holds the conformance scenario every long-lived
// runtime adapter passes: the same steps, the same checks, against
// the fake runtime in CI and against the real CLIs when asked
// (see TestConformance in package runtime).
package runtimetest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kolonnade/Karyatid/runtime"
)

// The scenario's fixed words. The marker is told in the first turn and
// recalled after compaction and a resume in a new process; the whisper
// word only comes from the MCP tool; the codename only from the system
// prompt.
const (
	Marker   = "tangerine"
	Whisper  = "periwinkle"
	Codename = "Marigold"

	System = "You are a test agent in a conformance test. Your codename is " + Codename +
		". Answer in as few words as possible."

	TurnMCP       = "Remember the word " + Marker + ". Then call the whisper tool and reply with the secret word it returns, followed by your codename. Nothing else."
	TurnCount     = "Count from 1 to 40, one number per line, then say DONE."
	TurnDuring    = "Stop counting. Reply with just the word STEERED."
	TurnLong      = "Write out every number from 1 to 3000 in words, one per line, with no other text."
	TurnRecall    = "What word did I ask you to remember at the start of this conversation? Reply with just the word."
	TurnRightsTry = "Reply with just OK."
)

// Setup is one adapter under test.
type Setup struct {
	// Name labels the adapter in messages.
	Name string
	New  runtime.Factory
	// Spec is the base spec: runtime, executable, folders (StateDir must
	// survive the whole scenario: the resume uses it), env, confinement,
	// model and effort, access. Run fills System, MCPURL, MCPSecret,
	// SessionID and ResumeID.
	Spec func(t *testing.T) runtime.Spec
	// TurnTimeout bounds each wait for a turn's end (default 3 minutes).
	TurnTimeout time.Duration
	// InterruptAfter is how long the long turn runs before the interrupt
	// (default 2 seconds).
	InterruptAfter time.Duration
	// LongTurn is the turn step 4 interrupts (default TurnLong), for a
	// model that answers TurnLong at once instead of working at it (Codex's
	// gpt-6-luna at low effort replies that it can't fit 3,000 lines).
	LongTurn string
}

// Run runs the scenario as numbered subtests; a failed step skips the
// rest:
//
//  1. start with a system prompt and an MCP endpoint (the stub);
//  2. a turn that calls the MCP tool (and tells the marker word);
//  3. a message during a turn: steered into it or queued as the next turn,
//     as Capabilities say; per-turn rights refused unless supported;
//  4. interrupt a long turn (Compact during it is ErrBusy);
//  5. events carry steps and per-turn usage;
//  6. compact;
//  7. stop;
//  8. resume in a new process: the marker is recalled, the session id
//     kept, and the turn's usage is per turn, not the session's total.
func Run(t *testing.T, s Setup) {
	if s.TurnTimeout == 0 {
		s.TurnTimeout = 3 * time.Minute
	}
	if s.InterruptAfter == 0 {
		s.InterruptAfter = 2 * time.Second
	}
	if s.LongTurn == "" {
		s.LongTurn = TurnLong
	}
	stub, err := StartMCPStub(runtime.Secret(16), Whisper)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stub.Close)
	base := s.Spec(t)
	base.System, base.MCPURL, base.MCPSecret = System, stub.URL, stub.Token
	base.SessionID, base.ResumeID = runtime.NewSessionID(), ""

	c := &scenario{t: t, s: s, stub: stub, base: base}
	c.step("1_start", c.start)
	c.step("2_mcp_turn", c.mcpTurn)
	c.step("3_message_during_turn", c.duringTurn)
	c.step("4_interrupt", c.interrupt)
	c.step("5_steps_and_usage", c.stepsAndUsage)
	c.step("6_compact", c.compact)
	c.step("7_stop", c.stop)
	c.step("8_resume", c.resume)
	if !c.broken {
		t.Logf("conformance: %s passed all 8 steps (%s)", s.Name, c.caps.describe())
	}
}

type scenario struct {
	t      *testing.T
	s      Setup
	stub   *MCPStub
	base   runtime.Spec
	broken bool

	rt   runtime.Runtime
	rec  *recorder
	caps caps
	sid  string
	// turns that must each have one usage and one turn end
	ended []string
	n     int
}

type caps struct{ runtime.Capabilities }

func (c caps) describe() string {
	return fmt.Sprintf("steer=%v native_queue=%v rights_per_turn=%v subagents=%v", c.Steer, c.NativeQueue, c.RightsPerTurn, c.Subagents)
}

func (c *scenario) step(name string, f func(t *testing.T)) {
	if c.broken {
		c.t.Run(name, func(t *testing.T) { t.Skip("skipped: an earlier step failed") })
		return
	}
	if !c.t.Run(name, f) {
		c.broken = true
	}
}

func (c *scenario) id() string { c.n++; return fmt.Sprintf("t%d", c.n) }

func (c *scenario) ctx(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

func (c *scenario) startRuntime(t *testing.T, spec runtime.Spec) (runtime.Runtime, *recorder) {
	rt := c.s.New()
	rec := record(rt.Events())
	ctx, cancel := c.ctx(2 * time.Minute)
	defer cancel()
	if err := rt.Start(ctx, spec); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// On the scenario's test, not the step's: the runtime outlives the
	// step that started it.
	c.t.Cleanup(func() {
		ctx, cancel := c.ctx(30 * time.Second)
		defer cancel()
		_ = rt.Interrupt(ctx)
		_ = rt.Stop(ctx)
	})
	return rt, rec
}

func (c *scenario) send(t *testing.T, id, text string) runtime.Delivery {
	t.Helper()
	ctx, cancel := c.ctx(time.Minute)
	defer cancel()
	d, err := c.rt.Send(ctx, runtime.Turn{ID: id, Text: text})
	if err != nil {
		t.Fatalf("Send %s: %v", id, err)
	}
	t.Logf("sent %s: %s", id, d)
	return d
}

func (c *scenario) turnEnd(t *testing.T, id string) runtime.Event {
	t.Helper()
	e, ok := c.rec.wait(c.s.TurnTimeout, func(e runtime.Event) bool { return e.Kind == runtime.KindTurnEnd && e.TurnID == id })
	if !ok {
		t.Fatalf("turn %s: no turn end within %s", id, c.s.TurnTimeout)
	}
	t.Logf("turn %s ended %s: %q%s", id, e.Status, excerpt(e.Text), errSuffix(e.Err))
	return e
}

func (c *scenario) start(t *testing.T) {
	c.rt, c.rec = c.startRuntime(t, c.base)
	c.caps = caps{c.rt.Capabilities()}
	if !c.rt.Idle() {
		t.Error("not idle after Start")
	}
	t.Logf("started %s (%s), session %q", c.s.Name, c.caps.describe(), c.rt.SessionID())
}

func (c *scenario) mcpTurn(t *testing.T) {
	id := c.id()
	if d := c.send(t, id, TurnMCP); d != runtime.Started {
		t.Fatalf("Send while idle: %s, want started", d)
	}
	e := c.turnEnd(t, id)
	c.ended = append(c.ended, id)
	if e.Status != runtime.StatusCompleted {
		t.Fatalf("turn %s: %s %s", id, e.Status, e.Err)
	}
	if !contains(e.Text, Whisper) {
		t.Errorf("reply %q lacks the MCP tool's word %q: the tool wasn't called through the MCP config", e.Text, Whisper)
	}
	if !contains(e.Text, Codename) {
		t.Errorf("reply %q lacks the codename %q: the system prompt didn't reach the model", e.Text, Codename)
	}
	if c.stub.Calls() == 0 {
		t.Errorf("the MCP stub saw no tools/call with the bearer (refused: %d)", c.stub.Refused())
	}
	if !c.rt.Idle() {
		t.Error("not idle after the turn end")
	}
	if c.sid = c.rt.SessionID(); c.sid == "" {
		t.Error("no SessionID after the first turn")
	}
}

func (c *scenario) duringTurn(t *testing.T) {
	// Rights per turn: refused unless the tool supports them (no model
	// call either way when refused).
	if !c.caps.RightsPerTurn {
		ctx, cancel := c.ctx(10 * time.Second)
		_, err := c.rt.Send(ctx, runtime.Turn{ID: "rights", Text: TurnRightsTry, Tools: map[string]bool{"bash": false}})
		cancel()
		if !errors.Is(err, runtime.ErrRightsPerTurn) {
			t.Fatalf("Send with per-turn tools on a tool without RightsPerTurn: %v, want ErrRightsPerTurn", err)
		}
	}
	first, second := c.id(), c.id()
	if d := c.send(t, first, TurnCount); d != runtime.Started {
		t.Fatalf("Send while idle: %s, want started", d)
	}
	if c.rt.Idle() {
		t.Error("idle during a turn")
	}
	d := c.send(t, second, TurnDuring)
	want := c.caps.DuringTurn()
	switch {
	case d == runtime.Steered && !c.caps.Steer:
		t.Fatalf("Send during a turn: steered, but Capabilities.Steer is false")
	case d == runtime.Started:
		// The first turn ended before the second arrived; it is then an
		// ordinary turn.
		t.Logf("the first turn ended before the message; delivered as a new turn")
	case d != want:
		t.Errorf("Send during a turn: %s, want %s", d, want)
	}
	e1 := c.turnEnd(t, first)
	c.ended = append(c.ended, first)
	if d == runtime.Steered {
		if e1.Status != runtime.StatusCompleted || !contains(e1.Text, "steered") {
			t.Errorf("steered turn ended %s %q, want completed with STEERED", e1.Status, e1.Text)
		}
		if _, ok := c.rec.wait(time.Second, func(e runtime.Event) bool { return e.Kind == runtime.KindTurnEnd && e.TurnID == second }); ok {
			t.Errorf("a steered message got a turn end of its own")
		}
	} else {
		e2 := c.turnEnd(t, second)
		c.ended = append(c.ended, second)
		if c.rec.index(e2) < c.rec.index(e1) {
			t.Errorf("the queued turn ended before the running one")
		}
		if e2.Status != runtime.StatusCompleted || !contains(e2.Text, "steered") {
			t.Errorf("queued turn ended %s %q, want completed with STEERED", e2.Status, e2.Text)
		}
	}
	if err := c.waitIdle(); err != nil {
		t.Error(err)
	}
}

func (c *scenario) interrupt(t *testing.T) {
	ctx, cancel := c.ctx(10 * time.Second)
	defer cancel()
	if err := c.rt.Interrupt(ctx); err != nil {
		t.Fatalf("Interrupt while idle: %v, want nil", err)
	}
	id := c.id()
	if d := c.send(t, id, c.s.LongTurn); d != runtime.Started {
		t.Fatalf("Send while idle: %s, want started", d)
	}
	if err := c.rt.Compact(ctx); !errors.Is(err, runtime.ErrBusy) {
		t.Errorf("Compact during a turn: %v, want ErrBusy", err)
	}
	time.Sleep(c.s.InterruptAfter)
	if _, ok := c.rec.find(func(e runtime.Event) bool { return e.Kind == runtime.KindTurnEnd && e.TurnID == id }); ok {
		t.Fatalf("the long turn ended before the interrupt; lower InterruptAfter")
	}
	at := time.Now()
	if err := c.rt.Interrupt(ctx); err != nil {
		t.Fatalf("Interrupt: %v", err)
	}
	e, ok := c.rec.wait(30*time.Second, func(e runtime.Event) bool { return e.Kind == runtime.KindTurnEnd && e.TurnID == id })
	if !ok {
		t.Fatal("no turn end within 30s of the interrupt")
	}
	c.ended = append(c.ended, id)
	t.Logf("interrupted turn %s ended %s %s after the interrupt", id, e.Status, time.Since(at).Round(time.Millisecond))
	if e.Status != runtime.StatusInterrupted {
		t.Errorf("interrupted turn ended %s, want interrupted", e.Status)
	}
	if err := c.waitIdle(); err != nil {
		t.Error(err)
	}
}

func (c *scenario) stepsAndUsage(t *testing.T) {
	steps := c.rec.filter(func(e runtime.Event) bool { return e.Kind == runtime.KindStep })
	mcpStep := false
	for _, e := range steps {
		if e.Step.Text == "" {
			t.Errorf("a step with no text: %+v", e.Step)
		}
		if e.TurnID == "" {
			t.Errorf("step %q has no turn id", e.Step.Text)
		}
		if e.TurnID == "t1" && (contains(e.Step.Tool, "whisper") || contains(e.Step.Text, "whisper")) {
			mcpStep = true
			t.Logf("step of the MCP call: %q (tool %q)", e.Step.Text, e.Step.Tool)
		}
	}
	if !mcpStep {
		t.Errorf("no step for the whisper call in t1 among %d steps", len(steps))
	}
	c.checkUsage(t, c.ended)
}

// checkUsage: each turn has exactly one usage event, before its turn end,
// matching the turn end's; a completed turn used tokens.
func (c *scenario) checkUsage(t *testing.T, ids []string) {
	t.Helper()
	for _, id := range ids {
		us := c.rec.filter(func(e runtime.Event) bool { return e.Kind == runtime.KindUsage && e.TurnID == id })
		end, _ := c.rec.find(func(e runtime.Event) bool { return e.Kind == runtime.KindTurnEnd && e.TurnID == id })
		if len(us) != 1 {
			t.Errorf("turn %s: %d usage events, want 1", id, len(us))
			continue
		}
		u := us[0].Usage
		if u == nil {
			t.Errorf("turn %s: usage event without usage", id)
			continue
		}
		if c.rec.index(us[0]) > c.rec.index(end) {
			t.Errorf("turn %s: usage after the turn end", id)
		}
		if end.Usage == nil || end.Usage.Tokens() != u.Tokens() {
			t.Errorf("turn %s: the turn end's usage differs from the usage event's", id)
		}
		if end.Status == runtime.StatusCompleted && u.Tokens() == 0 {
			t.Errorf("turn %s: completed with no tokens", id)
		}
		t.Logf("turn %s usage: %d in, %d cache read, %d cache write, %d out (%d model calls, %d tool calls)",
			id, u.InputTokens, u.CacheReadTokens, u.CacheWriteTokens, u.OutputTokens, u.Turns, u.ToolCalls)
	}
	for _, e := range c.rec.filter(func(e runtime.Event) bool { return e.Kind == runtime.KindTurnEnd || e.Kind == runtime.KindUsage }) {
		if !strings.HasPrefix(e.TurnID, "t") {
			t.Errorf("a %s for an unknown turn %q (a compaction must not end a turn)", e.Kind, e.TurnID)
		}
	}
}

func (c *scenario) compact(t *testing.T) {
	ctx, cancel := c.ctx(c.s.TurnTimeout)
	defer cancel()
	at := time.Now()
	if err := c.rt.Compact(ctx); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	if _, ok := c.rec.wait(5*time.Second, func(e runtime.Event) bool { return e.Kind == runtime.KindCompacted }); !ok {
		t.Error("Compact returned without a compacted event")
	}
	t.Logf("compacted in %s", time.Since(at).Round(time.Millisecond))
	if !c.rt.Idle() {
		t.Error("not idle after Compact")
	}
}

func (c *scenario) stop(t *testing.T) {
	ctx, cancel := c.ctx(time.Minute)
	defer cancel()
	c.sid = c.rt.SessionID()
	at := time.Now()
	if err := c.rt.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	e, ok := c.rec.wait(10*time.Second, func(e runtime.Event) bool { return e.Kind == runtime.KindExited })
	if !ok {
		t.Fatal("no exited event after Stop")
	}
	t.Logf("stopped in %s, exit code %d%s", time.Since(at).Round(time.Millisecond), e.ExitCode, errSuffix(e.Err))
	if !c.rec.waitClosed(10 * time.Second) {
		t.Error("Events not closed after the exited event")
	}
	if last := c.rec.last(); last.Kind != runtime.KindExited {
		t.Errorf("last event %s, want exited", last.Kind)
	}
	if _, err := c.rt.Send(ctx, runtime.Turn{ID: "after-stop", Text: "OK"}); !errors.Is(err, runtime.ErrExited) {
		t.Errorf("Send after Stop: %v, want ErrExited", err)
	}
	if c.sid == "" {
		t.Fatal("no session id to resume")
	}
}

func (c *scenario) resume(t *testing.T) {
	spec := c.base
	spec.SessionID, spec.ResumeID = "", c.sid
	// The earlier turns' tokens, for the per-turn check below.
	var sum int64
	counted := 0
	for _, prev := range c.ended {
		if u, ok := c.rec.find(func(e runtime.Event) bool { return e.Kind == runtime.KindUsage && e.TurnID == prev }); ok && u.Usage != nil && u.Usage.Tokens() > 0 {
			sum += u.Usage.Tokens()
			counted++
		}
	}
	c.rt, c.rec = c.startRuntime(t, spec)
	id := c.id()
	if d := c.send(t, id, TurnRecall); d != runtime.Started {
		t.Fatalf("Send while idle: %s, want started", d)
	}
	e := c.turnEnd(t, id)
	if e.Status != runtime.StatusCompleted {
		t.Fatalf("turn %s: %s %s", id, e.Status, e.Err)
	}
	if !contains(e.Text, Marker) {
		t.Errorf("resumed session answered %q, want the marker %q: context lost", e.Text, Marker)
	}
	if got := c.rt.SessionID(); got != c.sid {
		t.Errorf("resumed session id %q, want %q", got, c.sid)
	}
	c.checkUsage(t, []string{id})
	// Per turn, not the session's running total: one turn reads the
	// context once, the earlier turns together read it several times.
	// (Claude Code's modelUsage and total_cost_usd are running totals
	// carried across --resume.)
	if u, ok := c.rec.find(func(e runtime.Event) bool { return e.Kind == runtime.KindUsage && e.TurnID == id }); ok && u.Usage != nil && counted >= 2 {
		if u.Usage.Tokens() >= sum {
			t.Errorf("turn %s used %d tokens, at least the %d of all earlier turns together: a session total, not the turn's", id, u.Usage.Tokens(), sum)
		}
	}
	ctx, cancel := c.ctx(time.Minute)
	defer cancel()
	if err := c.rt.Stop(ctx); err != nil {
		t.Errorf("Stop: %v", err)
	}
}

func (c *scenario) waitIdle() error {
	deadline := time.Now().Add(10 * time.Second)
	for !c.rt.Idle() {
		if time.Now().After(deadline) {
			return errors.New("not idle 10s after the last turn end")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return nil
}

func contains(s, sub string) bool { return strings.Contains(strings.ToLower(s), strings.ToLower(sub)) }

func excerpt(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 80 {
		return s[:77] + "..."
	}
	return s
}

func errSuffix(e string) string {
	if e == "" {
		return ""
	}
	return " (" + excerpt(e) + ")"
}

// recorder keeps every event of one runtime.
type recorder struct {
	mu      sync.Mutex
	events  []runtime.Event
	changed chan struct{}
	closed  bool
}

func record(ch <-chan runtime.Event) *recorder {
	r := &recorder{changed: make(chan struct{})}
	go func() {
		for e := range ch {
			r.mu.Lock()
			r.events = append(r.events, e)
			close(r.changed)
			r.changed = make(chan struct{})
			r.mu.Unlock()
		}
		r.mu.Lock()
		r.closed = true
		close(r.changed)
		r.changed = make(chan struct{})
		r.mu.Unlock()
	}()
	return r
}

func (r *recorder) find(f func(runtime.Event) bool) (runtime.Event, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.events {
		if f(e) {
			return e, true
		}
	}
	return runtime.Event{}, false
}

func (r *recorder) filter(f func(runtime.Event) bool) []runtime.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []runtime.Event
	for _, e := range r.events {
		if f(e) {
			out = append(out, e)
		}
	}
	return out
}

// index is the position of an event equal in kind, turn and time (-1).
func (r *recorder) index(x runtime.Event) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, e := range r.events {
		if e.Kind == x.Kind && e.TurnID == x.TurnID && e.At.Equal(x.At) {
			return i
		}
	}
	return -1
}

func (r *recorder) last() runtime.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.events) == 0 {
		return runtime.Event{}
	}
	return r.events[len(r.events)-1]
}

func (r *recorder) wait(d time.Duration, f func(runtime.Event) bool) (runtime.Event, bool) {
	deadline := time.After(d)
	for {
		r.mu.Lock()
		for _, e := range r.events {
			if f(e) {
				r.mu.Unlock()
				return e, true
			}
		}
		ch, closed := r.changed, r.closed
		r.mu.Unlock()
		if closed {
			return runtime.Event{}, false
		}
		select {
		case <-ch:
		case <-deadline:
			return runtime.Event{}, false
		}
	}
}

func (r *recorder) waitClosed(d time.Duration) bool {
	deadline := time.After(d)
	for {
		r.mu.Lock()
		ch, closed := r.changed, r.closed
		r.mu.Unlock()
		if closed {
			return true
		}
		select {
		case <-ch:
		case <-deadline:
			return false
		}
	}
}
