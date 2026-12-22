package runtime

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Kolonnade/Karyatid/usage"
)

// Turns is the turn bookkeeping the contract asks of every adapter, so
// each adapter only maps its tool's messages onto it: which turn is
// running, the turns waiting for the boundary (queued by the tool, or held
// by the adapter), exactly one usage and one turn end per turn, failing
// the lot when the process dies, and the event channel.
//
// A typical adapter:
//
//	Send:      if t.Begin(turn.ID) { write it to the tool; return Started }
//	           if caps.Steer { steer it in; return Steered }
//	           if caps.NativeQueue { write it; t.Queue(turn.ID); return Queued }
//	           t.Hold(turn); return Queued
//	turn end:  if next := t.End(status, text, err, usage); next != nil { write next to the tool }
//	interrupt: tell the tool; when its turn end comes, End(StatusInterrupted, …);
//	           t.DropWaiting(StatusInterrupted, "") for held turns
//	exit:      t.Fail(reason); t.Exit(code, reason)
type Turns struct {
	mu      sync.Mutex
	sendMu  sync.Mutex // held while sending on, or closing, ev
	ev      chan Event
	closed  atomic.Bool // set under sendMu
	running string
	queued  []string // in the tool's own queue, in order
	held    []Turn   // held by the adapter for the boundary
	idle    chan struct{}
}

// NewTurns makes the bookkeeping with an event buffer of n.
func NewTurns(n int) *Turns {
	idle := make(chan struct{})
	close(idle)
	return &Turns{ev: make(chan Event, n), idle: idle}
}

// Events is the channel for Runtime.Events.
func (t *Turns) Events() <-chan Event { return t.ev }

// Emit sends an event (At filled in). It blocks while the channel is
// full; after Exit it drops the event.
func (t *Turns) Emit(e Event) {
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	t.sendMu.Lock()
	defer t.sendMu.Unlock()
	if t.closed.Load() {
		return
	}
	t.ev <- e
}

// Running is the running turn's id ("" when none).
func (t *Turns) Running() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.running
}

// Idle: no turn running or waiting.
func (t *Turns) Idle() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.idleLocked()
}

func (t *Turns) idleLocked() bool { return t.running == "" && len(t.queued) == 0 && len(t.held) == 0 }

func (t *Turns) busyLocked() {
	select {
	case <-t.idle:
		t.idle = make(chan struct{})
	default:
	}
}

func (t *Turns) settleLocked() {
	if t.idleLocked() {
		select {
		case <-t.idle:
		default:
			close(t.idle)
		}
	}
}

// Begin makes id the running turn if none is running and none waits, and
// reports whether it did: the caller sends it to the tool now.
func (t *Turns) Begin(id string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.idleLocked() {
		return false
	}
	t.running = id
	t.busyLocked()
	return true
}

// Queue records a turn handed to the tool's own queue (NativeQueue): it
// becomes the running turn when the one before it ends.
func (t *Turns) Queue(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.queued = append(t.queued, id)
	t.busyLocked()
}

// Hold keeps a turn until the boundary; End returns it to be sent.
func (t *Turns) Hold(turn Turn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.held = append(t.held, turn)
	t.busyLocked()
}

// End ends the running turn: one KindUsage (u, or an empty usage when the
// tool reported none), then KindTurnEnd. The next turn the tool queued
// becomes the running one; else the next held turn does and is returned
// for the caller to send. With no running turn it does nothing.
func (t *Turns) End(status Status, text, errText string, u *usage.Usage) *Turn {
	t.mu.Lock()
	id := t.running
	if id == "" {
		t.mu.Unlock()
		return nil
	}
	t.running = ""
	var next *Turn
	switch {
	case len(t.queued) > 0:
		t.running, t.queued = t.queued[0], t.queued[1:]
	case len(t.held) > 0:
		n := t.held[0]
		t.held = t.held[1:]
		t.running = n.ID
		next = &n
	}
	t.mu.Unlock()
	if u == nil {
		u = &usage.Usage{}
	}
	t.Emit(Event{Kind: KindUsage, TurnID: id, Usage: u})
	t.Emit(Event{Kind: KindTurnEnd, TurnID: id, Status: status, Text: text, Err: errText, Usage: u})
	t.mu.Lock()
	t.settleLocked()
	t.mu.Unlock()
	return next
}

// DropWaiting ends every held turn with status without sending it (an
// interrupt drops what waited for the boundary). Turns already in the
// tool's own queue are the adapter's to cancel; once the tool reports
// them, End them.
func (t *Turns) DropWaiting(status Status, errText string) {
	t.mu.Lock()
	held := t.held
	t.held = nil
	t.mu.Unlock()
	for _, h := range held {
		u := &usage.Usage{}
		t.Emit(Event{Kind: KindUsage, TurnID: h.ID, Usage: u})
		t.Emit(Event{Kind: KindTurnEnd, TurnID: h.ID, Status: status, Err: errText, Usage: u})
	}
	t.mu.Lock()
	t.settleLocked()
	t.mu.Unlock()
}

// Fail ends the running turn and every waiting one as failed (the process
// died).
func (t *Turns) Fail(errText string) {
	for t.Running() != "" {
		t.End(StatusFailed, "", errText, nil)
	}
	t.mu.Lock()
	queued := t.queued
	t.queued = nil
	t.mu.Unlock()
	for _, id := range queued {
		u := &usage.Usage{}
		t.Emit(Event{Kind: KindUsage, TurnID: id, Usage: u})
		t.Emit(Event{Kind: KindTurnEnd, TurnID: id, Status: StatusFailed, Err: errText, Usage: u})
	}
	t.DropWaiting(StatusFailed, errText)
}

// Exit emits KindExited and closes the channel, once.
func (t *Turns) Exit(code int, errText string, sessionID string) {
	t.sendMu.Lock()
	defer t.sendMu.Unlock()
	if t.closed.Load() {
		return
	}
	t.ev <- Event{Kind: KindExited, At: time.Now().UTC(), ExitCode: code, Err: errText, SessionID: sessionID}
	t.closed.Store(true)
	close(t.ev)
}

// Exited reports whether Exit has run.
func (t *Turns) Exited() bool { return t.closed.Load() }

// WaitIdle waits until no turn is running or waiting, or ctx ends.
func (t *Turns) WaitIdle(ctx context.Context) error {
	for {
		t.mu.Lock()
		if t.idleLocked() {
			t.mu.Unlock()
			return nil
		}
		ch := t.idle
		t.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
