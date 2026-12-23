package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/Kolonnade/Karyatid/usage"
)

// The OpenCode adapter: one session of an `opencode serve` process
// over its HTTP API and event stream:
//
//   - Start: ocServer (opencode serve on a free 127.0.0.1 port, password
//     and config added after the env scrub, 401 checked), then
//     POST /session, or GET /session/{id} to resume a stored one.
//   - Send: POST /session/{id}/prompt_async (204). A second prompt during
//     a turn would run in the same busy period with a single session.idle,
//     so a message during a turn is held for the boundary (Turns.Hold).
//     Per-turn rights are the message's own system and tools.
//   - Turn end: session.status busy, then session.idle. Waiting for busy
//     first matters: an abort sends two idles.
//   - Usage per turn: the sum of the turn's assistant messages'
//     info.tokens (one per model step), as message.updated reports them.
//   - Interrupt: POST /session/{id}/abort; session.error
//     MessageAbortedError, then idle.
//   - Compact: POST /session/{id}/summarize blocks until done, then
//     session.compacted.
//   - Stop: SIGTERM.
//
// That is OpenCode 1.x. 2.x has the same steps under /api/session, with
// other events, which its stream hands on as the 1.x ones (oc2Translator),
// and a compaction that only starts with its request.
//
// The aborted request stays in the session's history and a model
// has been seen answering it on the next turn. So the first turn after an
// interrupted one starts with a short synthetic note saying the previous
// request was stopped and must not be continued; a resumed session whose
// last assistant message was aborted gets the same note.

func init() {
	Register(OpenCode, func() Runtime { return newOpenCode() })
}

// openCodeCaps: rights per turn (per-message system and tools), the task
// tool's subagents, and one server for many sessions. Which OpenCode it is
// shows at the start: 2.x has no rights per turn. No steering and no
// queue of its own that keeps turns apart: held for the boundary.
var openCodeCaps = Capabilities{RightsPerTurn: true, Subagents: true, SharedProcess: true}

// ocCancelledNote opens the first turn after an interrupted one.
const ocCancelledNote = "[system] Your previous request in this conversation was stopped by the user before it finished. Do not continue or answer it. Reply only to the message that follows."

type openCode struct {
	turns *Turns
	queue *ocQueue
	// turnMu makes Send's Begin-or-Hold one step against a turn's End:
	// otherwise a message held just as the running turn ends would wait
	// for a boundary that has already passed.
	turnMu sync.Mutex

	mu         sync.Mutex
	spec       Spec
	started    bool
	srv        *ocServer
	ownsServer bool
	sid        string
	dir        string
	provider   string // the model to prompt and compact with
	model      string
	cur        *ocTurn
	comp       *ocCompaction
	noteNext   bool // the next turn opens with ocCancelledNote
	exitCode   int
	exitErr    string
	exited     chan struct{} // closed after Turns.Exit
	compacting chan struct{} // a one-slot lock held by Compact
	detaching  bool
}

func newOpenCode() *openCode {
	return &openCode{turns: NewTurns(256), queue: newOCQueue(), exited: make(chan struct{}), compacting: make(chan struct{}, 1)}
}

func (o *openCode) Capabilities() Capabilities {
	c := openCodeCaps
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.srv != nil && o.srv.v2 {
		c.RightsPerTurn = false // OpenCode 2's prompts have no system and tools
	}
	return c
}
func (o *openCode) Events() <-chan Event { return o.turns.Events() }
func (o *openCode) Idle() bool           { return o.turns.Idle() }

func (o *openCode) SessionID() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.sid
}

// ocTurn is what the running turn has gathered from the events.
type ocTurn struct {
	id      string
	busy    bool // session.status busy seen since the prompt
	aborted bool
	errText string
	msgs    []string           // assistant message ids, in order
	info    map[string]*ocInfo // their latest info
	parts   map[string][]string
	text    map[string]map[string]string // message → part → text
	texted  map[string]bool
	tools   map[string]bool // tool call ids
}

func newOCTurn(id string) *ocTurn {
	return &ocTurn{id: id, info: map[string]*ocInfo{}, parts: map[string][]string{},
		text: map[string]map[string]string{}, texted: map[string]bool{}, tools: map[string]bool{}}
}

// ocCompaction tracks a summarize call: session.compacted, then the idle
// that ends its busy period (or a later turn would take that idle as its
// own end).
type ocCompaction struct {
	compacted bool
	errText   string // OpenCode 2 reports a failure as an event
	settled   chan struct{}
	acc       *ocTurn // the summary message's usage
}

func (o *openCode) Start(ctx context.Context, spec Spec) error {
	o.mu.Lock()
	if o.started {
		o.mu.Unlock()
		return ErrStarted
	}
	o.started = true
	o.spec = spec
	o.mu.Unlock()
	bin := spec.Bin
	if bin == "" {
		p, err := exec.LookPath("opencode")
		if err != nil {
			return fmt.Errorf("opencode: %w", err)
		}
		bin = p
	}
	srv, err := startOCServer(ctx, &o.spec, bin)
	if err != nil {
		o.mu.Lock()
		o.started = false
		o.mu.Unlock()
		return err
	}
	if err := o.attach(ctx, srv, true); err != nil {
		srv.stop(context.Background())
		o.mu.Lock()
		o.started = false
		o.mu.Unlock()
		return err
	}
	return nil
}

// attach opens the spec's session (new, or ResumeID) on a running server
// and starts handling its events. own: this adapter started the server
// and stops it in Stop; otherwise (a server shared by several sessions)
// Stop only detaches the session and the server lives on.
func (o *openCode) attach(ctx context.Context, srv *ocServer, own bool) error {
	o.mu.Lock()
	spec := &o.spec
	o.srv, o.ownsServer, o.dir = srv, own, spec.Dir()
	o.provider, o.model = splitModel(spec.Model)
	dir := o.dir
	o.mu.Unlock()

	var sess struct {
		ID string `json:"id"`
	}
	if srv.v2 {
		var err error
		if sess.ID, err = o.open2(ctx, srv, spec); err != nil {
			return err
		}
	} else if spec.ResumeID != "" {
		if _, err := srv.do(ctx, http.MethodGet, "/session/"+url.PathEscape(spec.ResumeID), dir, nil, nil, &sess); err != nil {
			return fmt.Errorf("opencode: resuming session %s: %w", spec.ResumeID, err)
		}
		if sess.ID == "" {
			sess.ID = spec.ResumeID
		}
	} else {
		title := spec.Name
		if title == "" {
			title = spec.clientName()
		}
		if _, err := srv.do(ctx, http.MethodPost, "/session", dir, nil, map[string]any{"title": title}, &sess); err != nil {
			return fmt.Errorf("opencode: creating a session: %w", err)
		}
		if sess.ID == "" {
			return errors.New("opencode: POST /session gave no id")
		}
	}
	o.mu.Lock()
	o.sid = sess.ID
	o.mu.Unlock()
	if spec.ResumeID != "" {
		o.checkAborted(ctx)
	}
	if err := srv.addSession(ctx, dir, sess.ID, o.queue.push); err != nil {
		return err
	}
	srv.onExit(func() { o.queue.push(ocEvent{Type: ocExited}) })
	go o.queue.run(o.handle)
	spec.logf("opencode: session %s on %s", sess.ID, srv.base)
	if st, err := o.MCPStatus(ctx); err == nil {
		spec.logf("opencode: MCP servers %v", st)
	}
	return nil
}

// checkAborted: a resumed session whose last assistant message was
// aborted gets the cancelled note with its next turn.
func (o *openCode) checkAborted(ctx context.Context) {
	if o.srv.v2 {
		o.checkAborted2(ctx)
		return
	}
	var msgs []struct {
		Info ocInfo `json:"info"`
	}
	if _, err := o.srv.do(ctx, http.MethodGet, "/session/"+url.PathEscape(o.sid)+"/message", o.dir, url.Values{"limit": {"4"}}, nil, &msgs); err != nil {
		return
	}
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Info.Role == "assistant" {
			if msgs[i].Info.Error.aborted() {
				o.mu.Lock()
				o.noteNext = true
				o.mu.Unlock()
			}
			if o.provider == "" && msgs[i].Info.ProviderID != "" {
				o.mu.Lock()
				o.provider, o.model = msgs[i].Info.ProviderID, msgs[i].Info.ModelID
				o.mu.Unlock()
			}
			return
		}
	}
}

// splitModel splits "provider/model" at the first "/".
func splitModel(m string) (provider, model string) {
	p, mod, ok := strings.Cut(strings.TrimSpace(m), "/")
	if !ok || p == "" || mod == "" {
		return "", ""
	}
	return p, mod
}

func (o *openCode) live() (*ocServer, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.srv == nil {
		return nil, ErrNotStarted
	}
	if o.turns.Exited() || o.srv.exited() || o.detaching {
		return nil, ErrExited
	}
	return o.srv, nil
}

func (o *openCode) Send(ctx context.Context, t Turn) (Delivery, error) {
	srv, err := o.live()
	if err != nil {
		return 0, err
	}
	if srv.v2 && t.HasRights() {
		return 0, ErrRightsPerTurn
	}
	// A compaction runs its own busy period: wait for it to settle.
	select {
	case o.compacting <- struct{}{}:
		<-o.compacting
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	o.turnMu.Lock()
	if o.turns.Exited() {
		o.turnMu.Unlock()
		return 0, ErrExited
	}
	if o.turns.Begin(t.ID) {
		o.turnMu.Unlock()
		return Started, o.prompt(ctx, t)
	}
	o.turns.Hold(t)
	o.turnMu.Unlock()
	return Queued, nil
}

// prompt sends t, which Turns already has as the running turn. If the
// server refuses it, the turn ends failed (and a held turn goes next).
func (o *openCode) prompt(ctx context.Context, t Turn) error {
	o.mu.Lock()
	o.cur = newOCTurn(t.ID)
	srv, sid, dir := o.srv, o.sid, o.dir
	note := o.noteNext
	o.noteNext = false
	body := map[string]any{}
	if o.provider != "" {
		body["model"] = map[string]string{"providerID": o.provider, "modelID": o.model}
	}
	if e := strings.TrimSpace(o.spec.Effort); e != "" {
		body["variant"] = e
	}
	o.mu.Unlock()
	var parts []map[string]any
	if note {
		parts = append(parts, map[string]any{"type": "text", "text": ocCancelledNote, "synthetic": true})
	}
	parts = append(parts, map[string]any{"type": "text", "text": t.Text})
	body["parts"] = parts
	if t.System != "" {
		body["system"] = t.System
	}
	if len(t.Tools) > 0 {
		body["tools"] = t.Tools
	}
	path := "/session/" + url.PathEscape(sid) + "/prompt_async"
	if srv.v2 {
		text := t.Text
		if note {
			text = ocCancelledNote + "\n\n" + text
		}
		path, body = oc2Session(sid)+"/prompt", map[string]any{"text": text}
	}
	_, err := srv.do(ctx, http.MethodPost, path, dir, nil, body, nil)
	if err != nil {
		o.mu.Lock()
		if o.cur != nil && o.cur.id == t.ID {
			o.cur = nil
		}
		o.mu.Unlock()
		o.turnMu.Lock()
		next := o.turns.End(StatusFailed, "", err.Error(), nil)
		o.turnMu.Unlock()
		if next != nil {
			go o.promptHeld(*next)
		}
	}
	return err
}

// promptHeld sends a turn held for the boundary.
func (o *openCode) promptHeld(t Turn) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := o.prompt(ctx, t); err != nil {
		o.spec.logf("opencode: sending held turn %s: %v", t.ID, err)
	}
}

func (o *openCode) Interrupt(ctx context.Context) error {
	srv, err := o.live()
	if err != nil {
		return err
	}
	running := o.turns.Running()
	if running == "" {
		return nil
	}
	o.turns.DropWaiting(StatusInterrupted, "")
	o.mu.Lock()
	if o.cur != nil {
		o.cur.aborted = true
	}
	sid, dir := o.sid, o.dir
	o.mu.Unlock()
	path := "/session/" + url.PathEscape(sid) + "/abort"
	if srv.v2 {
		path = oc2Session(sid) + "/interrupt"
	}
	if _, err := srv.do(ctx, http.MethodPost, path, dir, nil, nil, nil); err != nil {
		return err
	}
	// The idle normally follows in ~10 ms. If the abort came before the
	// prompt went busy, or an event was lost, ask the server.
	go func() {
		time.Sleep(3 * time.Second)
		if o.turns.Running() == running {
			o.queue.push(ocEvent{Type: ocResync})
		}
	}()
	return nil
}

func (o *openCode) Compact(ctx context.Context) error {
	srv, err := o.live()
	if err != nil {
		return err
	}
	if !o.turns.Idle() {
		return ErrBusy
	}
	select {
	case o.compacting <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-o.compacting }()
	if !o.turns.Idle() {
		return ErrBusy
	}
	o.mu.Lock()
	provider, model, sid, dir := o.provider, o.model, o.sid, o.dir
	c := &ocCompaction{settled: make(chan struct{}), acc: newOCTurn("")}
	o.comp = c
	o.mu.Unlock()
	defer func() {
		o.mu.Lock()
		if o.comp == c {
			o.comp = nil
		}
		o.mu.Unlock()
	}()
	// How long to wait for the end once the request has returned.
	settle := 15 * time.Second
	if srv.v2 {
		// It only starts the compaction.
		settle = 10 * time.Minute
		if _, err := srv.do(ctx, http.MethodPost, oc2Session(sid)+"/compact", dir, nil, map[string]any{}, nil); err != nil {
			return err
		}
	} else if provider == "" {
		return errors.New("opencode: no model to compact with (Spec.Model is not provider/model and no turn has run)")
	} else if _, err := srv.do(ctx, http.MethodPost, "/session/"+url.PathEscape(sid)+"/summarize", dir, nil,
		map[string]string{"providerID": provider, "modelID": model}, nil); err != nil {
		return err
	}
	// summarize returns once the summary is written; session.compacted
	// and the busy period's idle follow.
	t := time.NewTimer(settle)
	defer t.Stop()
	select {
	case <-c.settled:
	case <-t.C:
		if busy, err := o.serverBusy(ctx); err != nil || busy {
			return fmt.Errorf("opencode: compaction didn't settle within %s (busy %v, %v)", settle, busy, err)
		}
	case <-o.exited:
		return ErrExited
	case <-ctx.Done():
		return ctx.Err()
	}
	o.mu.Lock()
	u, failed := o.usage(c.acc), c.errText
	o.mu.Unlock()
	if failed != "" {
		return fmt.Errorf("opencode: compacting: %s", failed)
	}
	if u.Tokens() == 0 {
		u = nil
	}
	o.turns.Emit(Event{Kind: KindCompacted, Usage: u})
	return nil
}

func (o *openCode) Stop(ctx context.Context) error {
	o.mu.Lock()
	srv, own := o.srv, o.ownsServer
	o.mu.Unlock()
	if srv == nil {
		return ErrNotStarted
	}
	_ = o.turns.WaitIdle(ctx)
	if own {
		srv.stop(ctx)
	} else {
		o.mu.Lock()
		o.detaching = true
		sid := o.sid
		o.mu.Unlock()
		srv.removeSession(sid)
		o.queue.push(ocEvent{Type: ocExited})
	}
	select {
	case <-o.exited:
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

// serverBusy asks GET /session/status whether the session is busy.
func (o *openCode) serverBusy(ctx context.Context) (bool, error) {
	o.mu.Lock()
	srv, sid, dir := o.srv, o.sid, o.dir
	o.mu.Unlock()
	if srv.v2 {
		var active struct {
			Data map[string]json.RawMessage `json:"data"`
		}
		_, err := srv.do(ctx, http.MethodGet, "/api/session/active", dir, nil, nil, &active)
		_, busy := active.Data[sid]
		return busy, err
	}
	var st map[string]ocStatus
	if _, err := srv.do(ctx, http.MethodGet, "/session/status", dir, nil, nil, &st); err != nil {
		return false, err
	}
	s, ok := st[sid]
	return ok && s.Type != "idle", nil
}

// handle maps one event onto the turn bookkeeping; it runs on the
// session's queue goroutine, in stream order. It returns false after the
// exit.
func (o *openCode) handle(e ocEvent) bool {
	p := e.Properties
	switch e.Type {
	case ocExited:
		o.exit()
		return false
	case ocResync:
		o.resync()
	case "session.status":
		if p.Status != nil && p.Status.Type == "busy" {
			o.mu.Lock()
			if o.cur != nil {
				o.cur.busy = true
			}
			o.mu.Unlock()
		}
	case "session.idle":
		o.mu.Lock()
		if c := o.comp; c != nil && (c.compacted || c.errText != "") {
			select {
			case <-c.settled:
			default:
				close(c.settled)
			}
		}
		cur := o.cur
		// Busy first: an abort sends two idles, and a stale one must not
		// end the next turn. An abort or error before busy ends it too.
		end := cur != nil && (cur.busy || cur.aborted || cur.errText != "")
		o.mu.Unlock()
		if end {
			o.finish(cur)
		}
	case "session.error":
		o.mu.Lock()
		if cur := o.cur; cur != nil {
			if p.Error.aborted() {
				cur.aborted = true
			} else if p.Error != nil {
				cur.errText = p.Error.text()
			}
		} else if o.comp != nil && o.srv.v2 {
			o.comp.errText = p.Error.text()
		}
		o.mu.Unlock()
	case "session.compacted":
		o.mu.Lock()
		if o.comp != nil {
			o.comp.compacted = true
		}
		o.mu.Unlock()
	case "message.updated":
		if p.Info != nil && p.Info.Role == "assistant" {
			o.message(p.Info)
		}
	case "message.part.updated":
		if p.Part != nil {
			o.part(p.Part)
		}
	case "permission.asked":
		o.answerPermission(p.ID)
	case "question.asked":
		o.rejectQuestion(p.ID)
	}
	return true
}

// acc is where an assistant message's events go: the running turn, or a
// compaction's summary.
func (o *openCode) accLocked() *ocTurn {
	if o.cur != nil {
		return o.cur
	}
	if o.comp != nil {
		return o.comp.acc
	}
	return nil
}

func (o *openCode) message(info *ocInfo) {
	o.mu.Lock()
	if info.ProviderID != "" && o.provider == "" {
		o.provider, o.model = info.ProviderID, info.ModelID
	}
	acc := o.accLocked()
	if acc == nil || info.ID == "" {
		o.mu.Unlock()
		return
	}
	if _, ok := acc.info[info.ID]; !ok {
		acc.msgs = append(acc.msgs, info.ID)
	}
	acc.info[info.ID] = info
	if info.Error.aborted() {
		acc.aborted = true
	}
	var text string
	if info.Time.Completed > 0 && !acc.texted[info.ID] && acc == o.cur {
		acc.texted[info.ID] = true
		text = acc.messageText(info.ID)
	}
	turnID := acc.id
	o.mu.Unlock()
	if text != "" {
		o.turns.Emit(Event{Kind: KindText, TurnID: turnID, Text: text})
	}
}

func (o *openCode) part(pt *ocPart) {
	o.mu.Lock()
	acc := o.accLocked()
	if acc == nil {
		o.mu.Unlock()
		return
	}
	switch pt.Type {
	case "text":
		if pt.Synthetic || pt.MessageID == "" {
			break
		}
		m := acc.text[pt.MessageID]
		if m == nil {
			m = map[string]string{}
			acc.text[pt.MessageID] = m
		}
		if _, ok := m[pt.ID]; !ok {
			acc.parts[pt.MessageID] = append(acc.parts[pt.MessageID], pt.ID)
		}
		m[pt.ID] = pt.Text
		o.mu.Unlock()
		return
	case "tool":
		// The input is there once the call runs (pending has none).
		if pt.State.Status == "pending" || acc != o.cur {
			break
		}
		id := pt.CallID
		if id == "" {
			id = pt.ID
		}
		acc.tools[id] = true
		turnID := acc.id
		o.mu.Unlock()
		if st, ok := o.spec.Extractor().ToolStep(id, pt.Tool, ToolInput(pt.State.Input), ""); ok {
			o.turns.Emit(Event{Kind: KindStep, TurnID: turnID, Step: st})
		}
		return
	}
	o.mu.Unlock()
}

// messageText is an assistant message's text parts, in order.
func (t *ocTurn) messageText(id string) string {
	var b []string
	for _, pid := range t.parts[id] {
		if s := t.text[id][pid]; strings.TrimSpace(s) != "" {
			b = append(b, s)
		}
	}
	return strings.TrimSpace(strings.Join(b, "\n"))
}

// finish ends the running turn: its remaining text, its usage, its turn
// end; a held turn goes next.
func (o *openCode) finish(t *ocTurn) {
	o.mu.Lock()
	if o.cur != t {
		o.mu.Unlock()
		return
	}
	o.cur = nil
	var texts []string
	final := ""
	for _, id := range t.msgs {
		s := t.messageText(id)
		if s == "" {
			continue
		}
		final = s
		if !t.texted[id] {
			t.texted[id] = true
			texts = append(texts, s)
		}
	}
	status, errText := StatusCompleted, ""
	switch {
	case t.aborted:
		status = StatusInterrupted
		o.noteNext = true
	case t.errText != "":
		status, errText = StatusFailed, t.errText
	default:
		for _, id := range t.msgs {
			if e := t.info[id].Error; e != nil {
				status, errText = StatusFailed, e.text()
			}
		}
	}
	u := o.usage(t)
	o.mu.Unlock()
	if status == StatusCompleted && len(t.msgs) == 0 {
		// No message.updated reached us (a lost event): read the turn
		// from the session.
		if fu, ftext := o.fetchTurn(); fu != nil {
			u = fu
			if final == "" {
				final = ftext
			}
		}
	}
	for _, s := range texts {
		o.turns.Emit(Event{Kind: KindText, TurnID: t.id, Text: s})
	}
	o.turnMu.Lock()
	next := o.turns.End(status, final, errText, u)
	o.turnMu.Unlock()
	if next != nil {
		go o.promptHeld(*next)
	}
}

// usage sums the turn's assistant messages, as usage.FromOpenCode sums
// a one-shot run's step_finish parts: output includes reasoning.
func (o *openCode) usage(t *ocTurn) *usage.Usage {
	u := &usage.Usage{Runtime: OpenCode}
	var cost float64
	priced := false
	for _, id := range t.msgs {
		addOCInfo(u, t.info[id], &cost, &priced)
	}
	u.Turns = len(t.msgs)
	u.ToolCalls = len(t.tools)
	if priced {
		u.CostUSD = &cost
	}
	if o.provider != "" {
		u.Model = o.provider + "/" + o.model
	}
	return u
}

func addOCInfo(u *usage.Usage, in *ocInfo, cost *float64, priced *bool) {
	if in == nil {
		return
	}
	u.InputTokens += int64(in.Tokens.Input)
	u.OutputTokens += int64(in.Tokens.Output + in.Tokens.Reasoning)
	u.ReasoningTokens += int64(in.Tokens.Reasoning)
	u.CacheReadTokens += int64(in.Tokens.Cache.Read)
	u.CacheWriteTokens += int64(in.Tokens.Cache.Write)
	if in.Cost != nil {
		*cost += *in.Cost
		*priced = true
	}
	if u.Model == "" && in.ProviderID != "" {
		u.Model = in.ProviderID + "/" + in.ModelID
	}
}

// fetchTurn reads the last turn from GET /session/{id}/message: the
// assistant messages after the last user message.
func (o *openCode) fetchTurn() (*usage.Usage, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	o.mu.Lock()
	srv, sid, dir := o.srv, o.sid, o.dir
	o.mu.Unlock()
	if srv.v2 {
		return o.fetchTurn2(ctx, srv, sid)
	}
	var msgs []struct {
		Info  ocInfo   `json:"info"`
		Parts []ocPart `json:"parts"`
	}
	if _, err := srv.do(ctx, http.MethodGet, "/session/"+url.PathEscape(sid)+"/message", dir, url.Values{"limit": {"50"}}, nil, &msgs); err != nil {
		return nil, ""
	}
	start := 0
	for i, m := range msgs {
		if m.Info.Role == "user" {
			start = i + 1
		}
	}
	u := &usage.Usage{Runtime: OpenCode}
	var cost float64
	priced := false
	text := ""
	for _, m := range msgs[start:] {
		if m.Info.Role != "assistant" {
			continue
		}
		info := m.Info
		addOCInfo(u, &info, &cost, &priced)
		u.Turns++
		var b []string
		for _, p := range m.Parts {
			switch {
			case p.Type == "text" && !p.Synthetic && strings.TrimSpace(p.Text) != "":
				b = append(b, p.Text)
			case p.Type == "tool":
				u.ToolCalls++
			}
		}
		if s := strings.TrimSpace(strings.Join(b, "\n")); s != "" {
			text = s
		}
	}
	if priced {
		u.CostUSD = &cost
	}
	if u.Turns == 0 {
		return nil, ""
	}
	return u, text
}

// resync asks the server whether the session is still busy, after a
// reconnect or an interrupt whose idle didn't come: if it isn't, the
// running turn is over.
func (o *openCode) resync() {
	o.mu.Lock()
	cur := o.cur
	o.mu.Unlock()
	if cur == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	busy, err := o.serverBusy(ctx)
	if err != nil || busy {
		return
	}
	o.mu.Lock()
	// Only a turn that went busy (or was aborted): one whose prompt
	// hasn't started yet isn't over.
	end := o.cur == cur && (cur.busy || cur.aborted)
	o.mu.Unlock()
	if end {
		o.finish(cur)
	}
}

// answerPermission answers a permission request as one-shot runs do:
// approved once with workspace or full access (`opencode run --auto`
// approves what the config doesn't deny), refused with chat access. The
// config allows or denies every permission it knows, so none should be
// asked; this keeps an unexpected one from blocking the turn.
func (o *openCode) answerPermission(id string) {
	if id == "" {
		return
	}
	reply := "reject"
	if a := o.spec.Access; a == AccessWorkspace || a == AccessFull {
		reply = "once"
	}
	o.spec.logf("opencode: permission request %s answered %s", id, reply)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	path, body := "/permission/"+url.PathEscape(id)+"/reply", map[string]string{"reply": reply}
	if o.srv.v2 {
		path, body = oc2Session(o.SessionID())+path, map[string]string{"decision": reply}
	}
	if _, err := o.srv.do(ctx, http.MethodPost, path, o.dir, nil, body, nil); err != nil {
		o.spec.logf("opencode: answering permission %s: %v", id, err)
	}
}

// rejectQuestion: no one is there to answer the model's question.
func (o *openCode) rejectQuestion(id string) {
	if id == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	method, path := http.MethodPost, "/question/"+url.PathEscape(id)+"/reject"
	if o.srv.v2 {
		method, path = http.MethodDelete, oc2Session(o.SessionID())+"/form/"+url.PathEscape(id)
	}
	if _, err := o.srv.do(ctx, method, path, o.dir, nil, nil, nil); err != nil {
		o.spec.logf("opencode: rejecting question %s: %v", id, err)
	}
}

// exit fails what is running or waiting and closes the events, once: the
// server exited (or, shared, the session detached).
func (o *openCode) exit() {
	o.mu.Lock()
	srv, own, detaching := o.srv, o.ownsServer, o.detaching
	o.cur = nil
	o.mu.Unlock()
	code, reason := 0, ""
	if own && srv.proc != nil {
		<-srv.proc.Done()
		code = srv.proc.ExitCode()
		if !srv.requested() {
			reason = fmt.Sprintf("opencode serve exited: %v: %s", srv.proc.Err(), srv.proc.StderrTail())
		}
	} else if !detaching {
		reason = "the shared opencode server exited"
	}
	fail := "the OpenCode server exited"
	if reason != "" {
		fail += " early (" + reason + ")"
	}
	o.turnMu.Lock()
	o.turns.Fail(fail)
	o.turns.Exit(code, reason, o.SessionID())
	o.turnMu.Unlock()
	close(o.exited)
}

// MCPStatus is the server's MCP servers and their status (GET /mcp:
// "connected", "disabled", "failed", …), for checks and diagnostics:
// only the app's own server (Spec.MCPName) should be connected.
func (o *openCode) MCPStatus(ctx context.Context) (map[string]string, error) {
	srv, err := o.live()
	if err != nil {
		return nil, err
	}
	if srv.v2 {
		return o.mcpStatus2(ctx, srv)
	}
	var m map[string]struct {
		Status string `json:"status"`
	}
	if _, err := srv.do(ctx, http.MethodGet, "/mcp", o.dir, nil, nil, &m); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(m))
	for name, s := range m {
		out[name] = s.Status
	}
	return out, nil
}
