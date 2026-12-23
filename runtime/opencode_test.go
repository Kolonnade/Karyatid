package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kolonnade/Karyatid/confine"
)

// The OpenCode adapter against a stand-in for `opencode serve` that plays
// back event sequences recorded from opencode 1.19.5: the same routes, basic auth, and server-sent events.

// Recorded event templates (session id, message and part ids filled in).
func evStatus(sid, typ string) string {
	return fmt.Sprintf(`{"type":"session.status","properties":{"sessionID":%q,"status":{"type":%q}}}`, sid, typ)
}

func evIdle(sid string) string {
	return fmt.Sprintf(`{"type":"session.idle","properties":{"sessionID":%q}}`, sid)
}

func evUser(sid, mid string) string {
	return fmt.Sprintf(`{"type":"message.updated","properties":{"sessionID":%q,"info":{"id":%q,"role":"user","sessionID":%q,"time":{"created":1797152213368},"agent":"build","model":{"providerID":"opencode","modelID":"deepseek-v4.1-flash-free"}}}}`, sid, mid, sid)
}

func evUserText(sid, mid, text string) string {
	return fmt.Sprintf(`{"type":"message.part.updated","properties":{"sessionID":%q,"part":{"type":"text","text":%q,"messageID":%q,"sessionID":%q,"id":"prt_u_%s"}}}`, sid, text, mid, sid, mid)
}

// evAssistant: in, out, cache read; completed adds time.completed and a
// finish; errName an error.
func evAssistant(sid, mid, parent string, in, out, read int, completed bool, errName string) string {
	extra := ""
	if completed {
		extra = `,"completed":1797152217810`
	}
	tail := ""
	if completed && errName == "" {
		tail = `,"finish":"stop"`
	}
	if errName != "" {
		tail += fmt.Sprintf(`,"error":{"name":%q,"data":{"message":"Aborted"}}`, errName)
	}
	return fmt.Sprintf(`{"type":"message.updated","properties":{"sessionID":%q,"info":{"id":%q,"parentID":%q,"role":"assistant","mode":"build","agent":"build","cost":0,"tokens":{"total":%d,"input":%d,"output":%d,"reasoning":0,"cache":{"write":0,"read":%d}},"modelID":"deepseek-v4.1-flash-free","providerID":"opencode","time":{"created":1797152213530%s},"sessionID":%q%s}}}`,
		sid, mid, parent, in+out+read, in, out, read, extra, sid, tail)
}

func evText(sid, mid, pid, text string) string {
	return fmt.Sprintf(`{"type":"message.part.updated","properties":{"sessionID":%q,"part":{"id":%q,"messageID":%q,"sessionID":%q,"type":"text","text":%q,"time":{"start":1797152219156}}}}`, sid, pid, mid, sid, text)
}

func evTool(sid, mid, call, tool, status, input string) string {
	return fmt.Sprintf(`{"type":"message.part.updated","properties":{"sessionID":%q,"part":{"type":"tool","tool":%q,"callID":%q,"state":{"status":%q,"input":%s},"id":"prt_t_%s","sessionID":%q,"messageID":%q}}}`, sid, tool, call, status, input, call, sid, mid)
}

func evError(sid, name string) string {
	return fmt.Sprintf(`{"type":"session.error","properties":{"sessionID":%q,"error":{"name":%q,"data":{"message":"Aborted"}}}}`, sid, name)
}

// recordedTurn is the recording of a turn with a bash call ("echo hi"):
// two model steps, then the reply "hi".
func recordedTurn(sid, n string) []string {
	u, a1, a2 := "msg_u"+n, "msg_a"+n, "msg_b"+n
	return []string{
		evUser(sid, u), evUserText(sid, u, "Use the bash tool to run: echo hi."),
		evStatus(sid, "busy"),
		evAssistant(sid, a1, u, 0, 0, 0, false, ""),
		evStatus(sid, "busy"),
		evTool(sid, a1, "call_"+n, "bash", "pending", `{}`),
		evTool(sid, a1, "call_"+n, "bash", "running", `{"command":"echo hi"}`),
		evTool(sid, a1, "call_"+n, "bash", "completed", `{"command":"echo hi"}`),
		evAssistant(sid, a1, u, 23356, 39, 1792, true, ""),
		evStatus(sid, "busy"),
		evAssistant(sid, a2, u, 0, 0, 0, false, ""),
		evText(sid, a2, "prt_x"+n, ""),
		evText(sid, a2, "prt_x"+n, "hi"),
		evAssistant(sid, a2, u, 112, 3, 25088, true, ""),
		evStatus(sid, "busy"),
		evStatus(sid, "idle"),
		evIdle(sid),
		evUser(sid, u),
	}
}

// fakeOC stands in for opencode serve.
type fakeOC struct {
	t        *testing.T
	srv      *httptest.Server
	password string
	open     bool // answer without the password (a server without auth)

	mu       sync.Mutex
	nextID   int
	sessions map[string]bool
	events   chan string
	prompts  []fakePrompt
	aborts   int
	busy     map[string]bool
	history  map[string]string // GET /session/{id}/message bodies
	posts    []string          // other POST paths, in order
	// onPrompt plays a prompt's events (default: recordedTurn).
	onPrompt func(sid string, n int, body map[string]any)
	onAbort  func(sid string)
	release  chan struct{}
}

type fakePrompt struct {
	sid  string
	body map[string]any
}

func newFakeOC(t *testing.T) *fakeOC {
	f := &fakeOC{t: t, password: "pw-" + Secret(4), sessions: map[string]bool{}, events: make(chan string, 1024),
		busy: map[string]bool{}, history: map[string]string{}, release: make(chan struct{}, 16)}
	f.onPrompt = func(sid string, n int, _ map[string]any) { f.emit(recordedTurn(sid, fmt.Sprint(n))...) }
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(func() {
		// The event streams stay open until their clients go.
		f.srv.CloseClientConnections()
		f.srv.Close()
	})
	return f
}

func (f *fakeOC) emit(evs ...string) {
	for _, e := range evs {
		f.events <- e
	}
}

func (f *fakeOC) serve(w http.ResponseWriter, r *http.Request) {
	if u, p, ok := r.BasicAuth(); !f.open && (!ok || u != "opencode" || p != f.password) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.URL.Query().Get("directory") == "" {
		f.t.Errorf("%s %s without ?directory=", r.Method, r.URL.Path)
	}
	var body map[string]any
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case r.URL.Path == "/event":
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "data: {\"type\":\"server.connected\",\"properties\":{}}\n\n")
		w.(http.Flusher).Flush()
		for {
			select {
			case e := <-f.events:
				fmt.Fprintf(w, "data: %s\n\n", e)
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			}
		}
	case r.URL.Path == "/session" && r.Method == http.MethodGet:
		fmt.Fprint(w, `[]`)
	case r.URL.Path == "/session" && r.Method == http.MethodPost:
		f.mu.Lock()
		f.nextID++
		id := fmt.Sprintf("ses_fake%d", f.nextID)
		f.sessions[id] = true
		f.mu.Unlock()
		fmt.Fprintf(w, `{"id":%q,"title":%q}`, id, body["title"])
	case r.URL.Path == "/session/status":
		f.mu.Lock()
		st := map[string]any{}
		for id, b := range f.busy {
			if b {
				st[id] = map[string]string{"type": "busy"}
			}
		}
		f.mu.Unlock()
		json.NewEncoder(w).Encode(st)
	case len(parts) == 2 && parts[0] == "session" && r.Method == http.MethodGet:
		f.mu.Lock()
		ok := f.sessions[parts[1]]
		f.mu.Unlock()
		if !ok {
			http.Error(w, `{"name":"NotFoundError"}`, http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, `{"id":%q}`, parts[1])
	case len(parts) == 3 && parts[2] == "message" && r.Method == http.MethodGet:
		f.mu.Lock()
		h := f.history[parts[1]]
		f.mu.Unlock()
		if h == "" {
			h = "[]"
		}
		fmt.Fprint(w, h)
	case len(parts) == 3 && parts[2] == "prompt_async":
		f.mu.Lock()
		f.prompts = append(f.prompts, fakePrompt{parts[1], body})
		n := len(f.prompts)
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		go f.onPrompt(parts[1], n, body)
	case len(parts) == 3 && parts[2] == "abort":
		f.mu.Lock()
		f.aborts++
		f.mu.Unlock()
		fmt.Fprint(w, "true")
		if f.onAbort != nil {
			go f.onAbort(parts[1])
		}
	case len(parts) == 3 && parts[2] == "summarize":
		sid := parts[1]
		f.mu.Lock()
		f.posts = append(f.posts, r.URL.Path)
		f.mu.Unlock()
		time.Sleep(50 * time.Millisecond) // it blocks until the summary is written
		f.emit(evStatus(sid, "busy"), evAssistant(sid, "msg_sum", "msg_x", 900, 120, 0, true, ""))
		fmt.Fprint(w, "true")
		go f.emit(`{"type":"session.compacted","properties":{"sessionID":"`+sid+`"}}`, evStatus(sid, "busy"), evStatus(sid, "idle"), evIdle(sid))
	default:
		f.mu.Lock()
		f.posts = append(f.posts, r.URL.Path+" "+fmt.Sprint(body))
		f.mu.Unlock()
		fmt.Fprint(w, "true")
	}
}

func (f *fakeOC) prompt(i int) fakePrompt {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i >= len(f.prompts) {
		f.t.Fatalf("prompt %d not sent (%d sent)", i, len(f.prompts))
	}
	return f.prompts[i]
}

func (f *fakeOC) promptCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.prompts)
}

func ocTestSpec(t *testing.T) Spec {
	work := t.TempDir()
	return Spec{Runtime: OpenCode, Name: "room-a", Home: t.TempDir(), WorkDir: work, Scratch: work,
		StateDir: t.TempDir(), Model: "opencode/deepseek-v4.1-flash-free", Effort: "high", Access: AccessChat, Logf: t.Logf}
}

// attachFake opens a session on the stand-in, as a host would on a
// shared server (the adapter doesn't own the process).
func attachFake(t *testing.T, srv *ocServer, spec Spec) (*openCode, *evLog) {
	t.Helper()
	o := newOpenCode()
	o.spec, o.started = spec, true
	log := logEvents(o.Events())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := o.attach(ctx, srv, false); err != nil {
		t.Fatalf("attach: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = o.Stop(ctx)
	})
	return o, log
}

type evLog struct {
	mu     sync.Mutex
	events []Event
	ch     chan struct{}
}

func logEvents(ch <-chan Event) *evLog {
	l := &evLog{ch: make(chan struct{}, 1)}
	go func() {
		for e := range ch {
			l.mu.Lock()
			l.events = append(l.events, e)
			l.mu.Unlock()
			select {
			case l.ch <- struct{}{}:
			default:
			}
		}
	}()
	return l
}

func (l *evLog) wait(t *testing.T, f func(Event) bool) Event {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		l.mu.Lock()
		for _, e := range l.events {
			if f(e) {
				l.mu.Unlock()
				return e
			}
		}
		l.mu.Unlock()
		select {
		case <-l.ch:
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatalf("no matching event; got %+v", l.all())
		}
	}
}

func (l *evLog) all() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Event(nil), l.events...)
}

func (l *evLog) of(kind Kind, turn string) []Event {
	var out []Event
	for _, e := range l.all() {
		if e.Kind == kind && (turn == "" || e.TurnID == turn) {
			out = append(out, e)
		}
	}
	return out
}

func ocTurnEnd(id string) func(Event) bool {
	return func(e Event) bool { return e.Kind == KindTurnEnd && e.TurnID == id }
}

func TestOpenCodeTurn(t *testing.T) {
	f := newFakeOC(t)
	srv := newOCServer(f.srv.URL, f.password, nil, t.Logf)
	t.Cleanup(srv.close)
	o, log := attachFake(t, srv, ocTestSpec(t))
	if o.SessionID() != "ses_fake1" {
		t.Fatalf("session %q", o.SessionID())
	}
	ctx := context.Background()
	if d, err := o.Send(ctx, Turn{ID: "t1", Text: "Use the bash tool to run: echo hi."}); err != nil || d != Started {
		t.Fatalf("Send: %v %v", d, err)
	}
	e := log.wait(t, ocTurnEnd("t1"))
	if e.Status != StatusCompleted || e.Text != "hi" {
		t.Fatalf("turn end %s %q %s", e.Status, e.Text, e.Err)
	}
	u := e.Usage
	if u.InputTokens != 23356+112 || u.CacheReadTokens != 1792+25088 || u.OutputTokens != 39+3 || u.Turns != 2 || u.ToolCalls != 1 {
		t.Errorf("usage %+v", u)
	}
	if u.Model != "opencode/deepseek-v4.1-flash-free" || u.Runtime != OpenCode {
		t.Errorf("usage model %q runtime %q", u.Model, u.Runtime)
	}
	if us := log.of(KindUsage, "t1"); len(us) != 1 || us[0].Usage.Tokens() != u.Tokens() {
		t.Errorf("usage events %+v", us)
	}
	steps := log.of(KindStep, "t1")
	if len(steps) != 1 || !strings.Contains(steps[0].Step.Text, "echo hi") {
		t.Errorf("steps %+v, want one for echo hi", steps)
	}
	if texts := log.of(KindText, "t1"); len(texts) != 1 || texts[0].Text != "hi" {
		t.Errorf("texts %+v", texts)
	}
	p := f.prompt(0).body
	model, _ := p["model"].(map[string]any)
	if model["providerID"] != "opencode" || model["modelID"] != "deepseek-v4.1-flash-free" || p["variant"] != "high" {
		t.Errorf("prompt body %v", p)
	}
	if _, ok := p["system"]; ok {
		t.Errorf("a turn without rights sent system: %v", p)
	}
	if !o.Idle() {
		t.Error("not idle after the turn")
	}
}

// A message during a turn waits for session.idle (a second prompt_async
// would join the busy period with a single idle), then goes with its own
// per-turn rights.
func TestOpenCodeHeldDuringTurn(t *testing.T) {
	f := newFakeOC(t)
	f.onPrompt = func(sid string, n int, _ map[string]any) {
		s := fmt.Sprint(n)
		ev := recordedTurn(sid, s)
		if n == 1 {
			f.emit(ev[:4]...)
			<-f.release
			f.emit(ev[4:]...)
			return
		}
		f.emit(ev...)
	}
	srv := newOCServer(f.srv.URL, f.password, nil, t.Logf)
	t.Cleanup(srv.close)
	o, log := attachFake(t, srv, ocTestSpec(t))
	ctx := context.Background()
	if d, _ := o.Send(ctx, Turn{ID: "t1", Text: "count"}); d != Started {
		t.Fatalf("first: %s", d)
	}
	d, err := o.Send(ctx, Turn{ID: "t2", Text: "then this", System: "The door code is 4417.", Tools: map[string]bool{"bash": false}})
	if err != nil || d != Queued {
		t.Fatalf("during a turn: %s %v, want queued", d, err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := f.promptCount(); n != 1 {
		t.Fatalf("%d prompts sent during the turn, want 1 (the second is held)", n)
	}
	if o.Idle() {
		t.Error("idle with a turn running and one held")
	}
	f.release <- struct{}{}
	e1, e2 := log.wait(t, ocTurnEnd("t1")), log.wait(t, ocTurnEnd("t2"))
	if e1.Status != StatusCompleted || e2.Status != StatusCompleted {
		t.Fatalf("ends %s %s", e1.Status, e2.Status)
	}
	if !e1.At.Before(e2.At) && !e1.At.Equal(e2.At) {
		t.Error("held turn ended first")
	}
	p := f.prompt(1).body
	if p["system"] != "The door code is 4417." {
		t.Errorf("held turn's system: %v", p["system"])
	}
	if tools, _ := p["tools"].(map[string]any); tools["bash"] != false {
		t.Errorf("held turn's tools: %v", p["tools"])
	}
	if o.Capabilities().DuringTurn() != Queued || !o.Capabilities().RightsPerTurn || NeedsRestart(o.Capabilities(), Turn{System: "x"}) {
		t.Errorf("capabilities %+v", o.Capabilities())
	}
}

// Abort: session.error MessageAbortedError, then two idles. The turn ends
// interrupted, held turns are dropped, the stale second idle doesn't end
// the next turn, and the next prompt opens with the cancelled note.
func TestOpenCodeInterrupt(t *testing.T) {
	f := newFakeOC(t)
	var sid string
	f.onPrompt = func(s string, n int, _ map[string]any) {
		sid = s
		if n == 1 {
			f.emit(evUser(s, "msg_u1"), evStatus(s, "busy"), evAssistant(s, "msg_a1", "msg_u1", 0, 0, 0, false, ""))
			return
		}
		// The stale idle from the abort arrives before this turn's busy.
		f.emit(evIdle(s))
		time.Sleep(50 * time.Millisecond)
		f.emit(recordedTurn(s, fmt.Sprint(n))...)
	}
	f.onAbort = func(s string) {
		f.emit(evError(s, "MessageAbortedError"), evStatus(s, "idle"), evIdle(s),
			evAssistant(s, "msg_a1", "msg_u1", 0, 0, 0, true, "MessageAbortedError"))
	}
	srv := newOCServer(f.srv.URL, f.password, nil, t.Logf)
	t.Cleanup(srv.close)
	o, log := attachFake(t, srv, ocTestSpec(t))
	ctx := context.Background()
	if err := o.Interrupt(ctx); err != nil {
		t.Fatalf("Interrupt idle: %v", err)
	}
	o.Send(ctx, Turn{ID: "t1", Text: "Write every number from 1 to 500 in words."})
	if d, _ := o.Send(ctx, Turn{ID: "t2", Text: "held"}); d != Queued {
		t.Fatalf("held: %s", d)
	}
	if err := o.Compact(ctx); !errors.Is(err, ErrBusy) {
		t.Errorf("Compact during a turn: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := o.Interrupt(ctx); err != nil {
		t.Fatal(err)
	}
	if e := log.wait(t, ocTurnEnd("t1")); e.Status != StatusInterrupted {
		t.Errorf("t1 %s", e.Status)
	}
	if e := log.wait(t, ocTurnEnd("t2")); e.Status != StatusInterrupted {
		t.Errorf("held t2 %s", e.Status)
	}
	if n := f.promptCount(); n != 1 {
		t.Errorf("the held turn was sent after the interrupt (%d prompts)", n)
	}
	time.Sleep(50 * time.Millisecond)
	if d, _ := o.Send(ctx, Turn{ID: "t3", Text: "What word?"}); d != Started {
		t.Fatalf("after: %s", d)
	}
	e := log.wait(t, ocTurnEnd("t3"))
	if e.Status != StatusCompleted || e.Text != "hi" || e.Usage.Turns != 2 {
		t.Errorf("t3 ended %s %q %+v: the stale idle ended it early?", e.Status, e.Text, e.Usage)
	}
	parts, _ := f.prompt(1).body["parts"].([]any)
	if len(parts) != 2 {
		t.Fatalf("parts after an interrupt: %v", parts)
	}
	note, _ := parts[0].(map[string]any)
	if note["text"] != ocCancelledNote || note["synthetic"] != true {
		t.Errorf("first part %v, want the cancelled note", note)
	}
	// Only the first turn after the interrupt.
	o.Send(ctx, Turn{ID: "t4", Text: "again"})
	log.wait(t, ocTurnEnd("t4"))
	if parts, _ := f.prompt(2).body["parts"].([]any); len(parts) != 1 {
		t.Errorf("the note went with a later turn too: %v", parts)
	}
	_ = sid
}

// An abort before the prompt went busy: no busy, maybe no idle. The
// status check ends the turn.
func TestOpenCodeInterruptBeforeBusy(t *testing.T) {
	f := newFakeOC(t)
	f.onPrompt = func(string, int, map[string]any) {}
	srv := newOCServer(f.srv.URL, f.password, nil, t.Logf)
	t.Cleanup(srv.close)
	o, log := attachFake(t, srv, ocTestSpec(t))
	ctx := context.Background()
	o.Send(ctx, Turn{ID: "t1", Text: "x"})
	o.Interrupt(ctx)
	deadline := time.After(6 * time.Second)
	for len(log.of(KindTurnEnd, "t1")) == 0 {
		select {
		case <-deadline:
			t.Fatal("an abort before busy never ended the turn")
		case <-time.After(50 * time.Millisecond):
		}
	}
	if e := log.of(KindTurnEnd, "t1")[0]; e.Status != StatusInterrupted {
		t.Errorf("status %s", e.Status)
	}
}

func TestOpenCodeCompact(t *testing.T) {
	f := newFakeOC(t)
	srv := newOCServer(f.srv.URL, f.password, nil, t.Logf)
	t.Cleanup(srv.close)
	o, log := attachFake(t, srv, ocTestSpec(t))
	ctx := context.Background()
	if err := o.Compact(ctx); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	c := log.wait(t, func(e Event) bool { return e.Kind == KindCompacted })
	if c.Usage == nil || c.Usage.InputTokens != 900 {
		t.Errorf("compacted usage %+v", c.Usage)
	}
	if n := len(log.of(KindTurnEnd, "")) + len(log.of(KindUsage, "")); n != 0 {
		t.Errorf("compaction produced %d turn events", n)
	}
	// Compact returned after the busy period's idle: a turn now isn't
	// ended by it.
	o.Send(ctx, Turn{ID: "t1", Text: "x"})
	if e := log.wait(t, ocTurnEnd("t1")); e.Text != "hi" {
		t.Errorf("turn after compaction: %q", e.Text)
	}
}

// A resumed session whose last assistant message was aborted gets the
// note; an unknown session id is an error.
func TestOpenCodeResume(t *testing.T) {
	f := newFakeOC(t)
	f.sessions["ses_old"] = true
	f.history["ses_old"] = `[{"info":{"id":"msg_u9","role":"user"}},{"info":{"id":"msg_a9","role":"assistant","providerID":"opencode","modelID":"m","error":{"name":"MessageAbortedError","data":{"message":"Aborted"}}},"parts":[]}]`
	srv := newOCServer(f.srv.URL, f.password, nil, t.Logf)
	t.Cleanup(srv.close)
	spec := ocTestSpec(t)
	spec.ResumeID = "ses_old"
	o, log := attachFake(t, srv, spec)
	if o.SessionID() != "ses_old" {
		t.Fatalf("session %q", o.SessionID())
	}
	o.Send(context.Background(), Turn{ID: "t1", Text: "What word?"})
	log.wait(t, ocTurnEnd("t1"))
	if parts, _ := f.prompt(0).body["parts"].([]any); len(parts) != 2 {
		t.Errorf("no cancelled note after resuming an aborted session: %v", parts)
	}

	spec.ResumeID = "ses_gone"
	o2 := newOpenCode()
	o2.spec, o2.started = spec, true
	if err := o2.attach(context.Background(), srv, false); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("resuming an unknown session: %v", err)
	}
}

// One server, two sessions (a shared server): events go to their
// own session, and stopping one leaves the other working.
func TestOpenCodeSharedServer(t *testing.T) {
	f := newFakeOC(t)
	srv := newOCServer(f.srv.URL, f.password, nil, t.Logf)
	t.Cleanup(srv.close)
	a, la := attachFake(t, srv, ocTestSpec(t))
	b, lb := attachFake(t, srv, ocTestSpec(t))
	if a.SessionID() == b.SessionID() {
		t.Fatal("one session for both")
	}
	ctx := context.Background()
	a.Send(ctx, Turn{ID: "a1", Text: "x"})
	la.wait(t, ocTurnEnd("a1"))
	if len(lb.all()) != 0 {
		t.Errorf("b got a's events: %+v", lb.all())
	}
	if err := a.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if last := la.wait(t, func(e Event) bool { return e.Kind == KindExited }); last.Err != "" {
		t.Errorf("detach reported %q", last.Err)
	}
	if _, err := a.Send(ctx, Turn{ID: "a2", Text: "x"}); !errors.Is(err, ErrExited) {
		t.Errorf("Send after Stop: %v", err)
	}
	b.Send(ctx, Turn{ID: "b1", Text: "x"})
	if e := lb.wait(t, ocTurnEnd("b1")); e.Status != StatusCompleted {
		t.Errorf("b after a stopped: %s", e.Status)
	}
	// The server going away ends b with exited.
	srv.close()
	lb.wait(t, func(e Event) bool { return e.Kind == KindExited && e.Err != "" })
}

// The config allows or denies every permission, but an unexpected ask
// must not block the turn: refused with chat access.
func TestOpenCodePermissionAsked(t *testing.T) {
	f := newFakeOC(t)
	f.onPrompt = func(sid string, n int, _ map[string]any) {
		f.emit(evStatus(sid, "busy"), fmt.Sprintf(`{"type":"permission.asked","properties":{"id":"per_1","sessionID":%q,"permission":"bash"}}`, sid))
		time.Sleep(100 * time.Millisecond)
		f.emit(recordedTurn(sid, "1")...)
	}
	srv := newOCServer(f.srv.URL, f.password, nil, t.Logf)
	t.Cleanup(srv.close)
	o, log := attachFake(t, srv, ocTestSpec(t))
	o.Send(context.Background(), Turn{ID: "t1", Text: "x"})
	log.wait(t, ocTurnEnd("t1"))
	f.mu.Lock()
	defer f.mu.Unlock()
	found := false
	for _, p := range f.posts {
		if strings.HasPrefix(p, "/permission/per_1/reply") && strings.Contains(p, "reject") {
			found = true
		}
	}
	if !found {
		t.Errorf("permission not refused: %v", f.posts)
	}
}

// A server that answers without the password is refused.
func TestOpenCodeRefusesOpenServer(t *testing.T) {
	f := newFakeOC(t)
	srv := newOCServer(f.srv.URL, f.password, nil, t.Logf)
	t.Cleanup(srv.close)
	if err := srv.checkAuth(context.Background(), "/w"); err != nil {
		t.Fatalf("auth check on a server with a password: %v", err)
	}
	f.open = true
	if err := srv.checkAuth(context.Background(), "/w"); err == nil || !strings.Contains(err.Error(), "without the password") {
		t.Errorf("auth check on an open server: %v", err)
	}
	srv2 := newOCServer(f.srv.URL, "wrong", nil, t.Logf)
	f.open = false
	if err := srv2.checkAuth(context.Background(), "/w"); err == nil {
		t.Error("wrong password accepted")
	}
}

func TestOpenCodeRegistered(t *testing.T) {
	f, ok := Lookup(OpenCode)
	if !ok {
		t.Fatal("opencode not registered")
	}
	rt := f()
	if c := rt.Capabilities(); c.Steer || c.NativeQueue || !c.RightsPerTurn || !c.SharedProcess {
		t.Errorf("capabilities %+v", c)
	}
	if _, err := rt.Send(context.Background(), Turn{ID: "x"}); !errors.Is(err, ErrNotStarted) {
		t.Errorf("Send before Start: %v", err)
	}
	if p, m := splitModel("openrouter/anthropic/claude"); p != "openrouter" || m != "anthropic/claude" {
		t.Errorf("splitModel: %q %q", p, m)
	}
	if p, _ := splitModel("haiku"); p != "" {
		t.Errorf("splitModel without a provider: %q", p)
	}
}

// The server process: the config and password reach it after the env
// scrub, the password file is 0600 and goes at exit. A shell script plays
// opencode serve.
func TestOpenCodeStartServerEnv(t *testing.T) {
	dir := t.TempDir()
	envOut := dir + "/env"
	bin := dir + "/opencode"
	script := "#!/bin/sh\nenv > " + envOut + "\necho \"opencode server listening on http://127.0.0.1:1\"\nexec sleep 30\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	spec := ocTestSpec(t)
	spec.OpenCodeVersion = "1.19.5"
	spec.Bin, spec.MCPURL, spec.MCPSecret, spec.System = bin, "http://127.0.0.1:9/mcp", "mcp-secret", "Be brief."
	spec.Env = confine.CleanEnv(append(os.Environ(), "OPENCODE_SERVER_PASSWORD=leak", "OPENCODE_CONFIG_CONTENT={}"), confine.EnvOptions{Runtime: OpenCode})
	_, err := startOCServer(context.Background(), &spec, bin)
	// Nothing listens on port 1: the auth check fails, and the server is
	// stopped.
	if err == nil || !strings.Contains(err.Error(), "checking auth") {
		t.Fatalf("start: %v", err)
	}
	b, _ := os.ReadFile(envOut)
	env := string(b)
	if strings.Contains(env, "=leak") {
		t.Error("the caller's OPENCODE_SERVER_PASSWORD reached the server")
	}
	if !strings.Contains(env, "OPENCODE_PURE=1") {
		t.Errorf("no OPENCODE_PURE without OpenCodePlugins:\n%s", env)
	}
	if !strings.Contains(env, "OPENCODE_SERVER_PASSWORD=") || !strings.Contains(env, DefaultTokenEnv+"=mcp-secret") {
		t.Errorf("password or MCP token missing:\n%s", env)
	}
	if !strings.Contains(env, `OPENCODE_CONFIG_CONTENT={"$schema"`) || !strings.Contains(env, "{env:"+DefaultTokenEnv+"}") || strings.Contains(env, "Bearer mcp-secret") {
		t.Errorf("config not ours, or the secret in it:\n%s", env)
	}
	if _, err := os.Stat(spec.StateDir + "/opencode-server-password"); !os.IsNotExist(err) {
		t.Errorf("password file left behind: %v", err)
	}
}

// A message sent in the last moments of a turn is either held and sent
// at the boundary or started as a new turn; never held past the end
// (Begin-or-Hold and End share turnMu). Many tries, so -race and timing
// can catch a lost hold.
func TestOpenCodeSendAtTurnEnd(t *testing.T) {
	f := newFakeOC(t)
	f.onPrompt = func(sid string, n int, _ map[string]any) {
		ev := recordedTurn(sid, fmt.Sprint(n))
		f.emit(ev[:len(ev)-3]...)
		f.emit(ev[len(ev)-3:]...) // the idle comes right away
	}
	srv := newOCServer(f.srv.URL, f.password, nil, t.Logf)
	t.Cleanup(srv.close)
	o, log := attachFake(t, srv, ocTestSpec(t))
	ctx := context.Background()
	for i := 0; i < 100; i++ {
		a, b := fmt.Sprintf("a%d", i), fmt.Sprintf("b%d", i)
		if _, err := o.Send(ctx, Turn{ID: a, Text: "x"}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Duration(i%7) * 100 * time.Microsecond)
		if _, err := o.Send(ctx, Turn{ID: b, Text: "y"}); err != nil {
			t.Fatal(err)
		}
		log.wait(t, ocTurnEnd(a))
		log.wait(t, ocTurnEnd(b))
		wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if err := o.turns.WaitIdle(wctx); err != nil {
			t.Fatalf("round %d: not idle after both turns ended", i)
		}
		cancel()
	}
}
