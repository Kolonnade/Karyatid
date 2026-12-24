package runtime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// The Codex adapter on recorded JSON-RPC: testdata/codex-appserver.jsonl
// is what the adapter wrote (">") and codex app-server 0.177.1 answered ("<")
// during a real conformance run (gpt-6-luna, low effort, the Seatbelt
// sandbox and proxy), with deltas, rate limits and moderation metadata
// left out and folders replaced. The fake server below plays the server's
// side back, one recorded segment per request the adapter sends.

type rpcIn struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

// fakeAppServer is the server's end of the adapter's pipes. handle gets
// every request and notification the adapter sends; replies to server requests go
// to replies.
type fakeAppServer struct {
	t      *testing.T
	out    *io.PipeWriter
	wmu    sync.Mutex
	handle func(s *fakeAppServer, m rpcIn)

	mu       sync.Mutex
	requests []rpcIn
	replies  []rpcIn
}

func (s *fakeAppServer) write(line string) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_, _ = io.WriteString(s.out, line+"\n")
}

func (s *fakeAppServer) send(v any) {
	b, _ := json.Marshal(v)
	s.write(string(b))
}

func (s *fakeAppServer) result(id json.RawMessage, v any) {
	s.send(map[string]any{"jsonrpc": "2.0", "id": id, "result": v})
}

func (s *fakeAppServer) requestsFor(method string) []rpcIn {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []rpcIn
	for _, r := range s.requests {
		if r.Method == method {
			out = append(out, r)
		}
	}
	return out
}

// startFake attaches a codex adapter to a fake server and runs the
// handshake.
func startFake(t *testing.T, spec Spec, handle func(s *fakeAppServer, m rpcIn)) (*codex, *fakeAppServer, *events) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	s := &fakeAppServer{t: t, out: outW, handle: handle}
	go func() {
		sc := bufio.NewScanner(inR)
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		for sc.Scan() {
			var m rpcIn
			if json.Unmarshal(sc.Bytes(), &m) != nil {
				continue
			}
			s.mu.Lock()
			if m.Method == "" {
				s.replies = append(s.replies, m)
			} else {
				s.requests = append(s.requests, m)
			}
			s.mu.Unlock()
			if m.Method != "" {
				s.handle(s, m)
			}
		}
		// the adapter closed stdin: the server exits.
		outW.Close()
	}()
	if spec.Runtime == "" {
		spec.Runtime = Codex
	}
	if spec.WorkDir == "" {
		spec.WorkDir = t.TempDir()
	}
	c := newCodex()
	c.spec = spec
	ev := collect(c.Events())
	c.attach(inW, outR)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.handshake(ctx); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.Stop(ctx)
	})
	return c, s, ev
}

// replay plays one recorded server process back: each request the adapter sends
// gets the server lines recorded after it, with the response's id set to
// the request's.
func replay(t *testing.T, segs []segment) func(s *fakeAppServer, m rpcIn) {
	var mu sync.Mutex
	i := 0
	return func(s *fakeAppServer, m rpcIn) {
		mu.Lock()
		if i >= len(segs) {
			mu.Unlock()
			t.Errorf("the adapter sent %s after the recording ended", m.Method)
			return
		}
		seg := segs[i]
		i++
		mu.Unlock()
		if seg.method != m.Method {
			t.Errorf("request %d: the adapter sent %s, the recording has %s", i, m.Method, seg.method)
		}
		for _, l := range seg.lines {
			var r rpcIn
			_ = json.Unmarshal([]byte(l), &r)
			if r.Method == "" && string(r.ID) == string(seg.id) {
				var obj map[string]json.RawMessage
				_ = json.Unmarshal([]byte(l), &obj)
				obj["id"] = m.ID
				b, _ := json.Marshal(obj)
				l = string(b)
			}
			s.write(l)
		}
	}
}

type segment struct {
	method string
	id     json.RawMessage
	sent   string
	lines  []string
}

// recording reads the testdata into one list of segments per server
// process (a new process starts with initialize).
func recording(t *testing.T) [][]segment {
	t.Helper()
	b, err := os.ReadFile("testdata/codex-appserver.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var procs [][]segment
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		dir, body, _ := strings.Cut(line, " ")
		switch dir {
		case ">":
			var m rpcIn
			if err := json.Unmarshal([]byte(body), &m); err != nil {
				t.Fatalf("bad line %q: %v", line, err)
			}
			if m.Method == "initialize" {
				procs = append(procs, nil)
			}
			p := &procs[len(procs)-1]
			*p = append(*p, segment{method: m.Method, id: m.ID, sent: body})
		case "<":
			p := procs[len(procs)-1]
			p[len(p)-1].lines = append(p[len(p)-1].lines, body)
		}
	}
	return procs
}

// events records an adapter's events.
type events struct {
	mu     sync.Mutex
	list   []Event
	closed bool
	change chan struct{}
}

func collect(ch <-chan Event) *events {
	e := &events{change: make(chan struct{})}
	go func() {
		for ev := range ch {
			e.mu.Lock()
			e.list = append(e.list, ev)
			close(e.change)
			e.change = make(chan struct{})
			e.mu.Unlock()
		}
		e.mu.Lock()
		e.closed = true
		close(e.change)
		e.change = make(chan struct{})
		e.mu.Unlock()
	}()
	return e
}

func (e *events) wait(t *testing.T, f func(Event) bool) Event {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		e.mu.Lock()
		for _, ev := range e.list {
			if f(ev) {
				e.mu.Unlock()
				return ev
			}
		}
		ch := e.change
		e.mu.Unlock()
		select {
		case <-ch:
		case <-deadline:
			t.Fatalf("event not seen within 5s; have %d events", len(e.all()))
		}
	}
}

func (e *events) all() []Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Event(nil), e.list...)
}

func (e *events) of(kind Kind, turn string) []Event {
	var out []Event
	for _, ev := range e.all() {
		if ev.Kind == kind && (turn == "" || ev.TurnID == turn) {
			out = append(out, ev)
		}
	}
	return out
}

func turnEnd(id string) func(Event) bool {
	return func(e Event) bool { return e.Kind == KindTurnEnd && e.TurnID == id }
}

func codexSend(t *testing.T, c *codex, id, text string) Delivery {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d, err := c.Send(ctx, Turn{ID: id, Text: text})
	if err != nil {
		t.Fatalf("Send %s: %v", id, err)
	}
	return d
}

const recordedThread = "01a00000-0000-7000-8000-000000000001"

func TestCodexRecordedSession(t *testing.T) {
	procs := recording(t)
	spec := Spec{Model: "gpt-6-luna", Effort: "low", System: "You are a test agent. Your codename is Marigold.",
		MCPURL: "http://127.0.0.1:1/mcp", MCPSecret: "s3cret", Outer: true, Access: "chat"}
	c, s, ev := startFake(t, spec, replay(t, procs[0]))

	if c.SessionID() != recordedThread {
		t.Fatalf("SessionID %q, want %q", c.SessionID(), recordedThread)
	}
	// thread/start carries the one-shot profile's settings.
	ts := s.requestsFor("thread/start")
	if len(ts) != 1 {
		t.Fatalf("%d thread/start requests", len(ts))
	}
	var p struct {
		Model, Cwd, ApprovalPolicy, Sandbox, DeveloperInstructions string
		Config                                                     map[string]json.RawMessage
	}
	_ = json.Unmarshal(ts[0].Params, &p)
	if p.ApprovalPolicy != "never" || p.Sandbox != "danger-full-access" || p.Model != "gpt-6-luna" || p.DeveloperInstructions != spec.System {
		t.Errorf("thread/start params: %+v", p)
	}
	if !bytes.Contains(p.Config["mcp_servers"], []byte(`"bearer_token_env_var":"KARYATID_MCP_TOKEN"`)) || bytes.Contains(ts[0].Params, []byte("s3cret")) {
		t.Errorf("the app's MCP server by bearer variable, never the secret: %s", p.Config["mcp_servers"])
	}
	if string(p.Config["features"]) != `{"apps":false}` || string(p.Config["model_reasoning_effort"]) != `"low"` {
		t.Errorf("config: %s %s", p.Config["features"], p.Config["model_reasoning_effort"])
	}

	// 1: a turn with an MCP call; usage summed over its three model calls.
	if d := codexSend(t, c, "t1", "Remember the word tangerine. Then call the whisper tool …"); d != Started {
		t.Fatalf("t1: %s", d)
	}
	e := ev.wait(t, turnEnd("t1"))
	if e.Status != StatusCompleted || e.Text != "periwinkle Marigold" {
		t.Errorf("t1 ended %s %q", e.Status, e.Text)
	}
	if e.Usage.Tokens() != 34623 || e.Usage.CacheReadTokens != 30336 || e.Usage.Turns != 3 || e.Usage.ToolCalls != 1 || e.Usage.Model != "gpt-6-luna" {
		t.Errorf("t1 usage %+v, want the thread total's growth 34623 (30336 cached) over 3 calls, 1 tool call", *e.Usage)
	}
	steps := ev.of(KindStep, "t1")
	if len(steps) != 1 || steps[0].Step.Text != "Calling whisper" {
		t.Errorf("t1 steps %+v", steps)
	}
	if us := ev.of(KindUsage, "t1"); len(us) != 1 {
		t.Errorf("t1: %d usage events", len(us))
	}
	if !c.Idle() {
		t.Error("not idle after t1")
	}

	// 2: steer a running turn.
	if d := codexSend(t, c, "t2", "Count from 1 to 40, one number per line, then say DONE."); d != Started {
		t.Fatalf("t2: %s", d)
	}
	if d := codexSend(t, c, "t3", "Stop counting. Reply with just the word STEERED."); d != Steered {
		t.Fatalf("t3: %s, want steered", d)
	}
	steer := s.requestsFor("turn/steer")
	if len(steer) != 1 || !bytes.Contains(steer[0].Params, []byte(`"expectedTurnId":"01a00000-0000-7000-8000-000000000005"`)) {
		t.Errorf("turn/steer: %+v", steer)
	}
	e = ev.wait(t, turnEnd("t2"))
	if e.Status != StatusCompleted || e.Text != "STEERED" || e.Usage.Tokens() != 57929-34623 {
		t.Errorf("t2 ended %s %q, %d tokens", e.Status, e.Text, e.Usage.Tokens())
	}

	// 3: interrupt. Codex then repeats t2's last call as t4's "last" with
	// the total unchanged: t4 used no reported tokens.
	if d := codexSend(t, c, "t4", "Run the shell command `sleep 60` …"); d != Started {
		t.Fatalf("t4: %s", d)
	}
	ev.wait(t, func(e Event) bool { return e.Kind == KindText && e.TurnID == "t4" })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Compact(ctx); !errors.Is(err, ErrBusy) {
		t.Errorf("Compact during a turn: %v", err)
	}
	if err := c.Interrupt(ctx); err != nil {
		t.Fatalf("Interrupt: %v", err)
	}
	e = ev.wait(t, turnEnd("t4"))
	if e.Status != StatusInterrupted || e.Usage.Tokens() != 0 {
		t.Errorf("t4 ended %s with %d tokens, want interrupted with 0", e.Status, e.Usage.Tokens())
	}
	if e.Text != "Running the requested command now." {
		t.Errorf("t4 text %q: the commentary stands in when there's no final answer", e.Text)
	}

	// 4: compact: Codex's compaction turn is swallowed.
	if err := c.Compact(ctx); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	ev.wait(t, func(e Event) bool { return e.Kind == KindCompacted })
	if !c.Idle() {
		t.Error("not idle after Compact")
	}

	// 5: stop.
	if err := c.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	ev.wait(t, func(e Event) bool { return e.Kind == KindExited })
	all := ev.all()
	if all[len(all)-1].Kind != KindExited || all[len(all)-1].SessionID != recordedThread {
		t.Errorf("last event %+v", all[len(all)-1])
	}
	for _, x := range all {
		if (x.Kind == KindTurnEnd || x.Kind == KindUsage) && !strings.HasPrefix(x.TurnID, "t") {
			t.Errorf("%s for %q (the compaction must not end a turn)", x.Kind, x.TurnID)
		}
	}
	if len(ev.of(KindTurnEnd, "")) != 3 {
		t.Errorf("%d turn ends, want 3 (t1, t2, t4)", len(ev.of(KindTurnEnd, "")))
	}
	if _, err := c.Send(ctx, Turn{ID: "late", Text: "OK"}); !errors.Is(err, ErrExited) {
		t.Errorf("Send after Stop: %v", err)
	}
}

func TestCodexRecordedResume(t *testing.T) {
	procs := recording(t)
	spec := Spec{Model: "gpt-6-luna", Effort: "low", ResumeID: recordedThread, MCPURL: "http://127.0.0.1:1/mcp", Outer: true}
	c, s, ev := startFake(t, spec, replay(t, procs[1]))
	r := s.requestsFor("thread/resume")
	if len(r) != 1 || !bytes.Contains(r[0].Params, []byte(`"excludeTurns":true`)) || !bytes.Contains(r[0].Params, []byte(`"threadId":"`+recordedThread+`"`)) {
		t.Fatalf("thread/resume: %+v", r)
	}
	if c.SessionID() != recordedThread {
		t.Errorf("SessionID %q", c.SessionID())
	}
	codexSend(t, c, "t5", "What word did I ask you to remember …")
	e := ev.wait(t, turnEnd("t5"))
	// The update right after the resume gives the thread's total; the
	// turn's usage is what it added.
	if e.Text != "tangerine" || e.Usage.Tokens() != 70036-57929 || e.Usage.Turns != 1 {
		t.Errorf("t5 ended %q with %d tokens (%d calls)", e.Text, e.Usage.Tokens(), e.Usage.Turns)
	}
}

// scripted is a minimal server: initialize and thread/start answer, the
// rest is the test's.
func scripted(thread string, more func(s *fakeAppServer, m rpcIn)) func(s *fakeAppServer, m rpcIn) {
	return func(s *fakeAppServer, m rpcIn) {
		switch m.Method {
		case "initialize":
			s.result(m.ID, map[string]any{"userAgent": "fake"})
		case "initialized":
		case "thread/start", "thread/resume":
			s.result(m.ID, map[string]any{"thread": map[string]any{"id": thread}, "model": "gpt-test"})
		default:
			more(s, m)
		}
	}
}

func note(method string, params map[string]any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
}

func TestCodexDeclinesServerRequests(t *testing.T) {
	c, s, _ := startFake(t, Spec{}, scripted("th", func(*fakeAppServer, rpcIn) {}))
	want := map[string]string{
		"item/commandExecution/requestApproval": `{"decision":"decline"}`,
		"item/fileChange/requestApproval":       `{"decision":"decline"}`,
		"execCommandApproval":                   `{"decision":"denied"}`,
		"mcpServer/elicitation/request":         `{"action":"decline"}`,
		"item/tool/requestUserInput":            `{"answers":{}}`,
		"item/permissions/requestApproval":      `{"permissions":{}}`,
		"attestation/generate":                  ``,
	}
	n := 0
	for method := range want {
		n++
		s.send(map[string]any{"jsonrpc": "2.0", "id": "srv-" + method, "method": method, "params": map[string]any{"threadId": "th"}})
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		s.mu.Lock()
		got := len(s.replies)
		s.mu.Unlock()
		if got >= n || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.replies) != n {
		t.Fatalf("%d replies to %d server requests", len(s.replies), n)
	}
	for _, r := range s.replies {
		var id string
		_ = json.Unmarshal(r.ID, &id)
		w := want[strings.TrimPrefix(id, "srv-")]
		if w == "" {
			if len(r.Error) == 0 {
				t.Errorf("%s: answered %s, want an error", id, r.Result)
			}
			continue
		}
		if string(r.Result) != w {
			t.Errorf("%s: answered %s, want %s", id, r.Result, w)
		}
	}
	_ = c
}

// A steer that arrives as the turn ends fails; the message then starts a
// turn of its own.
func TestCodexSteerAfterTurnEnded(t *testing.T) {
	turnN := 0
	c, s, ev := startFake(t, Spec{}, scripted("th", func(s *fakeAppServer, m rpcIn) {
		switch m.Method {
		case "turn/start":
			turnN++
			id := []string{"", "turn-a", "turn-b"}[turnN]
			s.result(m.ID, map[string]any{"turn": map[string]any{"id": id, "status": "inProgress"}})
			if turnN == 2 {
				s.send(note("turn/completed", map[string]any{"threadId": "th", "turn": map[string]any{"id": "turn-b", "status": "completed",
					"items": []any{map[string]any{"type": "agentMessage", "text": "B", "phase": "final_answer"}}}}))
			}
		case "turn/steer":
			// The turn ends first, then the steer is refused.
			s.send(note("turn/completed", map[string]any{"threadId": "th", "turn": map[string]any{"id": "turn-a", "status": "completed",
				"items": []any{map[string]any{"type": "agentMessage", "text": "A", "phase": "final_answer"}}}}))
			s.send(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32600, "message": "no active turn to steer"}})
		}
	}))
	codexSend(t, c, "a", "first")
	if d := codexSend(t, c, "b", "second"); d != Started {
		t.Fatalf("Send after the turn ended under it: %s, want started", d)
	}
	if e := ev.wait(t, turnEnd("a")); e.Text != "A" {
		t.Errorf("a: %q", e.Text)
	}
	if e := ev.wait(t, turnEnd("b")); e.Text != "B" || e.Status != StatusCompleted {
		t.Errorf("b: %s %q", e.Status, e.Text)
	}
	if len(s.requestsFor("turn/start")) != 2 {
		t.Errorf("%d turn/start", len(s.requestsFor("turn/start")))
	}
}

// A server that dies mid-turn fails the turn, then exits.
func TestCodexServerDies(t *testing.T) {
	c, _, ev := startFake(t, Spec{}, scripted("th", func(s *fakeAppServer, m rpcIn) {
		if m.Method == "turn/start" {
			s.result(m.ID, map[string]any{"turn": map[string]any{"id": "turn-a", "status": "inProgress"}})
			s.send(note("thread/tokenUsage/updated", map[string]any{"threadId": "th", "turnId": "turn-a",
				"tokenUsage": map[string]any{"last": map[string]any{"inputTokens": 100, "cachedInputTokens": 40, "outputTokens": 5},
					"total": map[string]any{"inputTokens": 100, "cachedInputTokens": 40, "outputTokens": 5}}}))
			// Another thread's turn end (a shared server) is not ours.
			s.send(note("turn/completed", map[string]any{"threadId": "other", "turn": map[string]any{"id": "x", "status": "completed"}}))
			s.out.Close()
		}
	}))
	codexSend(t, c, "a", "go")
	e := ev.wait(t, turnEnd("a"))
	if e.Status != StatusFailed || !strings.Contains(e.Err, "exited") {
		t.Errorf("turn ended %s %q, want failed: the process exited", e.Status, e.Err)
	}
	ev.wait(t, func(e Event) bool { return e.Kind == KindExited })
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := c.Send(ctx, Turn{ID: "b", Text: "x"}); !errors.Is(err, ErrExited) {
		t.Errorf("Send after exit: %v", err)
	}
	if err := c.Interrupt(ctx); !errors.Is(err, ErrExited) {
		t.Errorf("Interrupt after exit: %v", err)
	}
}

// Without the outer sandbox the thread runs in Codex's workspace-write
// sandbox, with the user's MCP servers off.
func TestCodexThreadSettingsUnconfined(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(home+"/config.toml", []byte("[mcp_servers.node_repl]\ncommand = \"x\"\n[mcp_servers.\"my-srv\"]\nurl = \"y\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, s, _ := startFake(t, Spec{CodexHome: home, CodexNetwork: true, Access: "workspace"}, scripted("th", func(*fakeAppServer, rpcIn) {}))
	p := string(s.requestsFor("thread/start")[0].Params)
	for _, want := range []string{`"sandbox":"workspace-write"`, `"node_repl":{"enabled":false}`, `"my-srv":{"enabled":false}`, `"network_access":true`} {
		if !strings.Contains(p, want) {
			t.Errorf("thread/start lacks %s: %s", want, p)
		}
	}
	if strings.Contains(p, "developerInstructions") {
		t.Errorf("no system prompt, no developerInstructions: %s", p)
	}
}

// Codex refuses to interrupt a turn it has only just started: Interrupt asks
// again until it is accepted.
func TestCodexInterruptAtOnce(t *testing.T) {
	refusals := 3
	c, s, ev := startFake(t, Spec{}, scripted("th", func(s *fakeAppServer, m rpcIn) {
		switch m.Method {
		case "turn/start":
			s.result(m.ID, map[string]any{"turn": map[string]any{"id": "turn-a", "status": "inProgress"}})
		case "turn/interrupt":
			if refusals > 0 {
				refusals--
				s.send(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32600, "message": "no active turn to interrupt"}})
				return
			}
			s.result(m.ID, map[string]any{})
			s.send(note("turn/completed", map[string]any{"threadId": "th", "turn": map[string]any{"id": "turn-a", "status": "interrupted"}}))
		}
	}))
	codexSend(t, c, "a", "go")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Interrupt(ctx); err != nil {
		t.Fatal(err)
	}
	if e := ev.wait(t, turnEnd("a")); e.Status != StatusInterrupted {
		t.Errorf("turn ended %s", e.Status)
	}
	if n := len(s.requestsFor("turn/interrupt")); n != 4 {
		t.Errorf("%d turn/interrupt, want 4", n)
	}
}

// A turn that ends while Interrupt is being refused needs no interrupting,
// and the turn after it is left alone.
func TestCodexInterruptTurnEnds(t *testing.T) {
	c, _, ev := startFake(t, Spec{}, scripted("th", func(s *fakeAppServer, m rpcIn) {
		switch m.Method {
		case "turn/start":
			s.result(m.ID, map[string]any{"turn": map[string]any{"id": "turn-a", "status": "inProgress"}})
		case "turn/interrupt":
			s.send(note("turn/completed", map[string]any{"threadId": "th", "turn": map[string]any{"id": "turn-a", "status": "completed"}}))
			s.send(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32600, "message": "no active turn to interrupt"}})
		}
	}))
	codexSend(t, c, "a", "go")
	if err := c.Interrupt(context.Background()); err != nil {
		t.Error(err)
	}
	if e := ev.wait(t, turnEnd("a")); e.Status != StatusCompleted {
		t.Errorf("turn ended %s", e.Status)
	}
}

// A Codex that keeps refusing is an error, not an endless wait.
func TestCodexInterruptRefused(t *testing.T) {
	c, s, _ := startFake(t, Spec{}, scripted("th", func(s *fakeAppServer, m rpcIn) {
		switch m.Method {
		case "turn/start":
			s.result(m.ID, map[string]any{"turn": map[string]any{"id": "turn-a", "status": "inProgress"}})
		case "turn/interrupt":
			s.send(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32600, "message": "no active turn to interrupt"}})
		}
	}))
	defer s.out.Close() // the turn never ends by itself
	codexSend(t, c, "a", "go")
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if err := c.Interrupt(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("with a deadline: %v", err)
	}
	old := codexInterruptWait
	codexInterruptWait = 100 * time.Millisecond
	defer func() { codexInterruptWait = old }()
	if err := c.Interrupt(context.Background()); err == nil || !strings.Contains(err.Error(), "no active turn") {
		t.Errorf("without a deadline: %v", err)
	}
}
