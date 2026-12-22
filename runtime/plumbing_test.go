package runtime_test

import (
	"bytes"
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kolonnade/Karyatid/confine"
	"github.com/Kolonnade/Karyatid/runtime"
	"github.com/Kolonnade/Karyatid/usage"
)

func drain(t *testing.T, tr *runtime.Turns, n int) []runtime.Event {
	t.Helper()
	var out []runtime.Event
	for len(out) < n {
		select {
		case e := <-tr.Events():
			out = append(out, e)
		case <-time.After(2 * time.Second):
			t.Fatalf("got %d events, want %d: %+v", len(out), n, out)
		}
	}
	return out
}

func TestTurnsHoldQueueEnd(t *testing.T) {
	tr := runtime.NewTurns(32)
	if !tr.Idle() || !tr.Begin("a") || tr.Begin("b") {
		t.Fatal("Begin: want a to start and b refused")
	}
	tr.Queue("b")
	tr.Hold(runtime.Turn{ID: "c", Text: "held"})
	if tr.Idle() {
		t.Fatal("idle with turns waiting")
	}
	if next := tr.End(runtime.StatusCompleted, "A", "", &usage.Usage{InputTokens: 5}); next != nil || tr.Running() != "b" {
		t.Fatalf("after a: next %v running %q, want the queued b running and nothing to send", next, tr.Running())
	}
	next := tr.End(runtime.StatusCompleted, "B", "", nil)
	if next == nil || next.ID != "c" || tr.Running() != "c" {
		t.Fatalf("after b: next %v running %q, want held c to send", next, tr.Running())
	}
	tr.End(runtime.StatusInterrupted, "", "", nil)
	ev := drain(t, tr, 6)
	for i, want := range []string{"a", "a", "b", "b", "c", "c"} {
		kind := runtime.KindUsage
		if i%2 == 1 {
			kind = runtime.KindTurnEnd
		}
		if ev[i].TurnID != want || ev[i].Kind != kind || ev[i].Usage == nil {
			t.Errorf("event %d: %s %s, want %s %s with usage", i, ev[i].Kind, ev[i].TurnID, kind, want)
		}
	}
	if ev[5].Status != runtime.StatusInterrupted {
		t.Errorf("c ended %s", ev[5].Status)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := tr.WaitIdle(ctx); err != nil || !tr.Idle() {
		t.Fatalf("WaitIdle: %v", err)
	}
}

func TestTurnsFailAndExit(t *testing.T) {
	tr := runtime.NewTurns(32)
	tr.Begin("a")
	tr.Queue("b")
	tr.Hold(runtime.Turn{ID: "c"})
	go func() {
		tr.Fail("boom")
		tr.Exit(1, "boom", "sid")
		tr.Emit(runtime.Event{Kind: runtime.KindText}) // dropped after Exit
	}()
	var ends []string
	var last runtime.Event
	for e := range tr.Events() {
		if e.Kind == runtime.KindTurnEnd {
			if e.Status != runtime.StatusFailed {
				t.Errorf("%s ended %s, want failed", e.TurnID, e.Status)
			}
			ends = append(ends, e.TurnID)
		}
		last = e
	}
	if strings.Join(ends, ",") != "a,b,c" {
		t.Errorf("ended %v, want a,b,c", ends)
	}
	if last.Kind != runtime.KindExited || last.ExitCode != 1 || last.SessionID != "sid" {
		t.Errorf("last event %+v, want exited", last)
	}
	if !tr.Exited() || !tr.Idle() {
		t.Error("not exited and idle after Exit")
	}
}

func TestTurnsDropWaiting(t *testing.T) {
	tr := runtime.NewTurns(32)
	tr.Begin("a")
	tr.Hold(runtime.Turn{ID: "b"})
	tr.DropWaiting(runtime.StatusInterrupted, "")
	ev := drain(t, tr, 2)
	if ev[1].TurnID != "b" || ev[1].Status != runtime.StatusInterrupted {
		t.Fatalf("dropped turn: %+v", ev[1])
	}
	if tr.Running() != "a" || tr.Idle() {
		t.Fatal("the running turn must stay running until the tool ends it")
	}
}

// A process that ignores its input closing and SIGTERM is killed.
func TestProcessStopEscalates(t *testing.T) {
	spec := &runtime.Spec{WorkDir: t.TempDir(), StopGrace: 200 * time.Millisecond, Env: []string{"PATH=/usr/bin:/bin"}}
	p, err := runtime.StartProcess(spec, "/bin/sh", []string{"-c", `trap "" TERM; echo ready; while :; do sleep 1; done`}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go runtime.ReadLines(p.Stdout, func(l []byte) {
		select {
		case got <- string(l):
		default:
		}
	})
	if l := <-got; l != "ready" {
		t.Fatalf("read %q", l)
	}
	start := time.Now()
	if err := p.Stop(context.Background(), p.Stdin.Close); err != nil {
		t.Fatal(err)
	}
	if !p.Exited() || p.ExitCode() != -1 {
		t.Errorf("exited %v code %d, want killed", p.Exited(), p.ExitCode())
	}
	if d := time.Since(start); d < 400*time.Millisecond || d > 5*time.Second {
		t.Errorf("stopped in %s, want two graces then a kill", d)
	}
}

// The process gets Spec.Env plus the adapter's additions, nothing else
// of the host's environment, and the confinement's wrapping.
func TestProcessEnvAndConfine(t *testing.T) {
	t.Setenv("ACME_KEY", "must-not-leak")
	spec := &runtime.Spec{WorkDir: t.TempDir(), Env: []string{"PATH=/usr/bin:/bin", "SCRUBBED=1"}, Confine: prefixConfiner{}}
	p, err := runtime.StartProcess(spec, "/usr/bin/env", nil, []string{"ADDED=2"}, true)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	runtime.ReadLines(p.Stdout, func(l []byte) { out.Write(l); out.WriteByte('\n') })
	p.Err()
	s := out.String()
	for _, want := range []string{"SCRUBBED=1", "ADDED=2", "CONFINED=yes"} {
		if !strings.Contains(s, want) {
			t.Errorf("env lacks %s:\n%s", want, s)
		}
	}
	if strings.Contains(s, "ACME_KEY") {
		t.Error("the host's own environment leaked into the process")
	}
}

type prefixConfiner struct{}

func (prefixConfiner) Confine(inv *confine.Command) (*confine.Command, func(), error) {
	out := *inv
	out.Env = append(append([]string{}, inv.Env...), "CONFINED=yes")
	return &out, func() {}, nil
}

func TestFreePortAndIDs(t *testing.T) {
	p, err := runtime.FreePort()
	if err != nil || p <= 0 {
		t.Fatalf("FreePort: %d %v", p, err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(p))
	if err != nil {
		t.Fatalf("the free port is taken: %v", err)
	}
	ln.Close()
	if id := runtime.NewSessionID(); len(id) != 36 || id[14] != '4' {
		t.Errorf("NewSessionID %q is not a v4 UUID", id)
	}
	if a, b := runtime.Secret(16), runtime.Secret(16); len(a) != 32 || a == b {
		t.Errorf("Secret: %q %q", a, b)
	}
}

func TestRegistry(t *testing.T) {
	if _, ok := runtime.Lookup(runtime.Fake); !ok {
		t.Fatal("fake not registered")
	}
	defer func() {
		if recover() == nil {
			t.Error("registering a name twice did not panic")
		}
	}()
	runtime.Register(runtime.Fake, nil)
}

// Spec.Job carries the spec into a one-shot job, so adapters can take
// the flags from Build: here Claude Code's MCP config gets the
// per-process secret and the system prompt is appended.
func TestSpecJob(t *testing.T) {
	spec := runtime.Spec{Runtime: runtime.Claude, Name: "a/room", WorkDir: t.TempDir(), StateDir: t.TempDir(),
		Access: runtime.AccessChat, System: "SYS", Model: "haiku", MCPURL: "http://127.0.0.1:1/mcp", MCPSecret: "s3cret", ResumeID: "sess"}
	inv, err := runtime.Build(runtime.Claude, "claude", spec.Job())
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(inv.Args, " ")
	for _, want := range []string{"--append-system-prompt SYS", "--resume sess", "--model haiku", "--strict-mcp-config", "--restricted"} {
		if !strings.Contains(args, want) {
			t.Errorf("args lack %q: %s", want, args)
		}
	}
	i := strings.Index(args, "--mcp-config ")
	b, err := os.ReadFile(strings.Fields(args[i:])[1])
	if err != nil || !strings.Contains(string(b), "Bearer s3cret") {
		t.Errorf("MCP config %s: %v", b, err)
	}
}
