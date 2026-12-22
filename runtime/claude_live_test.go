package runtime_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Kolonnade/Karyatid/detect"
	"github.com/Kolonnade/Karyatid/runtime"
	"github.com/Kolonnade/Karyatid/runtime/runtimetest"
)

// TestClaudeLiveQueueInterrupt checks against the real CLI what the
// conformance scenario doesn't: two messages sent during a turn each run
// as their own turn (Claude Code would merge them if both were queued in
// it), and an interrupt ends the running turn and every waiting one
// exactly once, interrupted, after which the session takes a turn. Runs
// with KARYATID_RUNTIME_CONFORMANCE including claude.
func TestClaudeLiveQueueInterrupt(t *testing.T) {
	if want := os.Getenv(ConformanceEnv); want != "all" && !strings.Contains(want, runtime.Claude) {
		t.Skipf("set %s=claude to run against the real CLI", ConformanceEnv)
	}
	bin := (&detect.Detector{}).Bin(runtime.Claude)
	if bin == "" {
		t.Skip("claude is not installed")
	}
	f, _ := runtime.Lookup(runtime.Claude)
	rt := f()
	spec := baseSpec(t, runtime.Claude, bin)
	stub, err := runtimetest.StartMCPStub(runtime.Secret(16), runtimetest.Whisper)
	if err != nil {
		t.Fatal(err)
	}
	defer stub.Close()
	spec.System, spec.MCPURL, spec.MCPSecret, spec.SessionID = runtimetest.System, stub.URL, stub.Token, runtime.NewSessionID()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := rt.Start(ctx, spec); err != nil {
		t.Fatal(err)
	}
	ends := map[string][]runtime.Event{}
	var order []string
	done := make(chan struct{})
	endCh := make(chan runtime.Event, 32)
	go func() {
		defer close(done)
		for e := range rt.Events() {
			if e.Kind == runtime.KindTurnEnd {
				endCh <- e
			}
		}
	}()
	wait := func(id string) runtime.Event {
		t.Helper()
		for {
			if es := ends[id]; len(es) > 0 {
				return es[0]
			}
			select {
			case e := <-endCh:
				ends[e.TurnID] = append(ends[e.TurnID], e)
				order = append(order, e.TurnID)
			case <-ctx.Done():
				t.Fatalf("no turn end for %s", id)
			}
		}
	}
	send := func(id, text string) runtime.Delivery {
		t.Helper()
		d, err := rt.Send(ctx, runtime.Turn{ID: id, Text: text})
		if err != nil {
			t.Fatalf("Send %s: %v", id, err)
		}
		return d
	}

	// Two messages during a turn: each its own turn and reply.
	send("q1", "Count from 1 to 30, one number per line, then say DONE.")
	if d := send("q2", "Reply with just the word SECOND."); d != runtime.Queued {
		t.Fatalf("q2: %s", d)
	}
	if d := send("q3", "Reply with just the word THIRD."); d != runtime.Queued {
		t.Fatalf("q3: %s", d)
	}
	for _, id := range []string{"q1", "q2", "q3"} {
		e := wait(id)
		t.Logf("%s ended %s: %q", id, e.Status, e.Text)
	}
	if e := ends["q2"][0]; e.Status != runtime.StatusCompleted || !strings.Contains(e.Text, "SECOND") || strings.Contains(e.Text, "THIRD") {
		t.Errorf("q2 ended %s %q: want SECOND alone (not merged with q3)", e.Status, e.Text)
	}
	if e := ends["q3"][0]; e.Status != runtime.StatusCompleted || !strings.Contains(e.Text, "THIRD") {
		t.Errorf("q3 ended %s %q", e.Status, e.Text)
	}

	// An interrupt with two turns waiting.
	send("i1", runtimetest.TurnLong)
	send("i2", "Reply with just the word NEVER.")
	send("i3", "Reply with just the word NEVER.")
	time.Sleep(2 * time.Second)
	if err := rt.Interrupt(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"i1", "i2", "i3"} {
		if e := wait(id); e.Status != runtime.StatusInterrupted {
			t.Errorf("%s ended %s %q, want interrupted", id, e.Status, e.Text)
		}
	}
	if d := send("after", "Reply with just OK."); d != runtime.Started {
		t.Fatalf("after: %s", d)
	}
	e := wait("after")
	t.Logf("after the interrupt: %s %q", e.Status, e.Text)
	if e.Status != runtime.StatusCompleted || strings.Contains(e.Text, "NEVER") {
		t.Errorf("after the interrupt: %s %q (a dropped turn ran?)", e.Status, e.Text)
	}
	if err := rt.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	<-done
	for len(endCh) > 0 {
		e := <-endCh
		ends[e.TurnID] = append(ends[e.TurnID], e)
	}
	for id, es := range ends {
		if len(es) != 1 {
			t.Errorf("turn %s: %d turn ends, want 1", id, len(es))
		}
	}
	t.Logf("turn ends in order: %v", order)
}

// TestClaudeLiveSmoke is one trivial turn on the real CLI, confined as a
// host would confine it: the cheapest check that the flags, sign-in, sandbox
// and proxy work together. Run it alone with
//
//	KARYATID_RUNTIME_CONFORMANCE=claude go test -run TestClaudeLiveSmoke -v ./runtime
func TestClaudeLiveSmoke(t *testing.T) {
	if want := os.Getenv(ConformanceEnv); want != "all" && !strings.Contains(want, runtime.Claude) {
		t.Skipf("set %s=claude to run against the real CLI", ConformanceEnv)
	}
	bin := (&detect.Detector{}).Bin(runtime.Claude)
	if bin == "" {
		t.Skip("claude is not installed")
	}
	f, _ := runtime.Lookup(runtime.Claude)
	rt := f()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := rt.Start(ctx, baseSpec(t, runtime.Claude, bin)); err != nil {
		t.Fatal(err)
	}
	// Read to the end: the run is over when Events closes.
	ended := make(chan runtime.Event, 1)
	exited := make(chan runtime.Event, 1)
	go func() {
		for e := range rt.Events() {
			switch e.Kind {
			case runtime.KindTurnEnd:
				ended <- e
			case runtime.KindExited:
				exited <- e
			}
		}
	}()
	if _, err := rt.Send(ctx, runtime.Turn{ID: "smoke", Text: "Reply with just OK."}); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-ended:
		if e.Status != runtime.StatusCompleted || !strings.Contains(e.Text, "OK") {
			t.Errorf("ended %s %q %s", e.Status, e.Text, e.Err)
		}
		t.Logf("ended %s %q, %d tokens, cost kind %s", e.Status, e.Text, e.Usage.Tokens(), e.Usage.CostKind)
	case <-ctx.Done():
		t.Error("no turn end")
	}
	if err := rt.Stop(ctx); err != nil {
		t.Error(err)
	}
	if e := <-exited; e.ExitCode != 0 {
		t.Errorf("exit code %d: %s", e.ExitCode, e.Err)
	}
}
