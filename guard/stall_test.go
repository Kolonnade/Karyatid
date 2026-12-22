package guard

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kolonnade/Karyatid/cli"
)

// Claude's stream-json: the sink keeps only the init and result events; the
// rest, tool results included, only shows
// progress. The events are as Claude Code 2.1 prints them.
func TestStreamSinkKeepsClaudeResult(t *testing.T) {
	big := strings.Repeat("x", 3<<20)
	stream := `{"type":"system","subtype":"init","cwd":"/w","session_id":"s1","tools":[],"mcp_servers":[],"model":"claude-haiku-5-5","permissionMode":"dontAsk"}
{"type":"assistant","message":{"model":"claude-haiku-5-5","id":"msg_1","type":"message","role":"assistant","content":[{"type":"thinking","thinking":"Let me look."}]},"parent_tool_use_id":null,"session_id":"s1"}
{"type":"assistant","message":{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"tool_use","id":"tu_1","name":"Read","input":{"file_path":"/w/a.go"}}]},"session_id":"s1"}
{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu_1","content":"` + big + `"}]},"session_id":"s1"}
{"type":"rate_limit_event","rate_limit_info":{},"uuid":"u","session_id":"s1"}
{"duration_api_ms":687,"stop_reason":"end_turn","session_id":"s1","usage":{"iterations":[{"input_tokens":2,"type":"message"}]},"type":"result","subtype":"success","is_error":false,"num_turns":2,"result":"All **done**."}
`
	live := NewLiveness()
	live.last = time.Now().Add(-time.Hour)
	sink := NewStreamSink(live, KeepFor(cli.Claude), 64<<20)
	// In odd-sized chunks, as a pipe delivers them.
	src := strings.NewReader(stream)
	buf := make([]byte, 4093)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			_, _ = sink.Write(buf[:n])
		}
		if err == io.EOF {
			break
		}
	}
	if quiet, _ := live.Since(); quiet > time.Minute {
		t.Fatal("the stream did not count as progress")
	}
	kept := sink.Bytes()
	if len(kept) > 2000 || bytes.Contains(kept, []byte(`"tool_use"`)) {
		t.Fatalf("kept %d bytes: %.200s", len(kept), kept)
	}
	if !bytes.Contains(kept, []byte("All **done**.")) || !bytes.Contains(kept, []byte(`"subtype":"init"`)) || bytes.Count(kept, []byte("\n")) != 2 {
		t.Fatalf("kept %s", kept)
	}

	// The last line has no newline: a killed CLI.
	sink = NewStreamSink(nil, KeepFor(cli.Claude), 64<<20)
	_, _ = sink.Write([]byte(`{"type":"system","subtype":"init"}` + "\n" + `{"type":"result","is_error":true}`))
	if got := string(sink.Bytes()); !strings.HasSuffix(got, `{"type":"result","is_error":true}`) {
		t.Fatalf("unterminated line: %q", got)
	}
}

// OnLine gets every line, kept or not; one longer than the limit is dropped, and
// the ones after it are not.
func TestStreamSinkLines(t *testing.T) {
	var got []string
	sink := NewStreamSink(nil, KeepFor(cli.Codex), 20)
	sink.OnLine = func(l []byte) { got = append(got, string(l)) }
	for _, chunk := range []string{"one\ntw", "o\n", strings.Repeat("x", 15), strings.Repeat("x", 15), "tail\n", "\nthree\n"} {
		if n, err := sink.Write([]byte(chunk)); n != len(chunk) || err != nil {
			t.Fatal(n, err)
		}
	}
	if !slices.Equal(got, []string{"one", "two", "three"}) || string(sink.Bytes()) != "one\ntwo\n\nthree\n" {
		t.Errorf("lines %q, kept %q", got, sink.Bytes())
	}
}

func TestWatchStall(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	l := NewLiveness()
	l.Report("waiting for\nthe build")
	l.Report(" ") // progress, but nothing new to say
	start := time.Now()
	WatchStall(ctx, cancel, l, 100*time.Millisecond)
	err := context.Cause(ctx)
	if !errors.Is(err, ErrStalled) || errors.Is(err, ErrLooping) || time.Since(start) < 90*time.Millisecond {
		t.Fatalf("cause %v after %s", err, time.Since(start))
	}
	if s := err.Error(); !strings.Contains(s, "no progress for 100ms") || !strings.Contains(s, "last report: waiting for the build") {
		t.Errorf("%q", s)
	}

	// Progress keeps a run going; the watch ends with its context.
	ctx2, cancel2 := context.WithCancelCause(t.Context())
	l = NewLiveness()
	done := make(chan struct{})
	go func() { WatchStall(ctx2, cancel2, l, 400*time.Millisecond); close(done) }()
	for range 30 {
		time.Sleep(20 * time.Millisecond)
		l.Touch()
	}
	if ctx2.Err() != nil {
		t.Errorf("stopped while busy: %v", context.Cause(ctx2))
	}
	cancel2(nil)
	<-done
}

// A report read from elsewhere counts once.
func TestReportedAt(t *testing.T) {
	l := NewLiveness()
	at := time.Now()
	l.ReportedAt(at, "testing")
	l.last = time.Now().Add(-time.Hour)
	l.ReportedAt(at, "testing")
	l.ReportedAt(time.Time{}, "nothing")
	if quiet, doing := l.Since(); quiet < time.Minute || doing != "testing" {
		t.Errorf("an old report counted: %s %q", quiet, doing)
	}
	l.ReportedAt(at.Add(time.Second), "")
	if quiet, doing := l.Since(); quiet > time.Minute || doing != "testing" {
		t.Errorf("a new report didn't count: %s %q", quiet, doing)
	}
	var none *Liveness
	none.Touch()
	none.Report("x")
	none.ReportedAt(at, "x")
}

func TestRoundDur(t *testing.T) {
	for d, want := range map[time.Duration]string{15 * time.Minute: "15m", time.Hour: "1h", 90 * time.Minute: "1h30m", 300 * time.Millisecond: "300ms", 61 * time.Second: "1m1s"} {
		if got := roundDur(d); got != want {
			t.Errorf("roundDur(%s) = %q, want %q", d, got, want)
		}
	}
}
