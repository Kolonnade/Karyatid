// Package guard stops agent runs that have stopped getting anywhere: a run
// that has gone quiet ([Liveness], [WatchStall]) and a run that repeats the
// same tool call ([Loop]).
//
// Both replace a short wall-clock limit, which stops long work and lets a stuck
// run burn tokens until it passes. Keep a long timeout as a backstop for cost.
//
// [StreamSink] ties them to a CLI's output: as its stdout, it counts every write
// as progress and hands each line to a callback, for Loop.Feed.
package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Kolonnade/Karyatid/cli"
)

// DefaultStall is a stall window that suits coding agents: a long build or test
// run prints nothing for minutes.
const DefaultStall = 15 * time.Minute

// ErrStalled is what WatchStall's cause matches with errors.Is.
var ErrStalled = errors.New("stalled")

// Liveness is when a run last showed progress, and its last report. Make one
// with NewLiveness. Its methods are safe for concurrent use, and Touch, Report
// and ReportedAt do nothing on a nil Liveness.
type Liveness struct {
	mu    sync.Mutex
	last  time.Time
	doing string
	// reported is the time of the last report ReportedAt took.
	reported time.Time
}

// NewLiveness returns a Liveness that counts from now.
func NewLiveness() *Liveness { return &Liveness{last: time.Now()} }

// Touch records progress now.
func (l *Liveness) Touch() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.last = time.Now()
	l.mu.Unlock()
}

// Report records progress now, and what the agent says it is doing ("" keeps
// its last report).
func (l *Liveness) Report(doing string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.last = time.Now()
	if d := strings.TrimSpace(doing); d != "" {
		l.doing = d
	}
	l.mu.Unlock()
}

// ReportedAt records a report that was made elsewhere at a given time, such as
// one read from a server again and again: only a report newer than the last one
// seen counts as progress.
func (l *Liveness) ReportedAt(at time.Time, doing string) {
	if l == nil || at.IsZero() {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !at.After(l.reported) {
		return
	}
	l.reported = at
	l.last = time.Now()
	if d := strings.TrimSpace(doing); d != "" {
		l.doing = d
	}
}

// Since is how long ago the run last showed progress, and its last report.
func (l *Liveness) Since() (time.Duration, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return time.Since(l.last), l.doing
}

// stallError is why a stalled run was stopped. It is ErrStalled.
type stallError struct{ msg string }

func (e stallError) Error() string        { return e.msg }
func (e stallError) Is(target error) bool { return target == ErrStalled }

// StalledError is the error for a run that showed no progress for stall, worded
// for the person who reads it. doing is its last report, if any.
func StalledError(stall time.Duration, doing string) error {
	msg := fmt.Sprintf("stopped: no progress for %s (no output from the CLI and no progress report)", roundDur(stall))
	if doing != "" {
		msg += "; last report: " + oneLine(truncate(doing, 200))
	}
	return stallError{msg}
}

// roundDur shows a duration without zero units: 15m, 1h, 1h30m, 300ms.
func roundDur(d time.Duration) string {
	if d < time.Second {
		return d.String()
	}
	s := d.Round(time.Second).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// WatchStall calls cancel with an error that is ErrStalled once l shows no
// progress for stall. It returns then, or when ctx ends: run it in a goroutine,
// and read the reason with context.Cause.
func WatchStall(ctx context.Context, cancel context.CancelCauseFunc, l *Liveness, stall time.Duration) {
	every := min(max(stall/4, 10*time.Millisecond), 15*time.Second)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if quiet, doing := l.Since(); quiet >= stall {
				cancel(StalledError(stall, doing))
				return
			}
		}
	}
}

// StreamSink is a CLI's stdout: every write is progress, and complete lines are
// kept, up to a limit. Make one with NewStreamSink.
type StreamSink struct {
	// OnLine, when set, gets every complete line, trimmed, kept or not. The
	// slice is only valid during the call, and OnLine must not use the sink.
	// Set it before the first Write.
	OnLine func(line []byte)

	mu      sync.Mutex
	live    *Liveness
	keep    func(line []byte) bool
	out     bytes.Buffer
	n       int
	partial []byte
	skip    bool // dropping an over-long line until its newline
}

// NewStreamSink returns a sink that keeps the lines keep reports true for (nil:
// all of them; see KeepFor), up to n bytes in all. A line longer than n, or that
// would go past it, is dropped. live may be nil.
func NewStreamSink(live *Liveness, keep func([]byte) bool, n int) *StreamSink {
	return &StreamSink{live: live, keep: keep, n: n}
}

// Write takes a chunk of output. It never fails.
func (s *StreamSink) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.live.Touch()
	s.mu.Lock()
	defer s.mu.Unlock()
	rest := p
	for len(rest) > 0 {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			if !s.skip {
				s.partial = append(s.partial, rest...)
				if len(s.partial) > s.n {
					s.partial, s.skip = nil, true
				}
			}
			break
		}
		if !s.skip {
			s.partial = append(s.partial, rest[:i+1]...)
			s.line(s.partial)
		}
		s.partial, s.skip = s.partial[:0], false
		rest = rest[i+1:]
	}
	return len(p), nil
}

func (s *StreamSink) line(l []byte) {
	trimmed := bytes.TrimSpace(l)
	if s.OnLine != nil && len(trimmed) > 0 {
		s.OnLine(trimmed)
	}
	if s.keep != nil && !s.keep(trimmed) {
		return
	}
	if s.out.Len()+len(l) > s.n {
		return
	}
	s.out.Write(l)
}

// Bytes is what was kept. Call it once the CLI has exited: it takes an
// unterminated last line as complete.
func (s *StreamSink) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.partial) > 0 && !s.skip {
		s.line(s.partial)
		s.partial = nil
	}
	return s.out.Bytes()
}

// KeepClaude keeps the lines of Claude Code's stream-json that matter once a run
// is over: the result event (the reply, the session id and the usage) and
// the init event (how Claude Code is signed in, for the cost kind).
// Assistant, user and other system events, which repeat every tool
// result, only show progress.
// Anything that is not one JSON object per line (an older --output-format
// json, pretty-printed) is kept.
func KeepClaude(l []byte) bool {
	if len(l) == 0 || l[0] != '{' {
		return len(l) > 0
	}
	var ev struct {
		Type    *string `json:"type"`
		Subtype string  `json:"subtype"`
	}
	if json.Unmarshal(l, &ev) != nil || ev.Type == nil {
		return true
	}
	return *ev.Type == "result" || (*ev.Type == "system" && ev.Subtype == "init")
}

// KeepFor is the line filter for a runtime's stdout: KeepClaude for Claude
// Code, else nil, which keeps everything.
func KeepFor(rt string) func([]byte) bool {
	if rt == cli.Claude {
		return KeepClaude
	}
	return nil
}
