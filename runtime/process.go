package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/Kolonnade/Karyatid/confine"
)

// Process is a runtime's child process, started inside Spec.Confine (the
// Seatbelt or bubblewrap profile and its allow-list proxy), with Spec.Env
// (scrubbed by confine.CleanEnv) plus the adapter's own additions, in its own process
// group. It outlives the context it was started with.
type Process struct {
	Cmd *exec.Cmd
	// Stdin and Stdout are pipes when asked for (StartProcess's pipes
	// argument), else nil.
	Stdin  io.WriteCloser
	Stdout io.ReadCloser

	stderr  *tail
	done    chan struct{}
	err     error
	cleanup func()
	grace   time.Duration
	logf    func(string, ...any)
}

// StartProcess starts bin with args for spec. env is added after
// spec.Env (the scrub is the caller's: these are what the tool needs on
// top, such as OPENCODE_SERVER_PASSWORD). With pipes, stdin and stdout are
// pipes (stdio protocols); without, stdout goes where stderr goes.
func StartProcess(spec *Spec, bin string, args, env []string, pipes bool) (*Process, error) {
	if bin == "" {
		return nil, errors.New("runtime: no executable")
	}
	return startCommand(spec, &confine.Command{Bin: bin, Args: args, Env: env, Dir: spec.Dir()}, pipes)
}

func startCommand(spec *Spec, inv *confine.Command, pipes bool) (*Process, error) {
	bin := inv.Bin
	cleanup := func() {}
	if spec.Confine != nil {
		w, c, err := spec.Confine.Confine(inv)
		if err != nil {
			return nil, fmt.Errorf("runtime: confining %s: %w", bin, err)
		}
		inv, cleanup = w, c
	}
	cmd := exec.Command(inv.Bin, inv.Args...)
	cmd.Dir = inv.Dir
	cmd.Env = append(slices.Clone(spec.Env), inv.Env...)
	setProcessGroup(cmd)
	p := &Process{Cmd: cmd, stderr: &tail{max: 64 << 10}, done: make(chan struct{}), cleanup: cleanup,
		grace: spec.stopGrace(), logf: spec.logf}
	if spec.Stderr != nil {
		cmd.Stderr = io.MultiWriter(p.stderr, spec.Stderr)
	} else {
		cmd.Stderr = p.stderr
	}
	if pipes {
		in, err := cmd.StdinPipe()
		if err != nil {
			cleanup()
			return nil, err
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			cleanup()
			return nil, err
		}
		p.Stdin, p.Stdout = in, out
	} else {
		cmd.Stdout = cmd.Stderr
	}
	if err := cmd.Start(); err != nil {
		cleanup()
		return nil, fmt.Errorf("runtime: starting %s: %w", bin, err)
	}
	go func() {
		p.err = cmd.Wait()
		p.cleanup()
		close(p.done)
	}()
	alert := spec.Alert
	if alert == nil {
		alert = func(msg string) { spec.logf("%s", msg) }
	}
	go p.watchStopped(StoppedCheckInterval, alert)
	return p, nil
}

// Done is closed once the process has exited (and its proxy stopped).
func (p *Process) Done() <-chan struct{} { return p.done }

// Exited reports whether the process has exited.
func (p *Process) Exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// Err is the process's exit error, once Done.
func (p *Process) Err() error { <-p.done; return p.err }

// ExitCode is the exit code once Done (-1 when killed by a signal).
func (p *Process) ExitCode() int {
	<-p.done
	if p.Cmd.ProcessState == nil {
		return -1
	}
	return p.Cmd.ProcessState.ExitCode()
}

// StderrTail is the end of what the process wrote to stderr, for errors.
func (p *Process) StderrTail() string { return p.stderr.String() }

// Signal sends sig to the process's group.
func (p *Process) Signal(sig syscall.Signal) error {
	if p.Exited() {
		return nil
	}
	return killGroup(p.Cmd, sig)
}

// Stop ends the process: graceful (close stdin, an HTTP shutdown; nil to
// skip), then up to the grace for it to exit, SIGTERM to its group,
// the grace again, SIGKILL. ctx cuts the waits short. The caller waits
// for the turn boundary first. It returns once the process has exited.
func (p *Process) Stop(ctx context.Context, graceful func() error) error {
	if p.Exited() {
		return nil
	}
	if graceful != nil {
		if err := graceful(); err != nil {
			p.logf("graceful stop: %v", err)
		}
	} else {
		_ = p.Signal(syscall.SIGTERM)
	}
	if p.wait(ctx, p.grace) {
		return nil
	}
	if graceful != nil {
		p.logf("still running after %s; SIGTERM", p.grace)
		_ = p.Signal(syscall.SIGTERM)
		if p.wait(ctx, p.grace) {
			return nil
		}
	}
	p.logf("still running; SIGKILL")
	_ = p.Signal(syscall.SIGKILL)
	<-p.done
	return nil
}

// wait waits up to d (or ctx) for the exit.
func (p *Process) wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-p.done:
		return true
	case <-t.C:
	case <-ctx.Done():
	}
	return p.Exited()
}

// tail keeps the last max bytes written.
type tail struct {
	mu  sync.Mutex
	max int
	b   []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = t.b[len(t.b)-t.max:]
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(bytes.TrimSpace(t.b))
}
