//go:build unix

package runtime_test

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	goruntime "runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Kolonnade/Karyatid/runtime"
)

// TestProcessOwnSession: a runtime's process leads a session of its
// own, so it has no controlling terminal and is its own process group
// (killGroup still reaches what it started).
func TestProcessOwnSession(t *testing.T) {
	spec := &runtime.Spec{}
	p, err := runtime.StartProcess(spec, "/bin/sh", []string{"-c", "sleep 30 & wait"}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	pid := p.Cmd.Process.Pid
	sid, err := unix.Getsid(pid)
	if err != nil {
		t.Fatal(err)
	}
	pgid, err := syscall.Getpgid(pid)
	if err != nil {
		t.Fatal(err)
	}
	if sid != pid || pgid != pid {
		t.Errorf("pid %d: session %d, group %d; want both its own", pid, sid, pgid)
	}
	if err := p.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM to the group did not end it")
	}
}

// TestProcessStoppedResumed: a stopped process is reported and
// resumed with SIGCONT.
func TestProcessStoppedResumed(t *testing.T) {
	if goruntime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	old := runtime.StoppedCheckInterval
	runtime.StoppedCheckInterval = 50 * time.Millisecond
	t.Cleanup(func() { runtime.StoppedCheckInterval = old })
	var mu sync.Mutex
	var alerts []string
	spec := &runtime.Spec{Alert: func(m string) { mu.Lock(); alerts = append(alerts, m); mu.Unlock() }}
	// It prints a line each 100 ms: stopped, the lines stop.
	p, err := runtime.StartProcess(spec, "/bin/sh", []string{"-c", "while :; do echo tick; sleep 0.1; done"}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Signal(syscall.SIGKILL)
	lines := make(chan string, 1000)
	go func() {
		sc := bufio.NewScanner(p.Stdout)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	<-lines
	if err := syscall.Kill(-p.Cmd.Process.Pid, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(alerts)
		mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no alert for the stopped process")
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	t.Logf("alert: %s", alerts[0])
	if !strings.Contains(alerts[0], fmt.Sprintf("pid %d", p.Cmd.Process.Pid)) || !strings.Contains(alerts[0], "state T") || !strings.Contains(alerts[0], "SIGCONT") {
		t.Errorf("alert %q", alerts[0])
	}
	mu.Unlock()
	// Resumed: it ticks again.
	for len(lines) > 0 {
		<-lines
	}
	select {
	case <-lines:
	case <-time.After(3 * time.Second):
		t.Fatal("the process was not resumed")
	}
}

// TestProcessUnderTerminal: the host runs in a terminal (here script(1)'s
// pty), and its CLI touches the tty. In a background group of the terminal's session that stopped it
// (SIGTTOU); in a session of its own it has no tty to touch, and runs on.
func TestProcessUnderTerminal(t *testing.T) {
	if goruntime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	if os.Getenv("KARYATID_TTY_HELPER") == "1" {
		return
	}
	if _, err := exec.LookPath("script"); err != nil {
		t.Skip("no script(1)")
	}
	cmd := exec.Command("script", "-q", "/dev/null", os.Args[0], "-test.run=^TestTTYHelper$", "-test.v")
	cmd.Env = append(os.Environ(), "KARYATID_TTY_HELPER=1")
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	t.Logf("under a pty:\n%s", out)
	if err != nil {
		t.Fatalf("helper: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "child: ran") || strings.Contains(s, "alert:") {
		t.Errorf("the child was stopped by the terminal, or never ran")
	}
}

// TestTTYHelper runs inside TestProcessUnderTerminal's pty.
func TestTTYHelper(t *testing.T) {
	if os.Getenv("KARYATID_TTY_HELPER") != "1" {
		t.Skip("helper for TestProcessUnderTerminal")
	}
	if !isTTY() {
		t.Fatal("the helper has no terminal")
	}
	old := runtime.StoppedCheckInterval
	runtime.StoppedCheckInterval = 100 * time.Millisecond
	defer func() { runtime.StoppedCheckInterval = old }()
	spec := &runtime.Spec{Alert: func(m string) { fmt.Printf("alert: %s\n", m) }}
	// stty sane sets the terminal's modes: from a background group that is
	// SIGTTOU. Without a controlling terminal /dev/tty doesn't open.
	p, err := runtime.StartProcess(spec, "/bin/sh", []string{"-c", "stty sane </dev/tty; echo \"tty: $(tty)\"; echo 'child: ran'"}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	p.Stdin.Close()
	done := make(chan string)
	go func() {
		b := new(strings.Builder)
		sc := bufio.NewScanner(p.Stdout)
		for sc.Scan() {
			b.WriteString(sc.Text() + "\n")
		}
		done <- b.String()
	}()
	select {
	case s := <-done:
		fmt.Print(s)
		fmt.Printf("stderr: %s\n", p.StderrTail())
	case <-time.After(3 * time.Second):
		st, _ := exec.Command("ps", "-o", "pid,pgid,tty,stat", "-p", fmt.Sprint(p.Cmd.Process.Pid)).CombinedOutput()
		fmt.Printf("child stuck:\n%s", st)
		_ = p.Signal(syscall.SIGKILL)
		t.Fail()
	}
}

// isTTY reports whether stdin is a terminal.
func isTTY() bool {
	cmd := exec.Command("tty")
	cmd.Stdin = os.Stdin
	out, err := cmd.Output()
	return err == nil && strings.HasPrefix(string(out), "/dev/")
}
