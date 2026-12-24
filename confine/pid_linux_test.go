package confine

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A run sees only its own processes, can't stop others, and leaves none
// behind.
func TestBwrapProcesses(t *testing.T) {
	if _, err := OuterSandbox(context.Background()); err != nil {
		t.Skipf("no bubblewrap here: %v", err)
	}
	home, _ := filepath.EvalSymlinks(t.TempDir())
	other := exec.Command("sleep", "60")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { other.Process.Kill(); other.Wait() }()
	mark := fmt.Sprintf("60.%d", os.Getpid())
	j := &Jail{Home: home, RW: []string{home}}
	cmd, err := j.Wrap("bwrap", &Command{Bin: "/bin/sh", Args: []string{"-c", fmt.Sprintf(
		`kill %d 2>/dev/null && echo stopped another program; [ -d /proc/%d ] && echo sees it; (setsid sleep %s >/dev/null 2>&1 &); sleep 0.2; exit 7`, other.Process.Pid, os.Getpid(), mark)}, Dir: home})
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(cmd.Bin, cmd.Args...).CombinedOutput()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 7 {
		t.Errorf("exit %v, want the command's own 7", err)
	}
	if s := strings.TrimSpace(string(out)); s != "" {
		t.Error(s)
	}
	time.Sleep(200 * time.Millisecond)
	if b, _ := exec.Command("pgrep", "-xf", "sleep "+mark).Output(); len(b) > 0 {
		t.Error("what the run started outlives it")
	}
}
