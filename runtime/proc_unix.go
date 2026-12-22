//go:build unix

package runtime

import (
	"os/exec"
	"syscall"
)

// setProcessGroup starts the process in a session of its own, which also
// makes it its own process group, so a stop reaches everything it started
// (MCP servers with commands, shells). A new session has no controlling
// terminal: when the host itself runs in a terminal, a CLI in a background
// group of that terminal's session is stopped (SIGTTOU or SIGTTIN) the
// moment it touches the tty.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func killGroup(cmd *exec.Cmd, sig syscall.Signal) error {
	if cmd.Process == nil {
		return nil
	}
	if err := syscall.Kill(-cmd.Process.Pid, sig); err != nil {
		return cmd.Process.Signal(sig)
	}
	return nil
}

// resumeGroup continues a stopped process and its group.
func resumeGroup(cmd *exec.Cmd) { _ = killGroup(cmd, syscall.SIGCONT) }
