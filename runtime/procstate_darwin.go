//go:build darwin

package runtime

import "golang.org/x/sys/unix"

// sstop is the kernel's SSTOP process state (sys/proc.h): stopped by a
// signal (ps shows T).
const sstop = 4

// processStopped reports whether pid is stopped (state T).
func processStopped(pid int) (bool, error) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return false, err
	}
	if k.Proc.P_pid != int32(pid) {
		return false, nil // gone
	}
	return k.Proc.P_stat == sstop, nil
}
