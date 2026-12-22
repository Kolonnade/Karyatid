//go:build linux

package runtime

import (
	"bytes"
	"os"
	"strconv"
)

// processStopped reports whether pid is stopped (state T) or, the same
// for our purpose, stopped by a tracer (t).
func processStopped(pid int) (bool, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false, err
	}
	// pid (comm) S ...: comm may hold spaces and parentheses.
	i := bytes.LastIndexByte(b, ')')
	if i < 0 || i+2 >= len(b) {
		return false, nil
	}
	s := b[i+2]
	return s == 'T' || s == 't', nil
}
