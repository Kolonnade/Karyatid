package confine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"net"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Every confined process may reach this machine's own ports, and any
// process of the same user can read another's environment and arguments
// (Seatbelt has no rule against that). So a password in a run's environment
// doesn't keep other runs away from its proxy or its MCP server. The port
// does: what serves a single run listens on a run port, and the sandbox of
// every other run refuses it.
const (
	// RunPortFirst and RunPortCount are the range of run ports. It lies
	// below the ports systems hand out by themselves.
	RunPortFirst = 41600
	RunPortCount = 512
)

var errNoRunPort = errors.New("no free port for the run: every run port is in use")

// seatbelt is the program the ports are tried with: always the real one, also
// when an app's tests replace SandboxExec.
const seatbelt = "/usr/bin/sandbox-exec"

// errNested: this process is itself in a sandbox and can't start another.
var errNested = errors.New("already in a sandbox")

var known struct {
	sync.Mutex
	ports []int
}

// runPorts are the run ports whose refusal works, found once per process.
//
// Seatbelt can't be taken at its word here: whether a rule that refuses one
// port works depends on how the rest of the profile is written (see
// Seatbelt), which macOS doesn't document and may change. So the range is
// tried in a real sandbox, and only ports it refuses are used.
func runPorts() ([]int, error) {
	known.Lock()
	defer known.Unlock()
	if known.ports != nil {
		return known.ports, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ok, err := refusedPorts(ctx)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, errNested):
		// Nothing here is confined by Seatbelt, so any port will do.
		ok = make([]int, RunPortCount)
		for i := range ok {
			ok[i] = RunPortFirst + i
		}
	case err == nil && len(ok) == 0:
		err = errors.New("macOS's sandbox refuses none of the run ports")
		fallthrough
	case err != nil:
		// Not remembered: the next call tries again.
		return nil, fmt.Errorf("checking which ports the sandbox can refuse: %w", err)
	}
	known.ports = ok
	return ok, nil
}

// refusedPorts returns the run ports that a jail with a proxy really can't
// reach. A refused connection fails with another error than one to a port
// nobody listens on.
func refusedPorts(ctx context.Context) ([]int, error) {
	j := &Jail{Home: "/nonexistent", ProxyPort: 1}
	script := `for p in "$@"; do e=$( { exec 3<>/dev/tcp/127.0.0.1/$p; } 2>&1 ); case $e in *"not permitted"*) echo $p;; esac; done; echo done`
	args := []string{"-p", j.Seatbelt(), "/bin/bash", "--noprofile", "--norc", "-c", script, "bash"}
	for _, p := range j.deniedPorts() {
		args = append(args, strconv.Itoa(p))
	}
	cmd := exec.CommandContext(ctx, seatbelt, args...)
	cmd.Env = []string{"LC_ALL=C"}
	out, err := cmd.Output()
	if ee := (*exec.ExitError)(nil); errors.As(err, &ee) && strings.Contains(string(ee.Stderr), "sandbox_apply: Operation not permitted") {
		return nil, errNested
	}
	if err != nil {
		return nil, err
	}
	f := strings.Fields(string(out))
	if len(f) == 0 || f[len(f)-1] != "done" {
		return nil, errors.New("the check did not finish")
	}
	var ok []int
	for _, s := range f[:len(f)-1] {
		p, err := strconv.Atoi(s)
		if err != nil {
			return nil, fmt.Errorf("unexpected answer %q", s)
		}
		ok = append(ok, p)
	}
	return ok, nil
}

// ListenRun listens on a free run port of 127.0.0.1. Use it for a service
// that one confined process may use, and name the port in that process's
// Sandbox.Ports or Command.Ports: under Seatbelt no other confined process
// reaches it. The first call on a Mac takes a second or two, to find the
// ports for which that is true.
func ListenRun() (net.Listener, error) {
	ports, err := runPorts()
	if err != nil {
		return nil, err
	}
	at := rand.IntN(len(ports))
	for i := range ports {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", ports[(at+i)%len(ports)]))
		if err == nil {
			return ln, nil
		}
	}
	return nil, errNoRunPort
}

// Port is ln's TCP port.
func Port(ln net.Listener) int { return ln.Addr().(*net.TCPAddr).Port }

// deniedPorts are the ports the jail refuses: DenyPorts, and the run ports
// but its own.
func (j *Jail) deniedPorts() []int {
	var out []int
	for _, p := range j.DenyPorts {
		if p > 0 && p < 65536 {
			out = append(out, p)
		}
	}
	for p := RunPortFirst; p < RunPortFirst+RunPortCount; p++ {
		if p != j.ProxyPort && !slices.Contains(j.Ports, p) {
			out = append(out, p)
		}
	}
	return out
}
