package confine

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func needSeatbelt(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	if _, err := OuterSandbox(context.Background()); err != nil {
		t.Skipf("no Seatbelt here: %v", err)
	}
}

func accept(t *testing.T, ln net.Listener) int {
	t.Helper()
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return Port(ln)
}

func TestListenRun(t *testing.T) {
	seen := map[int]bool{}
	for range 5 {
		ln, err := ListenRun()
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		p := Port(ln)
		if p < RunPortFirst || p >= RunPortFirst+RunPortCount || seen[p] {
			t.Fatalf("port %d", p)
		}
		seen[p] = true
	}
}

// Two runs at once: each reaches its own proxy and services, neither the
// other's, whatever it knows of them.
func TestSeatbeltRunPorts(t *testing.T) {
	needSeatbelt(t)
	home, _ := filepath.EvalSymlinks(t.TempDir())
	listen := func() int {
		ln, err := ListenRun()
		if err != nil {
			t.Fatal(err)
		}
		return accept(t, ln)
	}
	mine, mcp, command, other := listen(), listen(), listen(), &Proxy{Allow: []string{"*"}}
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	local, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	localPort := accept(t, local)

	for name, hosts := range map[string][]string{"allow list": {"example.com"}, "any host": {"*"}} {
		t.Run(name, func(t *testing.T) {
			s := &Sandbox{Mech: "seatbelt", Home: home, Prebuilt: &Jail{Home: home, RW: []string{home}}, Hosts: hosts, Ports: []int{mine, mcp}}
			script := ""
			for _, p := range []int{mine, mcp, command, localPort, other.Port()} {
				// More than once: a rule that Seatbelt applies only
				// sometimes is no rule.
				script += fmt.Sprintf("n=0; for i in 1 2 3; do /usr/bin/nc -z -w 2 127.0.0.1 %d && n=$((n+1)); done; [ $n = 0 ] || echo %d; ", p, p)
			}
			cmd, done, err := s.Confine(&Command{Bin: "/bin/sh", Args: []string{"-c", script + `[ -z "$HTTPS_PROXY" ] || { /usr/bin/nc -z -w 2 127.0.0.1 "${HTTPS_PROXY##*:}" && echo own proxy; }; true`}, Dir: home, Ports: []int{command}})
			if err != nil {
				t.Fatal(err)
			}
			defer done()
			c := exec.Command(cmd.Bin, cmd.Args...)
			c.Dir, c.Env = cmd.Dir, cmd.Env
			b, err := c.Output()
			if err != nil {
				t.Fatal(err)
			}
			want := []string{strconv.Itoa(mine), strconv.Itoa(mcp), strconv.Itoa(command), strconv.Itoa(localPort)}
			if hosts[0] != "*" {
				want = append(want, "own proxy")
			}
			if got := strings.Split(strings.TrimSpace(string(b)), "\n"); strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("reached %q, want %q", got, want)
			}
		})
	}
}

// An app that a confined process makes and opens would run outside the
// sandbox. The app here only writes a file.
func TestSeatbeltOpensNoApps(t *testing.T) {
	needSeatbelt(t)
	home, _ := filepath.EvalSymlinks(t.TempDir())
	closed := filepath.Join(home, "closed")
	mac := filepath.Join(home, "ws", "T.app", "Contents", "MacOS")
	for _, d := range []string{closed, mac} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	marker := filepath.Join(closed, "marker")
	id := fmt.Sprintf("test.karyatid.open%d", os.Getpid())
	os.WriteFile(filepath.Join(mac, "t"), []byte("#!/bin/sh\necho x > '"+marker+"'\n"), 0o755)
	os.WriteFile(filepath.Join(home, "ws", "T.app", "Contents", "Info.plist"), []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>`+id+
		`</string><key>CFBundleExecutable</key><string>t</string><key>CFBundlePackageType</key><string>APPL</string><key>LSBackgroundOnly</key><true/></dict></plist>`), 0o644)
	j := &Jail{Home: home, RW: []string{filepath.Join(home, "ws")}}
	out, err := exec.Command(SandboxExec, "-p", j.Seatbelt(), "/usr/bin/open", "-g", "-n", filepath.Join(home, "ws", "T.app")).CombinedOutput()
	if err == nil {
		t.Errorf("open worked: %s", out)
	}
	time.Sleep(time.Second)
	if _, err := os.Stat(marker); err == nil {
		t.Error("the opened app wrote where the run may not")
	}
	if p := j.Seatbelt(); !strings.Contains(p, "(deny lsopen)") || !strings.Contains(p, "(deny appleevent-send)") {
		t.Error("the profile lacks a rule")
	}
}

// Every port ListenRun hands out is refused by the profile of another run,
// here with everything else a real profile has.
func TestRunPortsAreRefused(t *testing.T) {
	needSeatbelt(t)
	ports, err := runPorts()
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != RunPortCount {
		// Not wrong: the others are not used. But the profile's form no
		// longer does what Seatbelt says.
		t.Errorf("only %d of %d run ports can be refused", len(ports), RunPortCount)
	}
	home, _ := filepath.EvalSymlinks(t.TempDir())
	j := newJail("claude", home, "", home, "", "", nil, nil, nil, nil)
	j.ProxyPort = ports[0]
	script := `for p in "$@"; do { exec 3<>/dev/tcp/127.0.0.1/$p; } 2>&1 | grep -q "not permitted" || echo $p; done`
	args := []string{"-p", j.Seatbelt(), "/bin/bash", "-c", script, "bash"}
	for _, p := range ports {
		args = append(args, strconv.Itoa(p))
	}
	b, err := exec.Command(SandboxExec, args...).Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(b)); got != strconv.Itoa(ports[0]) {
		t.Errorf("reachable: %q, want only the run's own %d", got, ports[0])
	}
}

// An app's tests may replace SandboxExec by a script that confines nothing:
// the ports are still those the real sandbox refuses.
func TestRunPortsIgnoreFakeSandbox(t *testing.T) {
	needSeatbelt(t)
	old := SandboxExec
	SandboxExec = "/usr/bin/false"
	known.Lock()
	known.ports = nil
	known.Unlock()
	defer func() { SandboxExec = old }()
	ports, err := runPorts()
	if err != nil || len(ports) == 0 {
		t.Errorf("%d ports, %v", len(ports), err)
	}
}

// DenyPorts are refused whatever their number, over IPv4 and IPv6, and the
// ports next to them are not.
func TestSeatbeltDenyPorts(t *testing.T) {
	needSeatbelt(t)
	home, _ := filepath.EvalSymlinks(t.TempDir())
	deny := []int{5432, 5433, 6379, 8090, 3306, 27017, 11434, 1234}
	script := `for h in 127.0.0.1 ::1 localhost; do for p in "$@"; do { exec 3<>/dev/tcp/$h/$p; } 2>&1 | grep -q "not permitted" && echo $p; done; done`
	for _, proxy := range []int{0, RunPortFirst} {
		// In every rotation: Seatbelt's old trouble depended on the order.
		for i := range deny {
			d := append(append([]int{}, deny[i:]...), deny[:i]...)
			j := newJail("claude", home, "", home, "", "", nil, nil, nil, nil)
			j.ProxyPort, j.DenyPorts = proxy, d
			args := []string{"-p", j.Seatbelt(), "/bin/bash", "-c", script, "bash"}
			want := ""
			for _, p := range d {
				args = append(args, strconv.Itoa(p), strconv.Itoa(p+1000))
				want += strconv.Itoa(p) + "\n"
			}
			b, err := exec.Command(SandboxExec, args...).Output()
			if ee, ok := err.(*exec.ExitError); err != nil && (!ok || ee.ExitCode() != 1) {
				t.Fatal(err)
			}
			if got := string(b); got != strings.Repeat(want, 3) {
				t.Errorf("proxy %d, order %v: refused %q", proxy, d, strings.Fields(got))
			}
		}
	}
}
