package confine

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A closed folder's Unix sockets are closed too, also to a run with an open
// network: a file rule alone doesn't stop a connection.
func TestSeatbeltClosesHomeSockets(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	if _, err := OuterSandbox(context.Background()); err != nil {
		t.Skipf("no Seatbelt here: %v", err)
	}
	home, err := os.MkdirTemp("/private/tmp", "kh") // a socket's path is short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(home)
	want := map[string]bool{"db/s": false, "ws/s": true, "vm/s": true, ".ssh/s": false, "ws/hidden/s": false}
	for p := range want {
		p = filepath.Join(home, p)
		os.MkdirAll(filepath.Dir(p), 0o700)
		l, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				c.Write([]byte("hello\n"))
				c.Close()
			}
		}()
	}
	for _, proxy := range []int{0, 4321} {
		j := &Jail{Home: home, RW: []string{filepath.Join(home, "ws")}, UnixSockets: []string{filepath.Join(home, "vm")},
			Hide: []string{filepath.Join(home, "ws/hidden")}, ProxyPort: proxy}
		for p, open := range want {
			if proxy > 0 && p == "ws/s" {
				open = false // only UnixSockets then
			}
			out, _ := exec.Command(SandboxExec, "-p", j.Seatbelt(), "/usr/bin/nc", "-U", "-w", "2", filepath.Join(home, p)).CombinedOutput()
			if got := strings.Contains(string(out), "hello"); got != open {
				t.Errorf("proxy %d, %s: reached=%v, want %v (%s)", proxy, p, got, open, out)
			}
		}
	}
}
