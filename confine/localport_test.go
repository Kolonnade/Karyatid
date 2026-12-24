package confine

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// hello serves "hello" on ln.
func hello(t *testing.T, ln net.Listener) int {
	t.Helper()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello") })}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close() })
	return Port(ln)
}

func runPort(t *testing.T) int {
	t.Helper()
	ln, err := ListenRun()
	if err != nil {
		t.Fatal(err)
	}
	return hello(t, ln)
}

// through sends one request to the proxy, as CONNECT or plain HTTP, and
// returns the status and the rest of the answer.
func through(t *testing.T, p *Proxy, connect bool, target string) (int, string) {
	t.Helper()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if connect {
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	} else {
		fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, target)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: map[bool]string{true: "CONNECT", false: "GET"}[connect]})
	if err != nil {
		t.Fatal(err)
	}
	if connect && resp.StatusCode == 200 {
		return 200, ""
	}
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestProxyClosedPorts(t *testing.T) {
	other, own := runPort(t), runPort(t)
	// A port that is open on every address of this machine.
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	database := hello(t, ln)
	ln, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dev := hello(t, ln)

	hosts := []string{"localhost", "LOCALHOST.", "127.0.0.1", "[::1]", "0.0.0.0", "[::]", "[::ffff:127.0.0.1]", "127.0.0.2", "alias.example"}
	allow := []string{"0.0.0.0", "::", "::ffff:127.0.0.1", "127.0.0.2", "alias.example"} // alias.example resolves to 127.0.0.1
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if ip := a.(*net.IPNet).IP.To4(); ip != nil && !ip.IsLoopback() {
			hosts, allow = append(hosts, ip.String()), append(allow, ip.String())
		}
	}
	var log logged
	p := &Proxy{Allow: allow, Ports: []int{own, database}, DenyPorts: []int{database}, Logf: log.logf}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, connect := range []bool{true, false} {
		for _, h := range hosts {
			for _, port := range []int{other, database} {
				target := fmt.Sprintf("%s:%d", h, port)
				if code, body := through(t, p, connect, target); code != 403 || !strings.Contains(body, "closed to this run") {
					t.Errorf("connect %v, %s: %d %q", connect, target, code, body)
				}
			}
		}
		for _, port := range []int{own, dev} {
			if code, body := through(t, p, connect, fmt.Sprintf("localhost:%d", port)); code != 200 || !connect && body != "hello" {
				t.Errorf("connect %v, open port: %d %q", connect, code, body)
			}
		}
	}
	if b := p.Blocked(); len(b) != 0 {
		t.Errorf("Blocked lists hosts that allowing wouldn't help: %v", b)
	}
	log.Lock()
	defer log.Unlock()
	if n := len(log.lines); n != 2*len(hosts) {
		t.Errorf("%d log lines for %d refused ports: %v", n, 2*len(hosts), log.lines)
	}
}

// A connection the app itself keeps open to a closed port is not reused.
func TestProxyOwnConnections(t *testing.T) {
	port := runPort(t)
	url := fmt.Sprintf("http://localhost:%d/", port)
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	p := &Proxy{}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if code, body := through(t, p, false, fmt.Sprintf("localhost:%d", port)); code != 403 {
		t.Errorf("%d %q", code, body)
	}
}

func TestProxyRemotePortsOpen(t *testing.T) {
	d := (&Proxy{DenyPorts: []int{5432}}).dialer()
	for addr, want := range map[string]error{"203.0.113.9:5432": nil, "203.0.113.9:41700": nil, "[2001:db8::1]:5432": nil, "127.0.0.1:5432": errClosedPort, "127.0.0.1:41700": errClosedPort, "[::1%lo0]:5432": errClosedPort, "127.0.0.1:5433": nil} {
		if err := d.Control("tcp", addr, nil); err != want {
			t.Errorf("%s: %v, want %v", addr, err, want)
		}
	}
	if thisMachine(netip.MustParseAddr("203.0.113.9")) {
		t.Error("a documentation address is this machine")
	}
}

// The proxy and Seatbelt close the same ports.
func TestPortClosedMatchesJail(t *testing.T) {
	j := &Jail{ProxyPort: 41601, Ports: []int{41605, 41606}, DenyPorts: []int{5432, 41606}}
	denied := j.deniedPorts()
	for port := 1; port < 65536; port++ {
		if port != j.ProxyPort && portClosed(port, j.Ports, j.DenyPorts) != slices.Contains(denied, port) {
			t.Fatalf("port %d differs", port)
		}
	}
}

// A confined run can't reach through its proxy what its sandbox refuses, and
// still reaches its own service.
func TestSandboxClosedPorts(t *testing.T) {
	needSeatbelt(t)
	other, own := runPort(t), runPort(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	database := hello(t, ln)
	home, _ := filepath.EvalSymlinks(t.TempDir())
	s := &Sandbox{Mech: "seatbelt", Home: home, Prebuilt: &Jail{Home: home, RW: []string{home}, DenyPorts: []int{database}}, Hosts: []string{"listed.test"}, Ports: []int{own}}
	script := `proxy=${HTTPS_PROXY#http://}; for p in "$@"; do
		curl -s -m 10 --noproxy '*' -o /dev/null -w "%{http_code} " http://127.0.0.1:$p/
		curl -s -m 10 --noproxy '' -p -x "$proxy" -o /dev/null -w "%{http_connect} " http://localhost:$p/
		curl -s -m 10 --noproxy '' -x "$proxy" -o /dev/null -w "%{http_code}\n" http://localhost:$p/; done`
	cmd, cleanup, err := s.Confine(&Command{Bin: "/bin/bash", Args: []string{"-c", script, "bash", strconv.Itoa(other), strconv.Itoa(database), strconv.Itoa(own)}, Dir: home, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	c := exec.Command(cmd.Bin, cmd.Args...)
	c.Dir, c.Env = cmd.Dir, cmd.Env
	out, _ := c.CombinedOutput()
	if got, want := string(out), "000 403 403\n000 403 403\n200 200 200\n"; got != want {
		t.Errorf("direct, tunnel, plain for another run's port, a closed port and its own:\n%swant\n%s", got, want)
	}
}
