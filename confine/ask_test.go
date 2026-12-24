package confine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Every name these tests look up is this machine, so an approved host can be
// reached without a network.
func init() {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			q := b[12:n]
			end := bytes.IndexByte(q, 0) + 5 // the name, its type and class
			typ := binary.BigEndian.Uint16(q[end-4:])
			out := append([]byte{b[0], b[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, q[:end]...)
			if typ == 1 {
				out[7] = 1
				out = append(out, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
			}
			_, _ = pc.WriteTo(out, from)
		}
	}()
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
}

// logged collects what a proxy reports.
type logged struct {
	sync.Mutex
	lines []string
}

func (l *logged) logf(f string, a ...any) {
	l.Lock()
	defer l.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
}

func (l *logged) count(s string) (n int) {
	l.Lock()
	defer l.Unlock()
	for _, x := range l.lines {
		if strings.Contains(x, s) {
			n++
		}
	}
	return n
}

func startProxy(t *testing.T, p *Proxy) {
	t.Helper()
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
}

// echoPort is the port of a server that sends back what it gets.
func echoPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return fmt.Sprint(Port(ln))
}

// send opens a connection to the proxy at addr and writes raw to it.
func send(t *testing.T, addr, raw string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatal(err)
	}
	return c, bufio.NewReader(c)
}

func connectTo(target string) string {
	return "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
}

func status(t *testing.T, br *bufio.Reader) int {
	t.Helper()
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode
}

func await(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out: " + what)
	}
}

// drained waits until the proxy has no connection left, so none of its
// goroutines either.
func drained(t *testing.T, p *Proxy) {
	t.Helper()
	p.Close()
	done := make(chan struct{})
	go func() { p.wg.Wait(); close(done) }()
	await(t, "the proxy's connections end", done)
}

func TestAskAllows(t *testing.T) {
	t.Parallel()
	port := echoPort(t)
	var mu sync.Mutex
	var asked []string
	var log logged
	p := &Proxy{Allow: []string{"listed.test"}, Logf: log.logf, Ask: func(_ context.Context, host string) bool {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, host)
		return true
	}}
	startProxy(t, p)
	addr := p.ln.Addr().String()

	for _, target := range []string{"New.Test.:" + port, "new.test:" + port, "listed.test:" + port, "localhost:" + port} {
		c, br := send(t, addr, connectTo(target))
		if code := status(t, br); code != 200 {
			t.Fatalf("%s: %d", target, code)
		}
		_, _ = io.WriteString(c, "ping")
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil || string(b) != "ping" {
			t.Errorf("%s: tunnel %q %v", target, b, err)
		}
		c.Close()
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, r.Body)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	_, br := send(t, addr, "POST http://plain.test:"+u.Port()+"/ HTTP/1.1\r\nHost: plain.test\r\nContent-Length: 5\r\n\r\nhello")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 || string(b) != "hello" {
		t.Errorf("plain HTTP: %d %q", resp.StatusCode, b)
	}

	mu.Lock()
	defer mu.Unlock()
	if want := []string{"new.test", "new.test", "plain.test"}; !slices.Equal(asked, want) {
		t.Errorf("asked %q, want %q", asked, want)
	}
	if len(log.lines) != 0 || len(p.Blocked()) != 0 {
		t.Errorf("reported %q, blocked %q", log.lines, p.Blocked())
	}
	drained(t, p)
}

// Every refused connection is asked about and reported, not one per host.
func TestAskRefusesEveryTime(t *testing.T) {
	t.Parallel()
	var asked atomic.Int32
	var log logged
	p := &Proxy{Logf: log.logf, Ask: func(context.Context, string) bool { asked.Add(1); return false }}
	startProxy(t, p)
	for i := range 6 {
		raw := connectTo("evil.test:443")
		if i%2 == 1 {
			raw = "GET http://evil.test/ HTTP/1.1\r\nHost: evil.test\r\n\r\n"
		}
		if _, br := send(t, p.ln.Addr().String(), raw); status(t, br) != 403 {
			t.Error("not refused")
		}
	}
	if n, m := asked.Load(), log.count("blocked network access to evil.test "); n != 6 || m != 6 {
		t.Errorf("asked %d times, reported %d times; want 6", n, m)
	}
	if b := p.Blocked(); !slices.Equal(b, []string{"evil.test"}) {
		t.Errorf("blocked %q", b)
	}
	drained(t, p)
}

// Without Ask a host is refused at once and reported once.
func TestAskNil(t *testing.T) {
	t.Parallel()
	var log logged
	p := &Proxy{Logf: log.logf}
	startProxy(t, p)
	for range 3 {
		if _, br := send(t, p.ln.Addr().String(), connectTo("evil.test:443")); status(t, br) != 403 {
			t.Error("not refused")
		}
	}
	if n := log.count("evil.test"); n != 1 {
		t.Errorf("reported %d times, want 1", n)
	}
	drained(t, p)
}

// waiting is an Ask that reports when it is called and when its context ends,
// and answers only when told to.
type waiting struct {
	asked, ended chan struct{}
	answer       chan bool
}

func newWaiting() *waiting {
	return &waiting{asked: make(chan struct{}), ended: make(chan struct{}), answer: make(chan bool)}
}

func (w *waiting) ask(ctx context.Context, _ string) bool {
	close(w.asked)
	go func() { <-ctx.Done(); close(w.ended) }()
	return <-w.answer // ignores ctx, as a careless callback would
}

func TestAskClientLeaves(t *testing.T) {
	t.Parallel()
	for name, early := range map[string]int{"silent": 0, "sent some": 100, "sent more than a buffer": 200_000} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWaiting()
			defer close(w.answer)
			var log logged
			p := &Proxy{Logf: log.logf, Ask: w.ask}
			startProxy(t, p)
			c, _ := send(t, p.ln.Addr().String(), connectTo("slow.test:443")+strings.Repeat("x", early))
			await(t, "Ask is called", w.asked)
			select {
			case <-w.ended:
				t.Fatal("the context ended while the client was there")
			case <-time.After(100 * time.Millisecond):
			}
			c.Close()
			await(t, "the context ends", w.ended)
			// Ask has still not returned.
			drained(t, p)
			if n := log.count("slow.test"); n != 1 {
				t.Errorf("reported %d times, want 1", n)
			}
		})
	}
}

func TestAskProxyStops(t *testing.T) {
	t.Parallel()
	w := newWaiting()
	defer close(w.answer)
	var log logged
	p := &Proxy{Logf: log.logf, Ask: w.ask}
	startProxy(t, p)
	_, br := send(t, p.ln.Addr().String(), connectTo("slow.test:443"))
	await(t, "Ask is called", w.asked)
	p.Close()
	await(t, "the context ends", w.ended)
	if code := status(t, br); code != 403 {
		t.Errorf("after Close: %d", code)
	}
	drained(t, p)
	if n := log.count("slow.test"); n != 1 {
		t.Errorf("reported %d times, want 1", n)
	}
}

// A connection waits longer than a request may take, and what the client sent
// meanwhile arrives, in order.
func TestAskOutlastsDeadline(t *testing.T) {
	t.Parallel()
	port := echoPort(t)
	for name, size := range map[string]int{"small": 10, "large": 300_000, "more than is kept": maxEarly + 500_000} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWaiting()
			p := &Proxy{Ask: w.ask, timeout: 500 * time.Millisecond}
			startProxy(t, p)
			c, br := send(t, p.ln.Addr().String(), connectTo("slow.test:"+port)+"first ")
			await(t, "Ask is called", w.asked)
			var data bytes.Buffer
			for i := 0; data.Len() < size; i++ {
				fmt.Fprintf(&data, "%d,", i)
			}
			go func() { _, _ = c.Write(data.Bytes()) }()
			time.Sleep(3 * p.timeout)
			w.answer <- true
			if code := status(t, br); code != 200 {
				t.Fatalf("approved late: %d", code)
			}
			got := make([]byte, len("first ")+data.Len())
			if _, err := io.ReadFull(br, got); err != nil || string(got) != "first "+data.String() {
				t.Errorf("early data: %d bytes, %v", len(got), err)
			}
			// An open tunnel has no deadline, as without Ask.
			time.Sleep(2 * p.timeout)
			_, _ = io.WriteString(c, "ping")
			if _, err := io.ReadFull(br, got[:4]); err != nil || string(got[:4]) != "ping" {
				t.Errorf("tunnel: %q %v", got[:4], err)
			}
			c.Close()
			drained(t, p)
		})
	}
}

// After the answer a client that stalls is cut off again.
func TestAskDeadlineResumes(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	w := newWaiting()
	p := &Proxy{Ask: w.ask, timeout: 500 * time.Millisecond}
	startProxy(t, p)
	_, br := send(t, p.ln.Addr().String(), "POST http://slow.test:"+u.Port()+"/ HTTP/1.1\r\nHost: slow.test\r\nContent-Length: 100\r\n\r\nabc")
	await(t, "Ask is called", w.asked)
	time.Sleep(2 * p.timeout)
	w.answer <- true
	start := time.Now()
	_, _ = io.Copy(io.Discard, br)
	if d := time.Since(start); d < p.timeout/2 || d > 10*time.Second {
		t.Errorf("cut off after %v, want about %v", d, p.timeout)
	}
	drained(t, p)
}

// Connections wait side by side, each for its own answer.
func TestAskConcurrent(t *testing.T) {
	t.Parallel()
	port := echoPort(t)
	const n = 20
	var all sync.WaitGroup
	all.Add(n)
	var log logged
	p := &Proxy{Logf: log.logf, Ask: func(_ context.Context, host string) bool {
		all.Done()
		all.Wait() // returns only once every connection has been asked about
		return strings.HasPrefix(host, "yes")
	}}
	startProxy(t, p)
	var wg sync.WaitGroup
	for i := range n {
		host, want := fmt.Sprintf("yes%d.test", i), 200
		if i%2 == 1 {
			host, want = "no.test", 403
		}
		c, br := send(t, p.ln.Addr().String(), connectTo(host+":"+port))
		wg.Go(func() {
			defer c.Close()
			resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
			if err != nil || resp.StatusCode != want {
				t.Errorf("%s: %v %v, want %d", host, resp, err, want)
			}
		})
	}
	wg.Wait()
	if got := log.count("no.test"); got != n/2 {
		t.Errorf("reported %d refusals, want %d", got, n/2)
	}
	drained(t, p)
}

// Only the missing entry on the allow list is up for a decision.
func TestAskNotAskedAboutOtherRules(t *testing.T) {
	t.Parallel()
	var log logged
	p := &Proxy{Logf: log.logf, Ask: func(_ context.Context, host string) bool {
		t.Errorf("asked about %q", host)
		return true
	}}
	startProxy(t, p)
	long := strings.Repeat("a", 64) + ".test"
	var raws []string
	for _, target := range []string{
		"evil.test", "evil.test:0", "evil.test:70000", "evil.test:", ":443", ".:443",
		"127.0.0.2:443", "0.0.0.0:443", "10.0.0.1:443", "10.0.0.1.:443", "192.168.1.1:443", "169.254.169.254:80", "100.64.0.1:443", "224.0.0.1:443",
		"[::]:443", "[::ffff:127.0.0.1]:443", "[::ffff:10.0.0.1]:443", "[fd00::1]:443", "[fe80::1]:443",
		"127.1:443", "2130706433:443", "0x7f000001:443", "10.0.0.0x1:443",
		"db.localhost:443", "a..test:443", "-a.test:443", "a_b-.test:443", "b\u00fccher.test:443", "\u212aelvin.test:443", long + ":443",
	} {
		raws = append(raws, connectTo(target))
	}
	raws = append(raws,
		"GET https://evil.test/ HTTP/1.1\r\nHost: evil.test\r\n\r\n",
		"GET ftp://evil.test/ HTTP/1.1\r\nHost: evil.test\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n",
		"GET http://evil.test:0/ HTTP/1.1\r\nHost: evil.test\r\n\r\n",
		"GET http://10.0.0.1/ HTTP/1.1\r\nHost: evil.test\r\n\r\n")
	for _, raw := range raws {
		before := log.count("blocked")
		_, br := send(t, p.ln.Addr().String(), raw)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			continue // not even a request
		}
		if resp.StatusCode != 403 || log.count("blocked") != before+1 {
			t.Errorf("%q: %d, reported %d times", raw, resp.StatusCode, log.count("blocked")-before)
		}
	}
	for _, host := range []string{"8.8.8.8", "2001:4860:4860::8888", "xn--bcher-kva.test", "_a.b-c.test", "intranet"} {
		req := &http.Request{Method: http.MethodConnect, Host: net.JoinHostPort(host, "443"), URL: &url.URL{}}
		if !askable(req, host) {
			t.Errorf("%s would not be asked about", host)
		}
	}
	drained(t, p)
}

// A narrowed run stays narrowed, also when that happens during the wait.
func TestAskNarrow(t *testing.T) {
	t.Parallel()
	var narrow atomic.Bool
	var asked atomic.Int32
	p := &Proxy{Allow: []string{"listed.test"}, Narrow: narrow.Load, NarrowAllow: []string{"api.test"}, Ask: func(context.Context, string) bool {
		asked.Add(1)
		narrow.Store(true)
		return true
	}}
	startProxy(t, p)
	for _, host := range []string{"new.test", "new.test", "listed.test"} {
		if _, br := send(t, p.ln.Addr().String(), connectTo(host+":443")); status(t, br) != 403 {
			t.Errorf("%s got through", host)
		}
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("asked %d times, want 1", n)
	}
	drained(t, p)
}

// Sandbox hands Ask to its proxy, and the cleanup ends a wait.
func TestSandboxAsk(t *testing.T) {
	t.Parallel()
	w := newWaiting()
	defer close(w.answer)
	home := t.TempDir()
	s := &Sandbox{Mech: "seatbelt", Home: home, Prebuilt: &Jail{Home: home}, Hosts: []string{"listed.test"}, Ask: w.ask}
	out, cleanup, err := s.Confine(&Command{Bin: "/usr/bin/true", Dir: home})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	i := slices.IndexFunc(out.Env, func(e string) bool { return strings.HasPrefix(e, "HTTPS_PROXY=http://") })
	if i < 0 {
		t.Fatalf("no proxy in %q", out.Env)
	}
	_, br := send(t, strings.TrimPrefix(out.Env[i], "HTTPS_PROXY=http://"), connectTo("new.test:443"))
	await(t, "Ask is called", w.asked)
	cleanup()
	await(t, "the context ends", w.ended)
	if code := status(t, br); code != 403 {
		t.Errorf("after the cleanup: %d", code)
	}
}
