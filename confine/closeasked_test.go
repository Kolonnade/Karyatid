package confine

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// recorder is a server that keeps what its connections send it.
type recorder struct {
	sync.Mutex
	got   strings.Builder
	conns sync.WaitGroup
}

func (r *recorder) has(s string) bool {
	r.Lock()
	defer r.Unlock()
	return strings.Contains(r.got.String(), s)
}

func (r *recorder) port(t *testing.T) string {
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
			go func() {
				defer c.Close()
				b := make([]byte, 4096)
				for {
					n, err := c.Read(b)
					r.Lock()
					r.got.Write(b[:n])
					r.Unlock()
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out: " + what)
		}
	}
}

// ended fails unless the connection behind br is over.
func ended(t *testing.T, what string, br *bufio.Reader) {
	t.Helper()
	if _, err := io.Copy(io.Discard, br); err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Errorf("%s is still open", what)
		}
	}
}

func pings(t *testing.T, what string, c net.Conn, br *bufio.Reader) {
	t.Helper()
	b := make([]byte, 4)
	_, _ = io.WriteString(c, "ping")
	if _, err := io.ReadFull(br, b); err != nil || string(b) != "ping" {
		t.Errorf("%s: %q %v", what, b, err)
	}
}

func TestCloseAskedTunnels(t *testing.T) {
	t.Parallel()
	echo := echoPort(t)
	var rec recorder
	recPort := rec.port(t)
	var asks atomic.Int32
	p := &Proxy{Allow: []string{"listed.test"}, Ask: func(context.Context, string) bool { asks.Add(1); return true }}
	startProxy(t, p)
	addr := p.ln.Addr().String()

	listed, listedR := send(t, addr, connectTo("listed.test:"+echo))
	local, localR := send(t, addr, connectTo("localhost:"+echo))
	old, oldR := send(t, addr, connectTo("new.test:"+recPort))
	for _, br := range []*bufio.Reader{listedR, localR, oldR} {
		if code := status(t, br); code != 200 {
			t.Fatal(code)
		}
	}
	_, _ = io.WriteString(old, "before")
	eventually(t, "the tunnel works", func() bool { return rec.has("before") })

	for range 3 { // again with nothing to close
		p.CloseAsked()
	}
	for range 5 {
		_, _ = io.WriteString(old, "after")
		time.Sleep(10 * time.Millisecond)
	}
	ended(t, "the approved tunnel", oldR)
	if rec.has("after") {
		t.Error("the tunnel carried more after CloseAsked")
	}
	pings(t, "a listed host's tunnel", listed, listedR)
	pings(t, "localhost's tunnel", local, localR)

	c, br := send(t, addr, connectTo("new.test:"+echo))
	if code := status(t, br); code != 200 || asks.Load() != 2 {
		t.Fatalf("a new connection: %d, asked %d times", code, asks.Load())
	}
	pings(t, "a new tunnel", c, br)
	for _, c := range []net.Conn{listed, local, c} {
		c.Close()
	}
	drained(t, p)
	if n := len(p.current().open); n != 0 {
		t.Errorf("%d connections kept after they ended", n)
	}
	p.CloseAsked()
}

// A client that never stops sending gets nothing through after CloseAsked
// returns, not even what the proxy had already taken from it.
func TestCloseAskedWhileSending(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			got <- c // reads nothing yet, so the buffers fill up
		}
	}()
	p := &Proxy{Ask: func(context.Context, string) bool { return true }}
	startProxy(t, p)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	c, br := send(t, p.ln.Addr().String(), connectTo("new.test:"+port))
	if code := status(t, br); code != 200 {
		t.Fatal(code)
	}
	var sent atomic.Int64
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		b := make([]byte, 64<<10)
		for {
			n, err := c.Write(b)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	up := <-got
	defer up.Close()
	var last int64
	eventually(t, "the buffers fill up", func() bool {
		time.Sleep(100 * time.Millisecond)
		n := sent.Load()
		full := n == last && n > 0
		last = n
		return full
	})
	start := time.Now()
	p.CloseAsked()
	if d := time.Since(start); d > time.Second {
		t.Errorf("CloseAsked took %v", d)
	}
	await(t, "the client is cut off", stopped)
	_ = up.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := io.Copy(io.Discard, up)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Error("the host's connection is still open")
	}
	if n >= sent.Load() {
		t.Errorf("the host got all %d bytes, also what was buffered", n)
	}
	drained(t, p)
}

func TestCloseAskedPlainHTTP(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	left := make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "part")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(left)
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	p := &Proxy{Ask: func(context.Context, string) bool { return true }}
	startProxy(t, p)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	_, br := send(t, p.ln.Addr().String(), "GET http://new.test:"+port+"/ HTTP/1.1\r\nHost: new.test\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(resp.Body, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	p.CloseAsked()
	await(t, "the host sees the request end", left)
	ended(t, "the request", br)
	drained(t, p)
}

// CloseAsked refuses a connection that waits for Ask, whose answer no longer
// counts, and doesn't wait for Ask: the callback may want the caller's lock.
func TestCloseAskedWhileWaiting(t *testing.T) {
	t.Parallel()
	var rec recorder
	port := rec.port(t)
	var callers sync.Mutex
	called, returned := make(chan struct{}), make(chan struct{})
	p := &Proxy{Ask: func(context.Context, string) bool {
		close(called)
		callers.Lock()
		defer callers.Unlock()
		close(returned)
		return true
	}}
	startProxy(t, p)
	callers.Lock()
	_, br := send(t, p.ln.Addr().String(), connectTo("new.test:"+port)+"secret")
	await(t, "Ask is called", called)
	p.CloseAsked()
	callers.Unlock()
	await(t, "Ask returns", returned)
	if code := status(t, br); code != 403 {
		t.Errorf("approved after CloseAsked: %d", code)
	}
	drained(t, p)
	if rec.has("secret") {
		t.Error("the host was reached")
	}
}

// Ask said yes, but the host is still being dialed.
func TestCloseAskedWhileDialing(t *testing.T) {
	t.Parallel()
	p := &Proxy{}
	startProxy(t, p)
	a := p.current()
	p.CloseAsked()
	if a.ctx.Err() == nil {
		t.Error("the dial goes on")
	}
	// A dial that has just succeeded all the same.
	here, there := net.Pipe()
	defer there.Close()
	if p.keep(a, here) {
		t.Error("a connection was kept after CloseAsked")
	}
	if _, err := here.Write([]byte("x")); err == nil {
		t.Error("the connection is still open")
	}
}

// Connections come and go while CloseAsked is called; none outlives it.
func TestCloseAskedConcurrent(t *testing.T) {
	t.Parallel()
	port := echoPort(t)
	p := &Proxy{Ask: func(context.Context, string) bool { return true }}
	startProxy(t, p)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				c, err := net.Dial("tcp", p.ln.Addr().String())
				if err != nil {
					t.Error(err)
					return
				}
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.WriteString(c, connectTo("new.test:"+port)+"ping")
				_, err = io.Copy(io.Discard, c) // only CloseAsked ends it
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					t.Error("a connection outlived CloseAsked")
				}
				c.Close()
			}
		})
	}
	for range 100 {
		p.CloseAsked()
		time.Sleep(3 * time.Millisecond)
	}
	close(stop)
	idle := make(chan struct{})
	go func() { wg.Wait(); close(idle) }()
	for {
		p.CloseAsked()
		select {
		case <-idle:
			drained(t, p)
			return
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func TestSandboxCloseAsked(t *testing.T) {
	t.Parallel()
	(*Sandbox)(nil).CloseAsked()
	new(Proxy).CloseAsked()
	port := echoPort(t)
	home := t.TempDir()
	s := &Sandbox{Mech: "seatbelt", Home: home, Prebuilt: &Jail{Home: home}, Hosts: []string{"listed.test"},
		Ask: func(context.Context, string) bool { return true }}
	s.CloseAsked() // before Confine
	for range 3 {
		out, cleanup, err := s.Confine(&Command{Bin: "/usr/bin/true", Dir: home})
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(out.Env, func(e string) bool { return strings.HasPrefix(e, "HTTPS_PROXY=http://") })
		addr := strings.TrimPrefix(out.Env[i], "HTTPS_PROXY=http://")
		_, br := send(t, addr, connectTo("new.test:"+port))
		if code := status(t, br); code != 200 {
			t.Fatal(code)
		}
		cleanup() // the CLI has exited; what it left running has not
		s.CloseAsked()
		ended(t, "the tunnel", br)
		s.CloseAsked()
	}
	if n := len(s.proxies); n != 1 {
		t.Errorf("%d proxies kept, want the last one", n)
	}
}
