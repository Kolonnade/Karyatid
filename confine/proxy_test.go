package confine

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestProxy(t *testing.T) {
	up, _ := net.Listen("tcp", "127.0.0.1:0")
	defer up.Close()
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	var logs []string
	p := &Proxy{Allow: []string{"api.anthropic.com", "*.github.com"}, Logf: func(f string, a ...any) { logs = append(logs, f) }}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for host, want := range map[string]bool{"api.anthropic.com": true, "x.api.github.com": true, "github.com": true, "evil.com": false, "anthropic.com.evil.com": false, "localhost": true} {
		if p.Allowed(host) != want {
			t.Errorf("Allowed(%s) != %v", host, want)
		}
	}
	connect := func(target string) (int, net.Conn) {
		c, err := net.Dial("tcp", p.ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, c
	}
	code, c := connect(up.Addr().String())
	if code != 200 {
		t.Fatalf("local CONNECT: %d", code)
	}
	io.WriteString(c, "ping")
	buf := make([]byte, 4)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Errorf("tunnel: %q %v", buf, err)
	}
	c.Close()
	if code, c := connect("evil.com:443"); code != 403 {
		t.Errorf("evil.com: %d", code)
	} else {
		c.Close()
	}
	if b := p.Blocked(); !slices.Equal(b, []string{"evil.com"}) || len(logs) != 1 {
		t.Errorf("blocked %q logs %q", b, logs)
	}
}

// Narrow cuts the hosts down while the proxy runs, and plain HTTP is held to
// the same list as CONNECT.
func TestProxyNarrowAndPlainHTTP(t *testing.T) {
	var narrow atomic.Bool
	p := &Proxy{Allow: []string{"*"}, Narrow: narrow.Load, NarrowAllow: []string{"api.example.com"}}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if !p.Allowed("anything.example") {
		t.Error("* does not match")
	}
	narrow.Store(true)
	for host, want := range map[string]bool{"anything.example": false, "api.example.com": true, "API.Example.com.": true, "127.0.0.1": true, "127.0.0.1.evil.example": false} {
		if p.Allowed(host) != want {
			t.Errorf("narrowed: Allowed(%s) != %v", host, want)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("Proxy-Authorization was forwarded")
		}
		io.WriteString(w, "hello")
	}))
	defer srv.Close()
	get := func(url string) (int, string) {
		c, err := net.Dial("tcp", strings.TrimPrefix(p.URL(), "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		// The Host header can't talk the proxy into another host.
		io.WriteString(c, "GET "+url+" HTTP/1.1\r\nHost: api.example.com\r\nProxy-Authorization: Basic eA==\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get(srv.URL + "/"); code != 200 || body != "hello" {
		t.Errorf("local HTTP: %d %q", code, body)
	}
	if code, body := get("http://evil.example/"); code != 403 || !strings.Contains(body, "evil.example") {
		t.Errorf("evil.example: %d %q", code, body)
	}
}
