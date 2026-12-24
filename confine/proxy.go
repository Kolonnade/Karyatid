package confine

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Kolonnade/Karyatid/cli"
)

// Proxy is an HTTP proxy on 127.0.0.1 that lets a run reach only allowed
// hosts. Under the outer sandbox it is the CLI's only way to the internet:
// HTTPS goes through CONNECT, plain HTTP is forwarded.
//
// It decides by host name only. It doesn't look at the addresses a name
// resolves to, at the port, or inside TLS, and it always allows this machine
// (localhost, 127.0.0.1, ::1): a confined process reaches that without the
// proxy too. So allow only names whose DNS you trust. The exception are the
// ports of this machine that the sandbox closes (Ports, DenyPorts): the proxy
// refuses those by whatever name or address they are reached.
//
// It asks for no password: it listens on a run port, which the sandbox of
// every other run refuses.
type Proxy struct {
	// Allow are host names; "*.example.com" matches subdomains, "*" any
	// host.
	Allow []string
	// Logf, when set, is told once about each refused host. With Ask set it is
	// told about every refused connection, as each one is a new decision.
	Logf func(format string, args ...any)
	// Narrow, once it reports true, limits the proxy to NarrowAllow. Use it
	// to cut a run that has read untrusted content down to its model
	// provider, so it can't send what it knows elsewhere. It is asked for
	// each new connection; a tunnel that is already open stays open.
	Narrow      func() bool
	NarrowAllow []string
	// Ask, when set, is asked about each new connection, CONNECT or plain
	// HTTP, to a host that is not in Allow, so that a person can decide. The
	// connection waits for as long as that takes. True lets this one
	// connection through, false refuses it; the next one is asked about
	// again, so remember answers yourself. Without Ask such a connection is
	// refused at once.
	//
	// host is in lower case and without a trailing dot, or an IP address. The
	// answer covers the host only, not the port or the addresses it resolves
	// to, which the proxy doesn't check.
	//
	// ctx ends when the client disconnects, or closes its sending side, when
	// the proxy is closed, and with CloseAsked. The connection is then refused without
	// waiting for Ask, whose answer no longer counts, so return soon after.
	// (A client that has already sent more than 1 MiB is no longer watched
	// for leaving.)
	//
	// Ask decides about nothing but the missing entry in Allow. These are
	// refused without asking: any host outside NarrowAllow while Narrow
	// reports true, also when that begins during the wait; a malformed host
	// or port; an address that is not public (loopback, private, link-local,
	// multicast); a name under .localhost; and a request that is neither
	// CONNECT nor plain HTTP.
	//
	// Ask is called from several goroutines at once, one per connection. A
	// connection it let through stays open until either side closes it, or
	// until CloseAsked.
	Ask func(ctx context.Context, host string) bool

	// Ports are the run ports (ListenRun) of this machine that the run may
	// reach. The proxy refuses all others, as they serve other runs.
	// DenyPorts are more ports of this machine that it refuses, whatever
	// Ports says. Sandbox.Confine sets both to what its sandbox closes.
	Ports     []int
	DenyPorts []int

	// timeout is the time a client gets for its request; 0 means 30 seconds.
	timeout time.Duration
	// ctx ends when the proxy is closed.
	ctx  context.Context
	stop context.CancelFunc

	ln      net.Listener
	mu      sync.Mutex
	asked   *asked
	blocked map[string]bool
	closed  map[string]bool // refused ports that Logf was told about
	wg      sync.WaitGroup
}

// Start listens on a free run port.
func (p *Proxy) Start() error {
	ln, err := ListenRun()
	if err != nil {
		return err
	}
	p.ln = ln
	p.mu.Lock()
	p.asked = newAsked()
	p.mu.Unlock()
	p.blocked, p.closed = map[string]bool{}, map[string]bool{}
	p.ctx, p.stop = context.WithCancel(context.Background())
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.wg.Add(1)
			go func() { defer p.wg.Done(); p.serve(c) }()
		}
	}()
	return nil
}

// Port is the listening port, once started.
func (p *Proxy) Port() int { return p.ln.Addr().(*net.TCPAddr).Port }

// URL is the proxy URL for HTTPS_PROXY.
func (p *Proxy) URL() string { return "http://" + p.ln.Addr().String() }

// Close stops listening and refuses the connections that wait for Ask. Open
// tunnels end when either side closes them, as they do when the confined
// process exits.
func (p *Proxy) Close() {
	if p.ln != nil {
		p.ln.Close()
		p.stop()
	}
}

// Blocked lists the hosts refused so far.
func (p *Proxy) Blocked() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for h := range p.blocked {
		out = append(out, h)
	}
	return out
}

// Allowed reports whether host may be reached.
func (p *Proxy) Allowed(host string) bool {
	host = normalHost(host)
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	allow := p.Allow
	if p.narrowed() {
		allow = p.NarrowAllow
	}
	for _, a := range allow {
		a = strings.ToLower(a)
		switch {
		case a == "*" || a == host:
			return true
		case strings.HasPrefix(a, "*.") && (strings.HasSuffix(host, a[1:]) || host == a[2:]):
			return true
		}
	}
	return false
}

func (p *Proxy) narrowed() bool { return p.Narrow != nil && p.Narrow() }

// normalHost is host as the allow list and Ask see it.
func normalHost(host string) string { return strings.ToLower(strings.TrimSuffix(host, ".")) }

func (p *Proxy) refuse(host string) {
	p.mu.Lock()
	first := !p.blocked[host]
	p.blocked[host] = true
	p.mu.Unlock()
	if (first || p.Ask != nil) && p.Logf != nil {
		p.Logf("blocked network access to %s (not on the run's allow list)", host)
	}
}

// limit gives the client its time for the next step, from now.
func (p *Proxy) limit(c net.Conn) {
	d := p.timeout
	if d == 0 {
		d = 30 * time.Second
	}
	_ = c.SetDeadline(time.Now().Add(d))
}

func (p *Proxy) serve(c net.Conn) {
	defer c.Close()
	p.limit(c)
	var in io.Reader = c
	var early *earlyReader
	if p.Ask != nil {
		early = &earlyReader{c: c}
		in = early
	}
	br := bufio.NewReader(in)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	host := req.URL.Hostname()
	if req.Method == http.MethodConnect {
		host, _, _ = net.SplitHostPort(req.Host)
	}
	// What CloseAsked ends; a connection to a listed host has no part in it.
	run, dial := context.Background(), p.dialer().DialContext
	if !p.Allowed(host) {
		a := p.approved(early, req, host)
		if a == nil {
			p.refuse(host)
			_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nblocked by the sandbox proxy: "+host+" is not on this run's allow list\n")
			return
		}
		defer p.drop(a, c)
		run, dial = a.ctx, func(ctx context.Context, network, addr string) (net.Conn, error) {
			up, err := p.dialer().DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if !p.keep(a, up) {
				return nil, net.ErrClosed
			}
			return &hostConn{up.(*net.TCPConn), p, a}, nil
		}
	}
	if req.Method == http.MethodConnect {
		up, err := dial(run, "tcp", req.Host)
		if errors.Is(err, errClosedPort) {
			p.refusePort(c, req.Host)
			return
		}
		if err != nil {
			_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
			return
		}
		defer up.Close()
		_ = c.SetDeadline(time.Time{})
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, br); closeWrite(up); done <- struct{}{} }()
		go func() { _, _ = io.Copy(c, up); closeWrite(c); done <- struct{}{} }()
		<-done
		<-done
		return
	}
	// Plain HTTP: forward one request.
	if req.URL.Scheme != "http" {
		_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	ctx, cancel := context.WithTimeout(run, 10*time.Minute)
	defer cancel()
	// Its own transport, without connections that something else opened.
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: dial, DisableKeepAlives: true}
	resp, err := tr.RoundTrip(req.WithContext(ctx))
	if errors.Is(err, errClosedPort) {
		p.refusePort(c, req.URL.Host)
		return
	}
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer resp.Body.Close()
	_ = c.SetDeadline(time.Time{})
	resp.Close = true
	_ = resp.Write(c)
}

func closeWrite(c net.Conn) {
	if t, ok := c.(interface{ CloseWrite() error }); ok {
		_ = t.CloseWrite()
	}
}

// ProviderHosts are the hosts a CLI needs to reach its model and log in (a
// copy; nil for an unknown runtime).
func ProviderHosts(rt string) []string { return slices.Clone(providerHosts[rt]) }

// GitHosts are the public git hosts an agent with a shell needs to push and
// pull (a copy).
func GitHosts() []string { return slices.Clone(gitHosts) }

// providerHosts are ProviderHosts, by runtime.
var providerHosts = map[string][]string{
	cli.Claude:   {"api.anthropic.com", "*.anthropic.com", "claude.ai", "*.claude.ai", "claude.com", "*.claude.com"},
	cli.Codex:    {"api.openai.com", "*.openai.com", "chatgpt.com", "*.chatgpt.com", "*.oaiusercontent.com"},
	cli.OpenCode: {"opencode.ai", "*.opencode.ai", "models.dev", "openrouter.ai", "*.openrouter.ai", "api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "api.groq.com", "api.mistral.ai", "api.deepseek.com", "api.x.ai"},
}

// gitHosts are GitHosts.
var gitHosts = []string{"github.com", "*.github.com", "*.githubusercontent.com", "gitlab.com", "*.gitlab.com", "bitbucket.org"}
