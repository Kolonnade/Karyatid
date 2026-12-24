package confine

import (
	"context"
	"net"
	"slices"
	"sync"
)

// asked are the connections that Ask was asked about since the last
// CloseAsked.
type asked struct {
	ctx  context.Context // ends with CloseAsked
	stop context.CancelFunc
	// open are both ends of those that Ask let through. It is nil once they
	// are closed. Proxy.mu guards it.
	open map[net.Conn]bool
}

func newAsked() *asked {
	a := &asked{open: map[net.Conn]bool{}}
	a.ctx, a.stop = context.WithCancel(context.Background())
	return a
}

// CloseAsked closes every connection that Ask let through, and refuses those
// that still wait for Ask, whatever it answers. Use it when an approval ends,
// so that nothing the run left behind goes on sending. Once it returns, none
// of them accepts another byte, also one whose host was still being dialed;
// what was not sent yet is dropped.
//
// Connections to hosts in Allow stay open, and the proxy goes on: the next
// connection to a host that is not in Allow is asked about.
//
// It doesn't wait for Ask to return, and may be called at any time, also
// before Start, after Close and from Ask.
func (p *Proxy) CloseAsked() {
	p.mu.Lock()
	defer p.mu.Unlock()
	old := p.asked
	if old == nil {
		return
	}
	p.asked = newAsked()
	old.stop()
	for c := range old.open {
		abort(c)
	}
	old.open = nil
}

// current are the connections that CloseAsked would close now.
func (p *Proxy) current() *asked {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked
}

// keep adds c to a's open connections. If CloseAsked was called for them it
// closes c and returns false.
func (p *Proxy) keep(a *asked, c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if a.open == nil {
		abort(c)
		return false
	}
	a.open[c] = true
	return true
}

// drop closes c and forgets it.
func (p *Proxy) drop(a *asked, c net.Conn) {
	p.mu.Lock()
	delete(a.open, c)
	p.mu.Unlock()
	c.Close()
}

// hostConn is the connection to a host that Ask let through.
type hostConn struct {
	*net.TCPConn
	p *Proxy
	a *asked
}

func (h *hostConn) Close() error { h.p.drop(h.a, h.TCPConn); return nil }

// abort closes c without sending what is still buffered. The write side goes
// first: that takes effect at once, also for a write that is under way, which
// Close would let finish.
func abort(c net.Conn) {
	if t, ok := c.(*net.TCPConn); ok {
		_ = t.SetLinger(0)
		_ = t.CloseWrite()
	}
	c.Close()
}

// proxiesMu guards every Sandbox's proxies. It is not in Sandbox, which
// callers copy.
var proxiesMu sync.Mutex

// CloseAsked closes the connections that Ask let through (see
// Proxy.CloseAsked). Call it on the Sandbox that Confine was called on, at any
// time, also before Confine and after the process has exited.
func (s *Sandbox) CloseAsked() {
	if s == nil {
		return
	}
	proxiesMu.Lock()
	ps := slices.Clone(s.proxies)
	proxiesMu.Unlock()
	for _, p := range ps {
		p.CloseAsked()
	}
}

// addProxy lets CloseAsked reach p, and forgets the proxies that are done.
func (s *Sandbox) addProxy(p *Proxy) {
	proxiesMu.Lock()
	defer proxiesMu.Unlock()
	s.proxies = append(slices.DeleteFunc(slices.Clone(s.proxies), (*Proxy).done), p)
}

// done reports whether p is closed and has nothing left for CloseAsked.
func (p *Proxy) done() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ctx.Err() != nil && len(p.asked.open) == 0
}
