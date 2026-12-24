package confine

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// maxEarly is how much a client may send while its connection waits for Ask
// before the proxy stops reading, and so stops noticing that it left.
const maxEarly = 1 << 20

// approved asks Ask about a request to a host that is not on the allow list.
// The connection's deadline is off while it waits and starts again after. The
// result is nil when the request is refused; otherwise it holds the client's
// connection, and the one to the host belongs in it too.
func (p *Proxy) approved(in *earlyReader, req *http.Request, host string) *asked {
	if p.Ask == nil || p.ctx.Err() != nil || !askable(req, host) || p.narrowed() {
		return nil
	}
	a := p.current()
	ctx, cancel := context.WithCancel(a.ctx)
	defer cancel()
	defer context.AfterFunc(p.ctx, cancel)()
	_ = in.c.SetDeadline(time.Time{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		if in.fill() != nil {
			cancel()
		}
	}()
	answer := make(chan bool, 1)
	go func() { answer <- p.Ask(ctx, normalHost(host)) }()
	ok := false
	select {
	case ok = <-answer:
	case <-ctx.Done():
	}
	// Stop the reading before anything else reads from the connection.
	_ = in.c.SetReadDeadline(time.Unix(1, 0))
	<-watched
	p.limit(in.c)
	if !ok || ctx.Err() != nil || p.ctx.Err() != nil || p.narrowed() || !p.keep(a, in.c) {
		return nil
	}
	return a
}

// earlyReader reads from a client's connection, starting with what the client
// sent while the connection waited for Ask.
type earlyReader struct {
	c   net.Conn
	buf []byte
}

func (r *earlyReader) Read(b []byte) (int, error) {
	if len(r.buf) == 0 {
		r.buf = nil
		return r.c.Read(b)
	}
	n := copy(b, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

// fill keeps what the client sends until the read deadline passes or there is
// too much of it. An error means that the client left.
func (r *earlyReader) fill() error {
	b := make([]byte, 4096)
	for len(r.buf) < maxEarly {
		n, err := r.c.Read(b)
		r.buf = append(r.buf, b[:n]...)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// sharedAddrs are the addresses of carrier-grade NAT and overlay networks,
// which netip doesn't count as private.
var sharedAddrs = netip.MustParsePrefix("100.64.0.0/10")

// askable reports whether the allow list is all that stands between req and
// host, so that Ask may decide.
func askable(req *http.Request, host string) bool {
	port := req.URL.Port()
	if req.Method == http.MethodConnect {
		_, port, _ = net.SplitHostPort(req.Host)
	} else if req.URL.Scheme != "http" {
		return false
	} else if port == "" {
		port = "80"
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return false
	}
	host = strings.TrimSuffix(host, ".")
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		return a.Zone() == "" && a.IsGlobalUnicast() && !a.IsPrivate() && !sharedAddrs.Contains(a)
	}
	return hostName(host)
}

// hostName reports whether s is a well-formed DNS name that a resolver can't
// take for an address (127.1, 0x7f000001) or for this machine.
func hostName(s string) bool {
	if len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range []byte(l) {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	last := strings.ToLower(labels[len(labels)-1])
	return last != "localhost" && (last[0] < '0' || last[0] > '9')
}
