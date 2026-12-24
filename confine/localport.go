package confine

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"
)

// errClosedPort: the address is a port of this machine that is closed to the
// run.
var errClosedPort = errors.New("this port is closed to the run")

// dialer connects for the run. The proxy is outside the sandbox, so it has to
// refuse what the sandbox refuses. It looks at the address a connection is
// really made to, so that no other name for this machine gets around it.
func (p *Proxy) dialer() *net.Dialer {
	return &net.Dialer{Timeout: 15 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		a, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		if portClosed(int(a.Port()), p.Ports, p.DenyPorts) && thisMachine(a.Addr()) {
			return errClosedPort
		}
		return nil
	}}
}

// portClosed reports whether a run that has the run ports own may not reach
// port on this machine.
func portClosed(port int, own, deny []int) bool {
	run := port >= RunPortFirst && port < RunPortFirst+RunPortCount
	return slices.Contains(deny, port) || run && !slices.Contains(own, port)
}

// thisMachine reports whether a connection to a stays on this machine. If its
// addresses can't be listed, any address may be its own.
func thisMachine(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if a.IsLoopback() || a.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true
	}
	for _, i := range addrs {
		if n, ok := i.(*net.IPNet); ok {
			if own, ok := netip.AddrFromSlice(n.IP); ok && own.Unmap() == a {
				return true
			}
		}
	}
	return false
}

// refusePort answers a request for a closed port of this machine. Logf is told
// once about each; Blocked doesn't list it, as allowing the host won't help.
func (p *Proxy) refusePort(c net.Conn, hostport string) {
	p.mu.Lock()
	first := !p.closed[hostport]
	p.closed[hostport] = true
	p.mu.Unlock()
	if first && p.Logf != nil {
		p.Logf("blocked network access to %s (a port of this machine that is closed to the run)", hostport)
	}
	_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nblocked by the sandbox proxy: "+hostport+" is a port of this machine that is closed to this run\n")
}
