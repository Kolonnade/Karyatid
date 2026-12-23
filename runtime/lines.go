package runtime

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sync"

	"github.com/Kolonnade/Karyatid/confine"
)

// MaxLine is the longest JSON line ReadLines takes (a tool result with a
// big file in it).
const MaxLine = 64 << 20

// ReadLines calls f with each non-empty line of r (without the newline)
// until r ends; the slice is only valid during the call. Claude Code's
// stream-json and the Codex app server's stdio JSON-RPC are both one JSON
// object per line.
func ReadLines(r io.Reader, f func(line []byte)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), MaxLine)
	for sc.Scan() {
		if l := bytes.TrimSpace(sc.Bytes()); len(l) > 0 {
			f(l)
		}
	}
	return sc.Err()
}

// LineWriter writes one JSON value per line, safe for concurrent use (a
// turn and an interrupt can be written from different goroutines).
type LineWriter struct {
	mu sync.Mutex
	w  io.Writer
	// Trace, when set, gets each line written (tests, debugging). Lines
	// may hold the user's prompt: never log them in production.
	Trace func(line []byte)
}

// NewLineWriter writes to w.
func NewLineWriter(w io.Writer) *LineWriter { return &LineWriter{w: w} }

// Write marshals v and writes it with a newline, in one write.
func (lw *LineWriter) Write(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	lw.mu.Lock()
	defer lw.mu.Unlock()
	if lw.Trace != nil {
		lw.Trace(b)
	}
	_, err = lw.w.Write(append(b, '\n'))
	return err
}

// FreePort is a free run port (confine.ListenRun) on 127.0.0.1, for servers that need one
// passed: opencode serve's --port 0 listens on 4096, not any free port.
// Another process can take it before the server binds it; retry
// the start on a "listen" error.
func FreePort() (int, error) {
	ln, err := confine.ListenRun()
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return confine.Port(ln), nil
}

// Secret is n random bytes as hex: a server password, a per-process MCP
// secret.
func Secret(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// NewSessionID is a random UUID (version 4), for tools that let the
// caller pick a fresh session's id (claude --session-id).
func NewSessionID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
