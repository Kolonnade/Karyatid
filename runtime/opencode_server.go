package runtime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kolonnade/Karyatid/confine"
)

// ocServer is one `opencode serve` process: HTTP on 127.0.0.1 with
// basic auth (user "opencode", OPENCODE_SERVER_PASSWORD), our config in
// OPENCODE_CONFIG_CONTENT, and one event stream (GET /event) per working
// folder whose events it hands to the session they belong to.
//
// It is kept apart from the adapter so one server can hold many sessions
// (measured: 8 sessions in about 360 MB, against 2.9 GB with a server
// each). Today each openCode adapter starts and owns its own server;
// several adapters can attach to one (openCode.attach). Everything per session (its id, its folder, its
// handler) is a parameter here, nothing is per server except the process,
// its config and its password.
type ocServer struct {
	base     string // http://127.0.0.1:PORT
	password string
	proc     *Process // nil when we didn't start it (tests)
	pwFile   string   // the password's 0600 file in the state folder ("" none)
	logf     func(string, ...any)
	client   *http.Client
	v2       bool // OpenCode 2's API (/api/…), its events translated (oc2Translator)

	ctx    context.Context // ends the event streams
	cancel context.CancelFunc

	mu       sync.Mutex
	subs     map[string]func(ocEvent) // session id → its handler (must not block)
	streams  map[string]chan struct{} // folder → closed once the stream is connected
	exitFns  []func()
	stopping bool
	done     chan struct{} // closed once the process has exited (or close ran)
}

// ocUser is basic auth's user name for opencode serve.
const ocUser = "opencode"

var ocListenRE = regexp.MustCompile(`listening on (http://\S+)`)

// startOCServer starts `opencode serve` for spec: the config from
// Build (MCP with the bearer in Spec.TokenEnv, permissions per
// access, the system prompt as an instructions file in StateDir), a fresh
// password, a free port (OpenCode's --port 0 means 4096), under
// spec.Confine with spec.Env. The env scrub drops OPENCODE_SERVER_* and
// OPENCODE_CONFIG_CONTENT, so both are added here, after it. It refuses a
// server that answers without the password: without the variable OpenCode
// runs with no auth at all.
func startOCServer(ctx context.Context, spec *Spec, bin string) (*ocServer, error) {
	if spec.StateDir == "" {
		return nil, errors.New("opencode: no state folder for the config")
	}
	version := spec.OpenCodeVersion
	if version == "" {
		var err error
		if version, err = openCodeVersion(bin, spec.Env); err != nil {
			return nil, err
		}
	}
	major, err := openCodeMajor(version)
	if err != nil {
		return nil, err
	}
	job := spec.Job()
	job.OpenCodeVersion = version
	inv, err := Build(OpenCode, bin, job)
	if err != nil {
		return nil, fmt.Errorf("opencode: building the config: %w", err)
	}
	var cfg string
	for _, kv := range inv.Env {
		if v, ok := strings.CutPrefix(kv, "OPENCODE_CONFIG_CONTENT="); ok {
			cfg = v
		}
	}
	if cfg == "" {
		return nil, errors.New("opencode: Build gave no OPENCODE_CONFIG_CONTENT")
	}
	password := Secret(16)
	// The password in a 0600 file next to the config, so a host that
	// restarts can still reach a running server. Removed at exit.
	pwFile := filepath.Join(spec.StateDir, "opencode-server-password")
	if err := os.WriteFile(pwFile, []byte(password+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("opencode: %w", err)
	}
	// The password, our config (the owner's MCP servers off by name) and
	// OPENCODE_PURE unless the owner opted into plugins.
	env := openCodeServerEnv(password, cfg, spec.OpenCodePlugins)
	if major == 2 {
		env = append(inv.Env, "OPENCODE_SERVER_PASSWORD="+password)
	}
	env = append(env, spec.tokenEnv()+"="+spec.MCPSecret)

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		port, err := FreePort()
		if err != nil {
			os.Remove(pwFile)
			return nil, err
		}
		args := []string{"serve", "--hostname", "127.0.0.1", "--port", strconv.Itoa(port)}
		p, err := startCommand(spec, &confine.Command{Bin: bin, Args: args, Env: env, Dir: spec.Dir(), CLIState: inv.CLIState, Ports: []int{port}}, true)
		if err != nil {
			os.Remove(pwFile)
			return nil, err
		}
		base, err := ocWaitListening(ctx, p)
		if err != nil {
			_ = p.Stop(context.Background(), nil)
			lastErr = err
			// Another process may have taken the port first.
			if ctx.Err() == nil && strings.Contains(strings.ToLower(p.StderrTail()), "in use") {
				continue
			}
			break
		}
		s := newOCServer(base, password, p, spec.logf)
		s.pwFile, s.v2 = pwFile, major == 2
		if err := s.checkAuth(ctx, spec.Dir()); err != nil {
			s.stop(context.Background())
			return nil, err
		}
		return s, nil
	}
	os.Remove(pwFile)
	return nil, lastErr
}

// ocWaitListening reads the server's stdout until it says where it
// listens, then keeps draining it.
func ocWaitListening(ctx context.Context, p *Process) (string, error) {
	found := make(chan string, 1)
	go func() {
		sent := false
		_ = ReadLines(p.Stdout, func(line []byte) {
			if m := ocListenRE.FindSubmatch(line); m != nil && !sent {
				sent = true
				found <- string(m[1])
			}
		})
	}()
	t := time.NewTimer(30 * time.Second)
	defer t.Stop()
	select {
	case base := <-found:
		return strings.TrimRight(base, "/"), nil
	case <-p.Done():
		return "", fmt.Errorf("opencode serve exited at start: %s", p.StderrTail())
	case <-t.C:
		return "", fmt.Errorf("opencode serve didn't say it was listening within 30s: %s", p.StderrTail())
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// newOCServer wraps a listening server (proc nil: one we didn't start).
func newOCServer(base, password string, proc *Process, logf func(string, ...any)) *ocServer {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &ocServer{base: base, password: password, proc: proc, logf: logf,
		client: &http.Client{}, ctx: ctx, cancel: cancel,
		subs: map[string]func(ocEvent){}, streams: map[string]chan struct{}{}, done: make(chan struct{})}
	if proc != nil {
		go func() {
			<-proc.Done()
			s.close()
		}()
	}
	return s
}

// close ends the streams and runs the exit callbacks, once.
func (s *ocServer) close() {
	s.mu.Lock()
	select {
	case <-s.done:
		s.mu.Unlock()
		return
	default:
	}
	// Before done closes: whoever sees done closed finds the file gone.
	if s.pwFile != "" {
		os.Remove(s.pwFile)
	}
	close(s.done)
	fns := s.exitFns
	s.exitFns = nil
	s.mu.Unlock()
	s.cancel()
	for _, f := range fns {
		f()
	}
}

// exited reports whether the server is gone.
func (s *ocServer) exited() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// onExit runs f once the server has exited (at once if it has).
func (s *ocServer) onExit(f func()) {
	s.mu.Lock()
	select {
	case <-s.done:
		s.mu.Unlock()
		f()
		return
	default:
	}
	s.exitFns = append(s.exitFns, f)
	s.mu.Unlock()
}

// stop ends the server: SIGTERM (it exits at once), then KILL.
func (s *ocServer) stop(ctx context.Context) {
	s.mu.Lock()
	s.stopping = true
	s.mu.Unlock()
	if s.proc != nil {
		_ = s.proc.Stop(ctx, nil)
	}
	s.close()
}

// requested reports whether stop was called (an exit we asked for).
func (s *ocServer) requested() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopping
}

// checkAuth: a request without the password must get 401, one with it
// 200. Anything else means the server isn't ours or runs open.
func (s *ocServer) checkAuth(ctx context.Context, dir string) error {
	path, q := "/session", url.Values{"limit": {"1"}}
	if s.v2 {
		path, q = "/api/session/active", nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url(path, dir, nil), nil)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("opencode: checking auth: %w", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("opencode: the server answered %d without the password, want 401: refusing a server without auth (is OPENCODE_SERVER_PASSWORD reaching it?)", resp.StatusCode)
	}
	if _, err := s.do(ctx, http.MethodGet, path, dir, q, nil, nil); err != nil {
		return fmt.Errorf("opencode: the password was refused: %w", err)
	}
	return nil
}

func (s *ocServer) url(path, dir string, q url.Values) string {
	v := url.Values{}
	for k, x := range q {
		v[k] = x
	}
	// OpenCode 2 has the folder in the session; only what isn't a session's
	// asks for it.
	switch {
	case dir == "":
	case !s.v2:
		v.Set("directory", dir)
	case path == "/api/mcp":
		v.Set("location[directory]", dir)
	}
	u := s.base + path
	if len(v) > 0 {
		u += "?" + v.Encode()
	}
	return u
}

// do makes an authenticated JSON request; out, when set, gets the body.
func (s *ocServer) do(ctx context.Context, method, path, dir string, q url.Values, body, out any) (int, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.url(path, dir, q), r)
	if err != nil {
		return 0, err
	}
	req.SetBasicAuth(ocUser, s.password)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("opencode %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, fmt.Errorf("opencode %s %s: %s: %s", method, path, resp.Status, excerptBytes(b))
	}
	if out != nil && len(bytes.TrimSpace(b)) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return resp.StatusCode, fmt.Errorf("opencode %s %s: %w", method, path, err)
		}
	}
	return resp.StatusCode, nil
}

func excerptBytes(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// addSession routes a session's events to h (called in stream order; h
// must not block). The folder's stream is started and connected first,
// so no event of a turn sent after this returns is missed.
func (s *ocServer) addSession(ctx context.Context, dir, id string, h func(ocEvent)) error {
	if err := s.stream(ctx, dir); err != nil {
		return err
	}
	s.mu.Lock()
	s.subs[id] = h
	s.mu.Unlock()
	return nil
}

// removeSession stops routing a session's events.
func (s *ocServer) removeSession(id string) {
	s.mu.Lock()
	delete(s.subs, id)
	s.mu.Unlock()
}

// stream makes sure the folder's event stream runs, and waits until it is
// connected. OpenCode's /event is per folder (instance); a server shared
// by rooms with different folders has one stream per folder (or could use
// /global/event, which carries the folder with each event).
func (s *ocServer) stream(ctx context.Context, dir string) error {
	if s.v2 {
		dir = "" // one stream for every folder
	}
	s.mu.Lock()
	ready, ok := s.streams[dir]
	if !ok {
		ready = make(chan struct{})
		s.streams[dir] = ready
		go s.readStream(dir, ready)
	}
	s.mu.Unlock()
	t := time.NewTimer(30 * time.Second)
	defer t.Stop()
	select {
	case <-ready:
		return nil
	case <-s.done:
		return ErrExited
	case <-t.C:
		return errors.New("opencode: the event stream didn't connect within 30s")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// readStream reads GET /event until the server exits, reconnecting when
// the stream breaks; after a reconnect each session gets an ocResync
// event to check what it may have missed.
func (s *ocServer) readStream(dir string, ready chan struct{}) {
	connected := false
	path := "/event"
	if s.v2 {
		path = "/api/event"
	}
	for s.ctx.Err() == nil {
		req, err := http.NewRequestWithContext(s.ctx, http.MethodGet, s.url(path, dir, nil), nil)
		if err != nil {
			return
		}
		req.SetBasicAuth(ocUser, s.password)
		req.Header.Set("Accept", "text/event-stream")
		resp, err := s.client.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			s.readEvents(resp.Body, func(e ocEvent) {
				if e.Type == "server.connected" {
					if !connected {
						connected = true
						close(ready)
					} else {
						s.broadcast(ocEvent{Type: ocResync})
					}
				}
			})
			resp.Body.Close()
		} else if err == nil {
			s.logf("opencode %s: %s", path, resp.Status)
			resp.Body.Close()
		}
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// readEvents parses server-sent events ("data: {json}") and routes them.
func (s *ocServer) readEvents(r io.Reader, seen func(ocEvent)) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), MaxLine)
	v2 := oc2Translator{tools: map[string]string{}}
	for sc.Scan() {
		line := sc.Bytes()
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		if s.v2 {
			for _, e := range v2.events(line[5:]) {
				seen(e)
				s.dispatch(e)
			}
			continue
		}
		var e ocEvent
		if json.Unmarshal(bytes.TrimSpace(line[5:]), &e) != nil {
			continue
		}
		seen(e)
		s.dispatch(e)
	}
}

func (s *ocServer) dispatch(e ocEvent) {
	id := e.Properties.sessionID()
	if id == "" {
		return
	}
	s.mu.Lock()
	h := s.subs[id]
	s.mu.Unlock()
	if h != nil {
		h(e)
	}
}

func (s *ocServer) broadcast(e ocEvent) {
	s.mu.Lock()
	hs := make([]func(ocEvent), 0, len(s.subs))
	for _, h := range s.subs {
		hs = append(hs, h)
	}
	s.mu.Unlock()
	for _, h := range hs {
		h(e)
	}
}

// Pseudo events the adapter puts in a session's queue.
const (
	ocResync = "karyatid.resync" // the stream reconnected, or an interrupt wants a check
	ocExited = "karyatid.exited" // the server exited, or the session detached
)

// ocEvent is one server-sent event.
type ocEvent struct {
	Type       string  `json:"type"`
	Properties ocProps `json:"properties"`
}

// ocProps holds the properties the adapter reads, across event types.
type ocProps struct {
	SessionID string    `json:"sessionID"`
	ID        string    `json:"id"` // permission.asked, question.asked
	Status    *ocStatus `json:"status"`
	Error     *ocError  `json:"error"`
	Info      *ocInfo   `json:"info"`
	Part      *ocPart   `json:"part"`
}

func (p ocProps) sessionID() string {
	switch {
	case p.SessionID != "":
		return p.SessionID
	case p.Info != nil && p.Info.SessionID != "":
		return p.Info.SessionID
	case p.Part != nil:
		return p.Part.SessionID
	}
	return ""
}

type ocStatus struct {
	Type string `json:"type"` // busy, idle, retry
}

type ocError struct {
	Name string `json:"name"`
	Data struct {
		Message string `json:"message"`
	} `json:"data"`
	Message string `json:"message"`
}

func (e *ocError) text() string {
	if e == nil {
		return ""
	}
	if e.Data.Message != "" && e.Name != "" {
		return e.Name + ": " + e.Data.Message
	}
	for _, s := range []string{e.Data.Message, e.Message, e.Name} {
		if s != "" {
			return s
		}
	}
	return "error"
}

func (e *ocError) aborted() bool { return e != nil && e.Name == "MessageAbortedError" }

// ocInfo is a message's info (message.updated, GET /session/{id}/message).
type ocInfo struct {
	ID         string   `json:"id"`
	SessionID  string   `json:"sessionID"`
	Role       string   `json:"role"`
	ParentID   string   `json:"parentID"`
	ProviderID string   `json:"providerID"`
	ModelID    string   `json:"modelID"`
	Finish     string   `json:"finish"`
	Cost       *float64 `json:"cost"`
	Tokens     ocTokens `json:"tokens"`
	Time       struct {
		Created   int64 `json:"created"`
		Completed int64 `json:"completed"`
	} `json:"time"`
	Error *ocError `json:"error"`
}

type ocTokens struct {
	Input     float64 `json:"input"`
	Output    float64 `json:"output"`
	Reasoning float64 `json:"reasoning"`
	Cache     struct {
		Read  float64 `json:"read"`
		Write float64 `json:"write"`
	} `json:"cache"`
}

// ocPart is a message part (message.part.updated).
type ocPart struct {
	ID        string `json:"id"`
	SessionID string `json:"sessionID"`
	MessageID string `json:"messageID"`
	Type      string `json:"type"` // text, tool, reasoning, step-start, step-finish, …
	Text      string `json:"text"`
	Synthetic bool   `json:"synthetic"`
	Tool      string `json:"tool"`
	CallID    string `json:"callID"`
	State     struct {
		Status string          `json:"status"` // pending, running, completed, error
		Input  json.RawMessage `json:"input"`
	} `json:"state"`
}

// ocQueue hands a session's events to one goroutine in order, without
// ever blocking the stream that feeds it.
type ocQueue struct {
	mu     sync.Mutex
	q      []ocEvent
	sig    chan struct{}
	closed bool
}

func newOCQueue() *ocQueue { return &ocQueue{sig: make(chan struct{}, 1)} }

func (q *ocQueue) push(e ocEvent) {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.q = append(q.q, e)
	q.mu.Unlock()
	select {
	case q.sig <- struct{}{}:
	default:
	}
}

// run calls f with each event until f returns false (then the queue
// closes and drops the rest).
func (q *ocQueue) run(f func(ocEvent) bool) {
	for {
		q.mu.Lock()
		batch := q.q
		q.q = nil
		q.mu.Unlock()
		for _, e := range batch {
			if !f(e) {
				q.mu.Lock()
				q.closed = true
				q.q = nil
				q.mu.Unlock()
				return
			}
		}
		if len(batch) == 0 {
			<-q.sig
		}
	}
}
