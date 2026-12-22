package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kolonnade/Karyatid/usage"
)

// The fake runtime is a real child process speaking a small JSON-lines
// protocol, so CI runs the conformance scenario through the same plumbing
// the real adapters use (StartProcess under Spec.Confine, JSON lines,
// Turns, step extraction) without a model. Its "model" follows fixed
// rules on the prompt: remember a word, call the MCP tool whisper
// over HTTP with the bearer from its environment, say its codename from
// the system prompt, count slowly (so a turn can be interrupted or
// steered), recall the word after a resume.
//
// Two variants: "fake" holds a message sent during a turn for the
// boundary (the Turns.Hold fallback, as OpenCode's adapter would), and
// "fake-steer" steers it into the running turn and takes rights per turn
// (as Codex and OpenCode do). The fake CLI is the test binary itself:
// a TestMain that sees FakeCLIEnv runs FakeCLI instead of the tests, and
// Spec.Bin is os.Args[0].

// FakeCLIEnv, set to 1 in the fake CLI's environment, tells a test
// binary's TestMain to run FakeCLI.
const FakeCLIEnv = "KARYATID_FAKE_CLI"

// FakeStateEnv, when set in the fake CLI's environment, is the folder it
// keeps its sessions in (default: its -state folder).
const FakeStateEnv = "KARYATID_FAKE_STATE"

// Fake adapter names.
const (
	// Fake holds a message sent during a turn for the boundary.
	Fake = "fake"
	// FakeSteer steers it into the running turn, and takes rights per turn.
	FakeSteer = "fake-steer"
)

var fakeOnce sync.Once

// RegisterFakes registers the fake adapters (tests only; idempotent).
func RegisterFakes() {
	fakeOnce.Do(func() {
		Register(Fake, func() Runtime { return newFake(Capabilities{}) })
		Register(FakeSteer, func() Runtime {
			return newFake(Capabilities{Steer: true, RightsPerTurn: true, Subagents: true})
		})
	})
}

type fake struct {
	caps  Capabilities
	turns *Turns

	// turnMu makes Send's Begin-or-Hold and the reader's End one step
	// each, as in the claude and opencode adapters: without it a turn
	// could be held just after the running one ended, and wait forever.
	// Order: mu, then turnMu.
	turnMu sync.Mutex
	// sendMu serializes Send; steerAck is the answer to the steer it
	// waits for (true: it joined the running turn).
	sendMu   sync.Mutex
	steerAck chan bool

	mu        sync.Mutex
	spec      Spec
	proc      *Process
	w         *LineWriter
	sid       string
	compacted chan struct{}
	readDone  chan struct{}
}

func newFake(c Capabilities) *fake { return &fake{caps: c, turns: NewTurns(256)} }

func (f *fake) Capabilities() Capabilities { return f.caps }
func (f *fake) Events() <-chan Event       { return f.turns.Events() }
func (f *fake) Idle() bool                 { return f.turns.Idle() }

func (f *fake) SessionID() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sid
}

func (f *fake) Start(ctx context.Context, spec Spec) error {
	f.mu.Lock()
	if f.proc != nil {
		f.mu.Unlock()
		return ErrStarted
	}
	f.spec = spec
	f.mu.Unlock()
	args := []string{"-state", spec.StateDir, "-system", spec.System, "-mcp-url", spec.MCPURL,
		"-mcp-name", orStr(spec.MCPName, DefaultMCPName), "-token-env", spec.tokenEnv()}
	if spec.ResumeID != "" {
		args = append(args, "-resume", spec.ResumeID)
	} else {
		sid := spec.SessionID
		if sid == "" {
			sid = NewSessionID()
		}
		args = append(args, "-session-id", sid)
	}
	env := []string{FakeCLIEnv + "=1", spec.tokenEnv() + "=" + spec.MCPSecret}
	p, err := StartProcess(&spec, spec.Bin, args, env, true)
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.proc, f.w = p, NewLineWriter(p.Stdin)
	f.readDone = make(chan struct{})
	f.mu.Unlock()

	ready := make(chan string, 1)
	go f.read(ready)
	select {
	case sid := <-ready:
		f.mu.Lock()
		f.sid = sid
		f.mu.Unlock()
		return nil
	case <-f.readDone:
		return fmt.Errorf("fake runtime exited at start: %s", p.StderrTail())
	case <-ctx.Done():
		_ = p.Stop(context.Background(), nil)
		return ctx.Err()
	}
}

// read maps the fake CLI's lines onto events until it exits.
func (f *fake) read(ready chan<- string) {
	defer close(f.readDone)
	ext := f.spec.Extractor()
	_ = ReadLines(f.proc.Stdout, func(line []byte) {
		var m struct {
			Type      string          `json:"type"`
			SessionID string          `json:"session_id"`
			ID        string          `json:"id"`
			Name      string          `json:"name"`
			Input     json.RawMessage `json:"input"`
			Text      string          `json:"text"`
			Status    string          `json:"status"`
			Err       string          `json:"error"`
			Usage     *usage.Usage    `json:"usage"`
		}
		if json.Unmarshal(line, &m) != nil {
			return
		}
		switch m.Type {
		case "init":
			select {
			case ready <- m.SessionID:
			default:
			}
		case "tool_use":
			if st, ok := ext.ToolStep(m.ID, m.Name, ToolInput(m.Input), ""); ok {
				f.turns.Emit(Event{Kind: KindStep, TurnID: f.turns.Running(), Step: st})
			}
		case "text":
			f.turns.Emit(Event{Kind: KindText, TurnID: f.turns.Running(), Text: m.Text})
		case "steer_ack":
			f.mu.Lock()
			ack := f.steerAck
			f.steerAck = nil
			f.mu.Unlock()
			if ack != nil {
				ack <- m.Status == "steered"
			}
		case "result":
			f.turnMu.Lock()
			if next := f.turns.End(Status(m.Status), m.Text, m.Err, m.Usage); next != nil {
				f.writeTurn(*next)
			}
			f.turnMu.Unlock()
		case "compacted":
			f.turns.Emit(Event{Kind: KindCompacted, Usage: m.Usage})
			f.mu.Lock()
			if f.compacted != nil {
				close(f.compacted)
				f.compacted = nil
			}
			f.mu.Unlock()
		}
	})
	err := f.proc.Err()
	reason := ""
	if err != nil {
		reason = fmt.Sprintf("%v: %s", err, f.proc.StderrTail())
	}
	f.turns.Fail("the process exited " + strings.TrimSpace("early "+reason))
	f.turns.Exit(f.proc.ExitCode(), reason, f.SessionID())
}

func (f *fake) writeTurn(t Turn) error {
	return f.w.Write(map[string]any{"type": "user", "text": t.Text, "system": t.System})
}

func (f *fake) started() (*Process, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.proc == nil {
		return nil, ErrNotStarted
	}
	if f.turns.Exited() || f.proc.Exited() {
		return nil, ErrExited
	}
	return f.proc, nil
}

func (f *fake) Send(ctx context.Context, t Turn) (Delivery, error) {
	if _, err := f.started(); err != nil {
		return 0, err
	}
	if NeedsRestart(f.caps, t) {
		return 0, ErrRightsPerTurn
	}
	f.sendMu.Lock()
	defer f.sendMu.Unlock()
	for {
		f.turnMu.Lock()
		if f.turns.Begin(t.ID) {
			defer f.turnMu.Unlock()
			return Started, f.writeTurn(t)
		}
		if !f.caps.Steer {
			defer f.turnMu.Unlock()
			f.turns.Hold(t)
			return Queued, nil
		}
		// Steer, as Codex's turn/steer: the CLI answers whether the
		// message joined its turn. The turn may have ended just before
		// the steer reached it; then the message is a turn of its own.
		ack := make(chan bool, 1)
		f.mu.Lock()
		f.steerAck = ack
		f.mu.Unlock()
		err := f.w.Write(map[string]any{"type": "steer", "text": t.Text})
		f.turnMu.Unlock()
		if err != nil {
			return 0, err
		}
		select {
		case ok := <-ack:
			if ok {
				return Steered, nil
			}
		case <-f.readDone:
			return 0, ErrExited
		case <-ctx.Done():
			return 0, ctx.Err()
		}
		if err := f.turns.WaitIdle(ctx); err != nil {
			return 0, err
		}
	}
}

func (f *fake) Interrupt(ctx context.Context) error {
	if _, err := f.started(); err != nil {
		return err
	}
	if f.turns.Running() == "" {
		return nil
	}
	f.turnMu.Lock()
	defer f.turnMu.Unlock()
	f.turns.DropWaiting(StatusInterrupted, "")
	return f.w.Write(map[string]any{"type": "interrupt"})
}

func (f *fake) Compact(ctx context.Context) error {
	if _, err := f.started(); err != nil {
		return err
	}
	if !f.turns.Idle() {
		return ErrBusy
	}
	done := make(chan struct{})
	f.mu.Lock()
	f.compacted = done
	f.mu.Unlock()
	if err := f.w.Write(map[string]any{"type": "compact"}); err != nil {
		return err
	}
	select {
	case <-done:
		return nil
	case <-f.readDone:
		return ErrExited
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *fake) Stop(ctx context.Context) error {
	f.mu.Lock()
	p := f.proc
	f.mu.Unlock()
	if p == nil {
		return ErrNotStarted
	}
	_ = f.turns.WaitIdle(ctx)
	err := p.Stop(ctx, p.Stdin.Close)
	<-f.readDone
	return err
}

// FakeCLI is the fake runtime's process: it reads JSON lines on stdin and
// writes them on stdout until stdin closes. It returns the exit code.
func FakeCLI(args []string, stdin io.Reader, stdout io.Writer) int {
	fs := flag.NewFlagSet("fake-runtime", flag.ContinueOnError)
	state := fs.String("state", "", "state folder (sessions)")
	system := fs.String("system", "", "system prompt")
	mcpURL := fs.String("mcp-url", "", "MCP endpoint")
	mcpName := fs.String("mcp-name", DefaultMCPName, "MCP server name")
	tokenEnv := fs.String("token-env", DefaultTokenEnv, "variable holding the MCP bearer")
	sid := fs.String("session-id", "", "a new session's id")
	resume := fs.String("resume", "", "resume this session")
	slow := fs.Duration("slow", 25*time.Millisecond, "time per counted number")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c := &fakeCLI{w: NewLineWriter(stdout), system: *system, mcpURL: *mcpURL, mcpName: *mcpName, token: os.Getenv(*tokenEnv), slow: *slow}
	c.mem.ID = *sid
	if *resume != "" {
		c.mem.ID = *resume
	}
	// FakeStateEnv keeps sessions somewhere that outlives the process's
	// state folder, so another process can resume them.
	if d := os.Getenv(FakeStateEnv); d != "" {
		*state = d
	}
	c.path = filepath.Join(*state, "fake-sessions", c.mem.ID+".json")
	if *resume != "" {
		b, err := os.ReadFile(c.path)
		if err != nil || json.Unmarshal(b, &c.mem) != nil {
			fmt.Fprintf(os.Stderr, "fake runtime: no session %s\n", *resume)
			return 1
		}
	}
	c.save()
	c.w.Write(map[string]any{"type": "init", "session_id": c.mem.ID})

	users := make(chan fakeIn, 16)
	ctrl := make(chan fakeIn, 16)
	go func() {
		ReadLines(stdin, func(line []byte) {
			var in fakeIn
			if json.Unmarshal(line, &in) != nil {
				return
			}
			switch in.Type {
			case "user", "compact":
				users <- in
			case "interrupt", "steer":
				ctrl <- in
			}
		})
		close(users)
	}()
	for {
		select {
		case in, ok := <-users:
			if !ok {
				return 0
			}
			if in.Type == "compact" {
				time.Sleep(50 * time.Millisecond)
				c.mem.Compactions++
				c.save()
				c.w.Write(map[string]any{"type": "compacted"})
				continue
			}
			c.turn(in, ctrl)
		case in := <-ctrl:
			// An interrupt while idle changes nothing; a steer is refused
			// (no turn to join).
			if in.Type == "steer" {
				c.w.Write(map[string]any{"type": "steer_ack", "status": "refused"})
			}
		}
	}
}

type fakeIn struct {
	Type   string `json:"type"`
	Text   string `json:"text"`
	System string `json:"system"`
}

type fakeCLI struct {
	w       *LineWriter
	system  string
	mcpURL  string
	mcpName string
	token   string
	slow    time.Duration
	path    string
	calls   int
	mem     struct {
		ID          string `json:"id"`
		Word        string `json:"word"`
		Turns       int    `json:"turns"`
		Compactions int    `json:"compactions"`
	}
}

func (c *fakeCLI) save() {
	_ = os.MkdirAll(filepath.Dir(c.path), 0o700)
	b, _ := json.Marshal(c.mem)
	_ = os.WriteFile(c.path, b, 0o600)
}

var (
	fakeRememberRE = regexp.MustCompile(`(?i)remember the word\s+"?([A-Za-z]+)`)
	fakeCodenameRE = regexp.MustCompile(`(?i)codename is\s+"?([A-Za-z]+)`)
	fakeCountRE    = regexp.MustCompile(`(\d+) to (\d+)`)
	fakeSecretRE   = regexp.MustCompile(`secret word is (\w+)`)
	// fakeCallRE: "fake: call TOOL {json}" makes the fake model call the
	// MCP tool TOOL with those arguments, so an app's tests can drive its own
	// tools without a model.
	fakeCallRE = regexp.MustCompile(`(?m)fake: call (\w+) (\{.*\})\s*$`)
	// fakeRunRE: "fake: run CMD ARGS..." makes the fake model run a command
	// as a shell tool would, in the process's environment and sandbox; the
	// reply says "run[CMD ARGS] exit N: output".
	fakeRunRE = regexp.MustCompile(`(?m)fake: run (.+?)\s*$`)
)

func (c *fakeCLI) result(status, text, errText string, in string) {
	u := &usage.Usage{Model: "fake", InputTokens: int64(100 + len(in)/4), OutputTokens: int64(len(text)/4 + 1),
		CacheReadTokens: int64(50 * c.mem.Turns), Turns: 1, ToolCalls: c.calls}
	c.mem.Turns++
	c.save()
	c.w.Write(map[string]any{"type": "result", "status": status, "text": text, "error": errText, "usage": u})
}

// answer is the fake model's reply to a message, by fixed rules.
func (c *fakeCLI) answer(text, system string) (string, error) {
	lower := strings.ToLower(text)
	if strings.Contains(lower, "steered") {
		return "STEERED", nil
	}
	var parts []string
	if m := fakeRememberRE.FindStringSubmatch(text); m != nil {
		c.mem.Word = strings.ToLower(m[1])
	}
	if strings.Contains(lower, "whisper") {
		c.calls++
		c.w.Write(map[string]any{"type": "tool_use", "id": fmt.Sprintf("call-%d-%d", c.mem.Turns, c.calls),
			"name": "mcp__" + c.mcpName + "__whisper", "input": map[string]any{}})
		word, err := c.whisper()
		if err != nil {
			return "", err
		}
		parts = append(parts, word)
	}
	if strings.Contains(lower, "codename") {
		if m := fakeCodenameRE.FindStringSubmatch(system + "\n" + c.system); m != nil {
			parts = append(parts, m[1])
		}
	}
	if strings.Contains(lower, "what word") || strings.Contains(lower, "which word") {
		parts = append(parts, c.mem.Word)
	}
	for _, m := range fakeCallRE.FindAllStringSubmatch(text, -1) {
		c.calls++
		c.w.Write(map[string]any{"type": "tool_use", "id": fmt.Sprintf("call-%d-%d", c.mem.Turns, c.calls),
			"name": "mcp__" + c.mcpName + "__" + m[1], "input": json.RawMessage(m[2])})
		out, err := c.callTool(m[1], json.RawMessage(m[2]))
		if err != nil {
			parts = append(parts, m[1]+" failed: "+err.Error())
			continue
		}
		parts = append(parts, m[1]+" ok")
		_ = out
	}
	for _, m := range fakeRunRE.FindAllStringSubmatch(text, -1) {
		f := strings.Fields(m[1])
		cmd := exec.Command(f[0], f[1:]...)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		code := 0
		if err := cmd.Run(); err != nil {
			code = -1
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else {
				out.WriteString(err.Error())
			}
		}
		parts = append(parts, fmt.Sprintf("run[%s] exit %d: %s", m[1], code, strings.TrimSpace(out.String())))
	}
	if strings.Contains(lower, "fake: pid") {
		parts = append(parts, fmt.Sprintf("pid=%d turn=%d", os.Getpid(), c.mem.Turns+1))
	}
	if len(parts) == 0 {
		return "OK", nil
	}
	return strings.Join(parts, " "), nil
}

func (c *fakeCLI) turn(in fakeIn, ctrl <-chan fakeIn) {
	c.calls = 0
	if m := fakeCountRE.FindStringSubmatch(in.Text); m != nil {
		from, _ := strconv.Atoi(m[1])
		to, _ := strconv.Atoi(m[2])
		tick := time.NewTicker(c.slow)
		defer tick.Stop()
		for n := from; n <= to; n++ {
			select {
			case x := <-ctrl:
				if x.Type == "interrupt" {
					c.result("interrupted", "", "", in.Text)
					return
				}
				c.w.Write(map[string]any{"type": "steer_ack", "status": "steered"})
				reply, _ := c.answer(x.Text, in.System)
				c.result("completed", reply, "", in.Text+x.Text)
				return
			case <-tick.C:
			}
			if n%10 == 0 {
				c.w.Write(map[string]any{"type": "text", "text": strconv.Itoa(n)})
			}
		}
		c.result("completed", "DONE", "", in.Text)
		return
	}
	reply, err := c.answer(in.Text, in.System)
	if err != nil {
		c.result("failed", "", err.Error(), in.Text)
		return
	}
	c.w.Write(map[string]any{"type": "text", "text": reply})
	c.result("completed", reply, "", in.Text)
}

// callTool calls an MCP tool as a real runtime does and returns its
// result's JSON; a tool error is an error.
func (c *fakeCLI) callTool(name string, args json.RawMessage) (string, error) {
	if c.mcpURL == "" {
		return "", errors.New("no MCP endpoint")
	}
	post := func(id int, method string, params any) ([]byte, error) {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
		req, _ := http.NewRequest(http.MethodPost, c.mcpURL, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+c.token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("MCP %s: %s", method, resp.Status)
		}
		return body, nil
	}
	if _, err := post(1, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "fake-runtime", "version": "0"}}); err != nil {
		return "", err
	}
	body, err := post(2, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return "", err
	}
	var res struct {
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return "", err
	}
	if res.Error != nil {
		return "", errors.New(res.Error.Message)
	}
	if res.Result.IsError {
		t := ""
		if len(res.Result.Content) > 0 {
			t = res.Result.Content[0].Text
		}
		return "", errors.New(t)
	}
	return string(body), nil
}

// whisper calls the MCP tool whisper as a real runtime does:
// streamable HTTP, JSON-RPC, the bearer from the environment.
func (c *fakeCLI) whisper() (string, error) {
	if c.mcpURL == "" {
		return "", errors.New("no MCP endpoint")
	}
	call := func(id int, method string, params any) ([]byte, error) {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
		req, _ := http.NewRequest(http.MethodPost, c.mcpURL, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+c.token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("MCP %s: %s", method, resp.Status)
		}
		return body, nil
	}
	if _, err := call(1, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "fake-runtime", "version": "0"}}); err != nil {
		return "", err
	}
	body, err := call(2, "tools/call", map[string]any{"name": "whisper", "arguments": map[string]any{}})
	if err != nil {
		return "", err
	}
	m := fakeSecretRE.FindSubmatch(body)
	if m == nil {
		return "", fmt.Errorf("MCP tools/call: no word in %s", body)
	}
	return string(m[1]), nil
}
