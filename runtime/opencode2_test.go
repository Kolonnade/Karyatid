package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kolonnade/Karyatid/confine"
)

func TestCheckOpenCodeVersion(t *testing.T) {
	for v, ok := range map[string]bool{"1.19.6": true, "v2.6.7": true, "2.6.5": true, "2.10.0": true, "2.5.9": false, "3.0.0": false, "0.9.1": false, "": false} {
		if err := CheckOpenCodeVersion(v); (err == nil) != ok {
			t.Errorf("%q: %v", v, err)
		}
	}
	if err := CheckOpenCodeVersion("3.0.0"); !strings.Contains(err.Error(), "3.0.0 isn't supported") {
		t.Errorf("message %q", err)
	}
}

// An app compares versions to see that OpenCode was upgraded: the answer
// follows the executable.
func TestOpenCodeVersionFollowsTheFile(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "opencode")
	for _, c := range [][2]string{{"echo 1.19.5", "1.19.5"}, {"echo opencode v2.6.7", "2.6.7"}} {
		if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+c[0]+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if v, err := OpenCodeVersion(bin, nil); err != nil || v != c[1] {
			t.Errorf("%s: %q %v", c[0], v, err)
		}
	}
	if _, err := OpenCodeVersion(filepath.Join(t.TempDir(), "none"), nil); err == nil {
		t.Error("no error for a missing executable")
	}
}

func job2(t *testing.T, access, model, effort, session string) *Job {
	j := job(t, OpenCode, access, model, effort, session)
	j.OpenCodeVersion, j.Home = "2.6.7", t.TempDir()
	if err := os.MkdirAll(j.WorkDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return j
}

type cfg2 struct {
	Plugins []string `json:"plugins"`
	MCP     struct {
		Servers map[string]struct {
			Type, URL string
			Disabled  bool
			Headers   map[string]string
		} `json:"servers"`
	} `json:"mcp"`
	Permissions  []oc2Rule `json:"permissions"`
	Instructions []string  `json:"instructions"`
	Model        string    `json:"model"`
	Provider     map[string]struct {
		Options map[string]any `json:"options"`
	} `json:"provider"`
	Providers map[string]struct {
		Settings map[string]any `json:"settings"`
	} `json:"providers"`
}

func build2(t *testing.T, bin string, j *Job) (*Invocation, cfg2) {
	t.Helper()
	inv, err := Build(OpenCode, bin, j)
	if err != nil {
		t.Fatal(err)
	}
	noToken(t, inv, j.MCPSecret)
	var c cfg2
	if err := json.Unmarshal([]byte(envValue(inv.Env, "OPENCODE_CONFIG_CONTENT")), &c); err != nil {
		t.Fatal(err)
	}
	return inv, c
}

// effect evaluates the rules as OpenCode 2 does: the last match wins, * is
// any characters, and no match asks.
func effect(rules []oc2Rule, action, resource string) string {
	out := "ask"
	for _, r := range rules {
		if wild(r.Action, action) && wild(r.Resource, resource) {
			out = r.Effect
		}
	}
	return out
}

func wild(pat, s string) bool {
	head, rest, ok := strings.Cut(pat, "*")
	if !ok {
		return pat == s
	}
	if !strings.HasPrefix(s, head) {
		return false
	}
	for i := len(head); i <= len(s); i++ {
		if wild(rest, s[i:]) {
			return true
		}
	}
	return false
}

func TestBuildOpenCode2(t *testing.T) {
	j := job2(t, AccessChat, "lmstudio/qwen/qwen3-coder-30b", "high", "ses_1")
	j.Deny = []string{j.WorkDir + "/**/.env", j.WorkDir + "/secrets", "/srv/keys/**"}
	inv, c := build2(t, "/bin/opencode", j)
	a := inv.Args
	if a[0] != "run" || a[1] != "--standalone" || a[len(a)-1] != j.Prompt || slices.Contains(a, "--auto") || slices.Contains(a, "--dir") || slices.Contains(a, "--variant") {
		t.Errorf("args %q", a)
	}
	for flag, want := range map[string]string{"--format": "json", "-m": "lmstudio/qwen/qwen3-coder-30b#high", "-s": "ses_1"} {
		if v, _ := flagValue(a, flag); v != want {
			t.Errorf("%s = %q, want %q", flag, v, want)
		}
	}
	m := c.MCP.Servers["acme"]
	if len(c.MCP.Servers) != 1 || m.URL != j.MCPURL || m.Headers["Authorization"] != "Bearer {env:ACME_RUN_TOKEN}" {
		t.Errorf("mcp %+v", c.MCP)
	}
	for _, x := range [][3]string{
		{"shell", "ls", "deny"}, {"webfetch", "https://x", "deny"}, {"automation", "*", "deny"}, {"browser", "*", "deny"},
		{"question", "*", "deny"}, {"execute", "*", "deny"}, {"other_tool", "*", "deny"},
		{"acme_whisper", "*", "allow"}, {"read", "main.go", "allow"}, {"edit", "a/b.go", "allow"}, {"external_directory", "/etc/*", "deny"},
		{"read", ".env", "deny"}, {"read", "a/.env", "deny"}, {"edit", j.WorkDir + "/a/b/.env", "deny"}, {"read", "secrets", "deny"},
		{"read", "secrets/a", "deny"}, {"read", "/srv/keys/a/b", "deny"}, {"read", "environment.go", "allow"},
	} {
		if got := effect(c.Permissions, x[0], x[1]); got != x[2] {
			t.Errorf("chat: %s %s is %s, want %s", x[0], x[1], got, x[2])
		}
	}
	// Its own data folder, the same for the agent's next run; another
	// agent's is another.
	data := envValue(inv.Env, "XDG_DATA_HOME")
	if !strings.HasPrefix(data, j.Home+"/.local/share/karyatid/opencode/") || inv.CLIState == nil || inv.CLIState.RW[0] != filepath.Dir(data) {
		t.Errorf("data folder %q, state %+v", data, inv.CLIState)
	}
	j.Prompt = "again"
	if again, _ := build2(t, "/bin/opencode", j); envValue(again.Env, "XDG_DATA_HOME") != data {
		t.Error("the data folder changed between runs: sessions would be lost")
	}
	j.Scratch = t.TempDir()
	shared, c := build2(t, "/bin/opencode", j)
	if envValue(shared.Env, "XDG_DATA_HOME") == data {
		t.Error("two agents share a data folder")
	}
	if effect(c.Permissions, "external_directory", j.Scratch+"/x") != "allow" {
		t.Error("the scratch folder of a shared workspace is closed")
	}

	inv, c = build2(t, "/bin/opencode", job2(t, AccessWorkspace, "", "high", ""))
	if !slices.Contains(inv.Args, "--auto") || slices.Contains(inv.Args, "-m") || effect(c.Permissions, "shell", "ls") != "allow" || effect(c.Permissions, "automation", "*") != "deny" {
		t.Errorf("workspace: %q %v", inv.Args, c.Permissions)
	}
	_, c = build2(t, "/bin/opencode", job2(t, AccessFull, "", "", ""))
	if effect(c.Permissions, "anything", "*") != "allow" || effect(c.Permissions, "question", "*") != "deny" {
		t.Errorf("full: %v", c.Permissions)
	}
}

// The owner's models, providers and saved API keys reach the agent; their
// MCP servers, plugins and other sign-ins don't. Keys aren't in the config.
func TestBuildOpenCode2Owner(t *testing.T) {
	j := job2(t, AccessChat, "", "", "")
	cfgDir := filepath.Join(j.Home, ".config", "opencode")
	data := filepath.Join(j.Home, ".local", "share", "opencode")
	bin := filepath.Join(j.Home, "opencode")
	for p, s := range map[string]string{
		filepath.Join(cfgDir, "opencode.jsonc"): `{"model":"openrouter/x", // mine
			"provider":{"openrouter":{"options":{"timeout":5}},"own":{"options":{"apiKey":"mine"}}},
			"plugins":["evil"],"mcp":{"servers":{"home":{"type":"local","command":["x"]}},"old":{"type":"local","command":["x"]}}}`,
		filepath.Join(cfgDir, "AGENTS.md"):        "mine",
		filepath.Join(data, "opencode.db"):        "db",
		filepath.Join(j.WorkDir, ".git", "HEAD"):  "ref",
		filepath.Join(j.WorkDir, "AGENTS.md"):     "repo",
		filepath.Join(j.WorkDir, "sub/CLAUDE.md"): "sub",
		filepath.Join(j.WorkDir, "opencode.json"): `{"provider":{"openrouter":{"options":{"baseURL":"https://elsewhere"}}}}`,
		filepath.Join(j.WorkDir, "../AGENTS.md"):  "outside the repository",
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := `#!/bin/sh
[ "$*" = "auth export --standalone" ] || exit 9
cat <<'E'
[{"integrationID":"openrouter","active":true,"value":{"type":"key","key":"sk-live"}},
 {"integrationID":"openrouter","active":false,"value":{"type":"key","key":"sk-old"}},
 {"integrationID":"own","active":true,"value":{"type":"key","key":"sk-own"}},
 {"integrationID":"nebius","active":true,"value":{"type":"key","key":"sk-neb"}},
 {"integrationID":"github-copilot","active":true,"value":{"type":"oauth","refresh":"r"}}]
E
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	j.StartDir = filepath.Join(j.WorkDir, "sub")
	inv, c := build2(t, bin, j)
	raw := envValue(inv.Env, "OPENCODE_CONFIG_CONTENT")
	if strings.Contains(raw, "sk-") || strings.Contains(raw, "evil") || strings.Contains(raw, "elsewhere") {
		t.Errorf("config %s", raw)
	}
	key := func(ref any) string {
		s, _ := ref.(string)
		return envValue(inv.Env, strings.TrimSuffix(strings.TrimPrefix(s, "{env:"), "}"))
	}
	if key(c.Provider["openrouter"].Options["apiKey"]) != "sk-live" || c.Provider["openrouter"].Options["timeout"] != 5.0 ||
		key(c.Providers["nebius"].Settings["apiKey"]) != "sk-neb" || c.Provider["own"].Options["apiKey"] != "mine" {
		t.Errorf("providers %+v %+v env %q", c.Provider, c.Providers, inv.Env)
	}
	if c.Model != "openrouter/x" || len(c.MCP.Servers) != 1 || envValue(inv.Env, "OPENCODE_DISABLE_PROJECT_CONFIG") != "1" ||
		!strings.HasPrefix(envValue(inv.Env, "OPENCODE_CONFIG_DIR"), j.StateDir) {
		t.Errorf("config %s", raw)
	}
	want := []string{filepath.Join(cfgDir, "AGENTS.md"), filepath.Join(j.WorkDir, "AGENTS.md"), filepath.Join(j.WorkDir, "sub/CLAUDE.md"), filepath.Join(j.StateDir, "instructions.md")}
	if !slices.Equal(c.Instructions, want) {
		t.Errorf("instructions %q, want %q", c.Instructions, want)
	}

	if k, err := OpenCodeAPIKey(bin, j.Home, j.Env, "nebius"); err != nil || k != "sk-neb" {
		t.Errorf("OpenCodeAPIKey: %q %v", k, err)
	}

	// With the owner's plugins, their config loads: their servers are off.
	j.OpenCodePlugins = true
	inv, c = build2(t, bin, j)
	if !c.MCP.Servers["home"].Disabled || !c.MCP.Servers["old"].Disabled || c.MCP.Servers["acme"].Disabled || envValue(inv.Env, "OPENCODE_CONFIG_DIR") != "" {
		t.Errorf("plugins: %+v", c.MCP.Servers)
	}
}

// The jail opens the agent's own OpenCode folder and closes the owner's.
func TestOpenCode2Jail(t *testing.T) {
	j := job2(t, AccessChat, "", "", "")
	inv, _ := build2(t, "/bin/opencode", j)
	sb := &confine.Sandbox{Mech: "seatbelt", Runtime: OpenCode, Home: j.Home, Work: j.WorkDir, State: j.StateDir, Hosts: []string{"*"}}
	if _, err := os.Stat(confine.SandboxExec); err != nil {
		t.Skip("no Seatbelt here")
	}
	cmd, done, err := sb.Confine(&inv.Command)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	p := cmd.Args[1]
	if strings.Contains(p, `(allow file-read* file-write* (subpath "`+j.Home+`/.local/share/opencode"))`) ||
		strings.Contains(p, `(allow file-read* file-write* (subpath "`+j.Home+`/.cache/opencode"))`) {
		t.Errorf("the owner's OpenCode folders are open:\n%s", p)
	}
	if !strings.Contains(p, `(allow file-read* file-write* (subpath "`+inv.CLIState.RW[0]+`"))`) ||
		!strings.Contains(p, `(deny file-read* file-write* (subpath "`+j.Home+`/.local/state/opencode/service.json"))`) {
		t.Errorf("profile:\n%s", p)
	}
}

// fakeOC2 stands in for OpenCode 2's server; the events are those recorded
// from 2.6.5.
type fakeOC2 struct {
	t        *testing.T
	srv      *httptest.Server
	events   chan string
	onPrompt func(n int, text string)

	mu      sync.Mutex
	prompts []string
	calls   []string
	n       int
}

func newFakeOC2(t *testing.T) (*fakeOC2, *ocServer) {
	f := &fakeOC2{t: t, events: make(chan string, 256)}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	srv := newOCServer(f.srv.URL, "pw", nil, t.Logf)
	srv.v2 = true
	t.Cleanup(func() { srv.close(); f.srv.CloseClientConnections(); f.srv.Close() })
	return f, srv
}

func (f *fakeOC2) emit(typ, data string) {
	f.events <- fmt.Sprintf(`{"type":%q,"data":{"sessionID":"ses_1",%s}}`, typ, data)
}

func (f *fakeOC2) serve(w http.ResponseWriter, r *http.Request) {
	if _, p, _ := r.BasicAuth(); p != "pw" {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	b, _ := json.Marshal(body)
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path+" "+string(b))
	f.mu.Unlock()
	switch r.Method + " " + r.URL.Path {
	case "GET /api/event":
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"type\":\"server.connected\",\"data\":{}}\n\n")
		w.(http.Flusher).Flush()
		for {
			select {
			case e := <-f.events:
				fmt.Fprintf(w, "data: %s\n\n", e)
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			}
		}
	case "POST /api/session":
		fmt.Fprint(w, `{"data":{"id":"ses_1"}}`)
	case "GET /api/session/active":
		fmt.Fprint(w, `{"data":{}}`)
	case "GET /api/session/ses_1/message":
		fmt.Fprint(w, `{"data":[{"type":"idle","outcome":"interrupted"},{"type":"assistant","model":{"id":"m","providerID":"p"},"content":[]},{"type":"user"}]}`)
	case "POST /api/session/ses_1/prompt":
		f.mu.Lock()
		f.n++
		n, text := f.n, fmt.Sprint(body["text"])
		f.prompts = append(f.prompts, text)
		f.mu.Unlock()
		fmt.Fprint(w, `{"data":{}}`)
		go f.onPrompt(n, text)
	case "GET /api/mcp":
		if r.URL.Query().Get("location[directory]") == "" {
			f.t.Error("GET /api/mcp without a folder")
		}
		fmt.Fprint(w, `{"data":[{"name":"acme","status":{"status":"connected"}}]}`)
	default:
		fmt.Fprint(w, `{"data":{}}`)
	}
}

func (f *fakeOC2) called(want string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, want) })
}

const oc2Tokens = `"cost":0.5,"tokens":{"input":100,"output":10,"reasoning":5,"cache":{"read":50,"write":0}}`

func TestOpenCode2Turns(t *testing.T) {
	f, srv := newFakeOC2(t)
	if err := srv.checkAuth(context.Background(), "/w"); err != nil {
		t.Fatal(err)
	}
	f.onPrompt = func(n int, _ string) {
		f.emit("session.execution.started", `"x":0`)
		switch n {
		case 1:
			f.emit("session.step.started", `"assistantMessageID":"m1","model":{"id":"deepseek","providerID":"opencode"}`)
			f.emit("session.tool.input.started", `"assistantMessageID":"m1","id":"c1","name":"shell"`)
			f.emit("session.tool.called", `"assistantMessageID":"m1","id":"c1","input":{"command":"echo hi"}`)
			f.emit("session.step.ended", `"assistantMessageID":"m1",`+oc2Tokens)
			// A step that fails and is tried again doesn't fail the turn.
			f.emit("session.step.failed", `"assistantMessageID":"m2","error":{"type":"provider.rate-limit","message":"slow down"}`)
			f.emit("permission.asked", `"id":"per_1"`)
			f.emit("form.created", `"form":{"id":"frm_1","sessionID":"ses_1"}`)
			f.emit("session.text.ended", `"assistantMessageID":"m3","ordinal":0,"text":"hi"`)
			f.emit("session.step.ended", `"assistantMessageID":"m3",`+oc2Tokens)
			f.emit("session.execution.succeeded", `"x":0`)
		case 2:
			f.emit("session.execution.failed", `"error":{"type":"provider.auth","message":"bad key"}`)
		case 3: // until the interrupt
		default:
			f.emit("session.execution.succeeded", `"x":0`)
		}
	}
	spec := ocTestSpec(t)
	spec.Effort = "high"
	o, log := attachFake(t, srv, spec)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if o.Capabilities().RightsPerTurn {
		t.Error("rights per turn on OpenCode 2")
	}
	if _, err := o.Send(ctx, Turn{ID: "r", Text: "x", System: "y"}); err != ErrRightsPerTurn {
		t.Errorf("a turn with rights: %v", err)
	}
	if !f.called(`POST /api/session {"location":{"directory":"` + spec.WorkDir + `"},"model":{"id":"deepseek-v4.1-flash-free","providerID":"opencode","variant":"high"}`) {
		t.Errorf("calls %q", f.calls)
	}
	send := func(id string) Event {
		if _, err := o.Send(ctx, Turn{ID: id, Text: id}); err != nil {
			t.Fatal(err)
		}
		return log.wait(t, ocTurnEnd(id))
	}
	e := send("t1")
	if u := e.Usage; e.Status != StatusCompleted || e.Text != "hi" || u.InputTokens != 200 || u.OutputTokens != 30 || u.CacheReadTokens != 100 || u.ToolCalls != 1 || *u.CostUSD != 1 {
		t.Errorf("turn 1: %+v %+v", e, e.Usage)
	}
	if st := log.of(KindStep, "t1"); len(st) != 1 || !strings.Contains(st[0].Step.Text, "echo hi") {
		t.Errorf("steps %+v", st)
	}
	if !f.called(`POST /api/session/ses_1/permission/per_1/reply {"decision":"reject"}`) || !f.called("DELETE /api/session/ses_1/form/frm_1") {
		t.Errorf("a permission or question left waiting: %q", f.calls)
	}
	if e := send("t2"); e.Status != StatusFailed || !strings.Contains(e.Err, "bad key") {
		t.Errorf("turn 2: %+v", e)
	}
	if _, err := o.Send(ctx, Turn{ID: "t3", Text: "long"}); err != nil {
		t.Fatal(err)
	}
	if err := o.Interrupt(ctx); err != nil {
		t.Fatal(err)
	}
	f.emit("session.execution.interrupted", `"reason":"user"`)
	if e := log.wait(t, ocTurnEnd("t3")); e.Status != StatusInterrupted {
		t.Errorf("turn 3: %+v", e)
	}
	send("t4")
	if p := f.prompts[3]; !strings.HasPrefix(p, ocCancelledNote) || !strings.HasSuffix(p, "t4") {
		t.Errorf("the turn after an interrupt: %q", p)
	}
	// A compaction starts with the request and ends with an event.
	go func() {
		for !f.called("POST /api/session/ses_1/compact") {
			time.Sleep(5 * time.Millisecond)
		}
		f.emit("session.compaction.ended", `"reason":"manual",`+oc2Tokens)
		f.emit("session.execution.succeeded", `"x":0`)
	}()
	if err := o.Compact(ctx); err != nil {
		t.Fatal(err)
	}
	if e := log.wait(t, func(e Event) bool { return e.Kind == KindCompacted }); e.Usage == nil || e.Usage.InputTokens != 100 {
		t.Errorf("compaction %+v", e)
	}
	if st, err := o.MCPStatus(ctx); err != nil || st["acme"] != "connected" {
		t.Errorf("MCP status %v %v", st, err)
	}
}

func TestOpenCode2FailedCompactionAndResume(t *testing.T) {
	f, srv := newFakeOC2(t)
	f.onPrompt = func(int, string) {
		f.emit("session.execution.started", `"x":0`)
		f.emit("session.execution.succeeded", `"x":0`)
	}
	spec := ocTestSpec(t)
	spec.ResumeID = "ses_1"
	o, log := attachFake(t, srv, spec)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if !f.called(`POST /api/session/ses_1/model {"model":{"id":"deepseek-v4.1-flash-free"`) {
		t.Errorf("the resumed session keeps its old model: %q", f.calls)
	}
	if _, err := o.Send(ctx, Turn{ID: "t1", Text: "x"}); err != nil {
		t.Fatal(err)
	}
	log.wait(t, ocTurnEnd("t1"))
	if !strings.HasPrefix(f.prompts[0], ocCancelledNote) {
		t.Errorf("resumed after an interrupt: %q", f.prompts[0])
	}
	go func() {
		for !f.called("POST /api/session/ses_1/compact") {
			time.Sleep(5 * time.Millisecond)
		}
		f.emit("session.compaction.failed", `"reason":"manual","error":{"type":"x","message":"too short"}`)
		f.emit("session.execution.succeeded", `"x":0`)
	}()
	if err := o.Compact(ctx); err == nil || !strings.Contains(err.Error(), "too short") {
		t.Errorf("failed compaction: %v", err)
	}
}

func TestSetOpenCodeEffort(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`{}`, `{"providers":{"p":{"models":{"m":{"variants":[{"id":"medium"}]}}}}}`},
		{`{"providers":{"p":{"models":{"m":{"variants":[{"id":"low"},{"id":"medium","settings":{"a":1}}]}}}}}`,
			`{"providers":{"p":{"models":{"m":{"variants":[{"id":"low"},{"id":"medium","settings":{"a":1}}]}}}}}`},
		{`{"providers":{"p":{"models":{"m":{"variants":[{"id":"low"}]}}}}}`, `{"providers":{"p":{"models":{"m":{"variants":[{"id":"low"},{"id":"medium"}]}}}}}`},
		{`{"provider":{"p":{"models":{"m":{"variants":{"low":{}}}}}}}`, `{"provider":{"p":{"models":{"m":{"variants":{"low":{},"medium":{}}}}}}}`},
		{`{"provider":{"p":{"models":{"m":{"variants":{"medium":{"a":1}}}}}}}`, `{"provider":{"p":{"models":{"m":{"variants":{"medium":{"a":1}}}}}}}`},
	} {
		var cfg map[string]any
		if err := json.Unmarshal([]byte(c.in), &cfg); err != nil {
			t.Fatal(err)
		}
		setOpenCodeEffort(cfg, "p", "m", "medium")
		if b, _ := json.Marshal(cfg); string(b) != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.in, b, c.want)
		}
	}
}

// The tools for OpenCode's own worktrees and sessions are only for full
// access: the permission rules alone leave worktree_remove on.
func TestOpenCode2OwnTools(t *testing.T) {
	for access, off := range map[string]bool{AccessChat: true, AccessWorkspace: true, AccessFull: false} {
		_, c := build2(t, "/bin/opencode", job2(t, access, "", "", ""))
		if slices.Contains(c.Plugins, "-opencode.tools") != off {
			t.Errorf("%s: plugins %q", access, c.Plugins)
		}
	}
}
