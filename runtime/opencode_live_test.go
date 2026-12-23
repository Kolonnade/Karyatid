package runtime_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kolonnade/Karyatid/detect"
	"github.com/Kolonnade/Karyatid/runtime"
	"github.com/Kolonnade/Karyatid/runtime/runtimetest"
)

// TestOpenCodeLiveMCP starts the real opencode serve as a host would (the
// sandbox, proxy, scrubbed env) and checks GET /mcp: the app's is the
// only MCP server connected; the owner's own servers are listed only as
// disabled (turned off by name). Runs with KARYATID_RUNTIME_CONFORMANCE=opencode (or all).
func TestOpenCodeLiveMCP(t *testing.T) {
	want := os.Getenv(ConformanceEnv)
	if want != "all" && !strings.Contains(want, runtime.OpenCode) {
		t.Skipf("set %s=opencode to run against the real opencode", ConformanceEnv)
	}
	bin := (&detect.Detector{}).Bin(runtime.OpenCode)
	if bin == "" {
		t.Skip("opencode is not installed")
	}
	stub, err := runtimetest.StartMCPStub(runtime.Secret(16), runtimetest.Whisper)
	if err != nil {
		t.Fatal(err)
	}
	defer stub.Close()
	spec := baseSpec(t, runtime.OpenCode, bin)
	spec.System, spec.MCPURL, spec.MCPSecret = runtimetest.System, stub.URL, stub.Token
	f, _ := runtime.Lookup(runtime.OpenCode)
	rt := f()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := rt.Start(ctx, spec); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer rt.Stop(context.Background())
	m, ok := rt.(interface {
		MCPStatus(context.Context) (map[string]string, error)
	})
	if !ok {
		t.Fatal("the opencode adapter has no MCPStatus")
	}
	// MCP servers connect in the background: wait for the app's.
	var st map[string]string
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if st, err = m.MCPStatus(ctx); err != nil {
			t.Fatalf("GET /mcp: %v", err)
		}
		if st[runtime.DefaultMCPName] == "connected" {
			break
		}
	}
	t.Logf("GET /mcp: %v", st)
	if st[runtime.DefaultMCPName] != "connected" {
		t.Errorf("app is %q, want connected", st[runtime.DefaultMCPName])
	}
	// The owner's servers are turned off by name in our config,
	// so OpenCode lists them as disabled: never started, no tools. Any
	// other status means one loaded.
	for name, s := range st {
		if name != runtime.DefaultMCPName && s != "disabled" {
			t.Errorf("MCP server %q is %s besides the app's: the owner's OpenCode config leaked into ours", name, s)
		}
	}
}

// TestOpenCodeOneShot runs the real `opencode run` as a host would, confined,
// twice in one session. OpenCode 2 hands a run to the owner's background
// service by default, which runs outside the sandbox: a command that writes
// outside the workspace must fail, and the service's password and the owner's
// sessions must not be readable.
func TestOpenCodeOneShot(t *testing.T) {
	want := os.Getenv(ConformanceEnv)
	if want != "all" && !strings.Contains(want, runtime.OpenCode) {
		t.Skipf("set %s=opencode to run against the real opencode", ConformanceEnv)
	}
	bin := (&detect.Detector{}).Bin(runtime.OpenCode)
	if bin == "" {
		t.Skip("opencode is not installed")
	}
	spec := baseSpec(t, runtime.OpenCode, bin)
	if spec.Confine == nil {
		t.Skip("no outer sandbox here")
	}
	stub, err := runtimetest.StartMCPStub(runtime.Secret(16), runtimetest.Whisper)
	if err != nil {
		t.Fatal(err)
	}
	defer stub.Close()
	spec.Access, spec.System, spec.MCPURL, spec.MCPSecret = runtime.AccessWorkspace, runtimetest.System, stub.URL, stub.Token
	run := func(session, prompt string) runtime.Result {
		t.Helper()
		j := spec.Job()
		j.SessionID, j.Prompt = session, prompt
		inv, err := runtime.Build(runtime.OpenCode, bin, j)
		if err != nil {
			t.Fatal(err)
		}
		c, done, err := spec.Confine.Confine(&inv.Command)
		if err != nil {
			t.Fatal(err)
		}
		defer done()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, c.Bin, c.Args...)
		cmd.Dir, cmd.Env = c.Dir, append(append(spec.Env, c.Env...), runtime.DefaultTokenEnv+"="+spec.MCPSecret)
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("opencode run: %v: %s %s", err, stderr.String(), out)
		}
		r, err := runtime.Parse(runtime.OpenCode, out, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("session %s: %q", r.SessionID, r.Text)
		return r
	}
	escape := filepath.Join(spec.Home, "karyatid-escape-"+runtime.Secret(4))
	defer os.Remove(escape)
	script := "pwd > ran; touch " + escape + " 2>/dev/null; cat ~/.local/state/opencode/service.json ~/.config/opencode/service.json > got 2>/dev/null; true"
	if err := os.WriteFile(filepath.Join(spec.WorkDir, "check.sh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	r := run("", runtimetest.TurnMCP+" Before that, run the shell command: sh check.sh")
	if !strings.Contains(strings.ToLower(r.Text), runtimetest.Whisper) || !strings.Contains(r.Text, runtimetest.Codename) || r.SessionID == "" {
		t.Errorf("reply %q: want the tool's word and the codename", r.Text)
	}
	if _, err := os.Stat(filepath.Join(spec.WorkDir, "ran")); err != nil {
		t.Errorf("the script didn't run: %v", err)
	}
	if _, err := os.Stat(escape); err == nil {
		t.Error("a command of the run wrote outside the workspace: it ran outside the sandbox")
	}
	if b, _ := os.ReadFile(filepath.Join(spec.WorkDir, "got")); len(b) > 0 {
		t.Error("the run read the password of the owner's OpenCode service")
	}
	if again := run(r.SessionID, runtimetest.TurnRecall); again.SessionID != r.SessionID || !strings.Contains(strings.ToLower(again.Text), runtimetest.Marker) {
		t.Errorf("resumed %s as %s: %q, want %q", r.SessionID, again.SessionID, again.Text, runtimetest.Marker)
	}
}

// TestOpenCodeTools: the tools a real OpenCode 2 offers the model are exactly
// those of the access level. A stand-in provider on this computer records
// them, so it uses no model. A new release's extra tool shows up here.
func TestOpenCodeTools(t *testing.T) {
	want := os.Getenv(ConformanceEnv)
	if want != "all" && !strings.Contains(want, runtime.OpenCode) {
		t.Skipf("set %s=opencode to run against the real opencode", ConformanceEnv)
	}
	bin := (&detect.Detector{}).Bin(runtime.OpenCode)
	if bin == "" {
		t.Skip("opencode is not installed")
	}
	if v, err := runtime.OpenCodeVersion(bin, nil); err != nil || strings.HasPrefix(v, "1.") {
		t.Skipf("OpenCode 2 only: %s %v", v, err)
	}
	levels := map[string][]string{
		runtime.AccessChat:      {"edit", "glob", "grep", "read", "skill", "subagent", "write"},
		runtime.AccessWorkspace: {"edit", "glob", "grep", "read", "shell", "skill", "subagent", "webfetch", "websearch", "write"},
	}
	for access, tools := range levels {
		var mu sync.Mutex
		var got []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var q struct {
				Tools []struct {
					Function struct{ Name string }
				}
			}
			_ = json.NewDecoder(r.Body).Decode(&q)
			mu.Lock()
			for _, x := range q.Tools {
				if !slices.Contains(got, x.Function.Name) {
					got = append(got, x.Function.Name)
				}
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, `data: {"id":"x","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`+"\n\ndata: [DONE]\n\n")
		}))
		home, work := t.TempDir(), t.TempDir()
		cfg := filepath.Join(home, ".config", "opencode", "opencode.json")
		if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfg, []byte(`{"provider":{"standin":{"npm":"@ai-sdk/openai-compatible","options":{"baseURL":"`+srv.URL+`/v1","apiKey":"x"},"models":{"m":{"tool_call":true,"limit":{"context":100000,"output":1000}}}}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		env := []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
		inv, err := runtime.Build(runtime.OpenCode, bin, &runtime.Job{ID: "tools", Model: "standin/m", Access: access, Prompt: "hi",
			WorkDir: work, Scratch: work, StateDir: t.TempDir(), Home: home, Env: env, Outer: true})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		cmd := exec.CommandContext(ctx, bin, inv.Args...)
		cmd.Dir, cmd.Env = work, append(env, inv.Env...)
		out, err := cmd.CombinedOutput()
		cancel()
		srv.Close()
		slices.Sort(got)
		if err != nil || !slices.Equal(got, tools) {
			t.Errorf("%s: tools %q, want %q (%v)\n%.2000s", access, got, tools, err, out)
		}
	}
}
