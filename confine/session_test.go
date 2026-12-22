package confine

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Kolonnade/Karyatid/cli"
)

// Cross-session messaging: a confined run must not reach the person's own
// interactive Claude Code sessions.

var sessionEnviron = []string{
	"HOME=/h", "PATH=/bin",
	"CLAUDE_CODE_MESSAGING_SOCKET=/tmp/cc-socks/1.sock", "CLAUDE_CODE_MESSAGING_TOKEN=tok",
	"CLAUDE_CODE_SESSION_ID=s1", "CLAUDE_CODE_CHILD_SESSION=1", "CLAUDE_CODE_CHILD_NOTES_DIR=/n",
	"CLAUDE_CODE_SESSION_ATTENDED=1", "CLAUDECODE=1", "CLAUDE_PID=42", "CLAUDE_CODE_ENTRYPOINT=cli",
	"CODEX_THREAD_ID=t", "CODEX_SESSION_ID=c", "OPENCODE=1", "OPENCODE_PID=7", "OPENCODE_SERVER_PASSWORD=p",
	// Provider settings still pass.
	"ANTHROPIC_API_KEY=a", "ANTHROPIC_BASE_URL=u", "CLAUDE_CODE_OAUTH_TOKEN=c", "CLAUDE_CODE_USE_BEDROCK=1",
	"CLAUDE_CODE_MAX_OUTPUT_TOKENS=9", "CLAUDE_CONFIG_DIR=/c", "OPENAI_API_KEY=o", "CODEX_HOME=/x", "OPENCODE_CONFIG=/oc",
}

func TestCleanEnvDropsSessionVars(t *testing.T) {
	keep := map[string][]string{
		cli.Claude:   {"ANTHROPIC_API_KEY=a", "ANTHROPIC_BASE_URL=u", "CLAUDE_CODE_OAUTH_TOKEN=c", "CLAUDE_CODE_USE_BEDROCK=1", "CLAUDE_CODE_MAX_OUTPUT_TOKENS=9", "CLAUDE_CONFIG_DIR=/c"},
		cli.Codex:    {"OPENAI_API_KEY=o", "CODEX_HOME=/x"},
		cli.OpenCode: {"ANTHROPIC_API_KEY=a", "OPENAI_API_KEY=o", "OPENCODE_CONFIG=/oc"},
	}
	var named []string
	for _, kv := range sessionEnviron {
		k, _, _ := strings.Cut(kv, "=")
		named = append(named, k)
	}
	for _, rt := range cli.AllRuntimes {
		// Even named in every option.
		got := CleanEnv(sessionEnviron, EnvOptions{Runtime: rt, Extra: named, Pass: named, Full: true, Agent: named})
		for _, kv := range got {
			if k, _, _ := strings.Cut(kv, "="); SessionVar(k) {
				t.Errorf("%s: passes %s", rt, kv)
			}
		}
		for _, kv := range keep[rt] {
			if !slices.Contains(got, kv) {
				t.Errorf("%s: lost provider setting %s: %q", rt, kv, got)
			}
		}
	}
	want := []string{"CLAUDECODE", "CLAUDE_CODE_CHILD_NOTES_DIR", "CLAUDE_CODE_CHILD_SESSION", "CLAUDE_CODE_ENTRYPOINT",
		"CLAUDE_CODE_MESSAGING_SOCKET", "CLAUDE_CODE_MESSAGING_TOKEN", "CLAUDE_CODE_SESSION_ATTENDED", "CLAUDE_CODE_SESSION_ID",
		"CLAUDE_PID", "CODEX_SESSION_ID", "CODEX_THREAD_ID", "OPENCODE", "OPENCODE_PID", "OPENCODE_SERVER_PASSWORD"}
	if got := SessionVars(sessionEnviron); !slices.Equal(got, want) {
		t.Errorf("SessionVars:\n got %q\nwant %q", got, want)
	}
	if err := CheckAgentEnv("CLAUDE_CODE_MESSAGING_SOCKET", true); err == nil {
		t.Error("accepts CLAUDE_CODE_MESSAGING_SOCKET")
	}
}

func TestSessionSocketPaths(t *testing.T) {
	got := SessionSocketPaths([]string{"TMPDIR=/var/folders/x/T/", "XDG_RUNTIME_DIR=/run/user/1000",
		"CLAUDE_CODE_MESSAGING_SOCKET=/tmp/cc-socks-501/9.sock", "CLAUDE_CODE_TMPDIR=relative"})
	want := []string{"/var/folders/x/T/cc-socks", "/run/user/1000/cc-socks", "/tmp/cc-socks-501/9.sock", "/tmp/cc-socks-501"}
	if runtime.GOOS == "darwin" {
		want = append(want, "/private/var/folders/x/T/cc-socks", "/private/tmp/cc-socks-501/9.sock", "/private/tmp/cc-socks-501")
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("lacks %s: %q", w, got)
		}
	}
	for _, p := range got {
		if strings.Contains(p, "relative") {
			t.Errorf("relative path: %s", p)
		}
	}
	// A socket outside a cc-socks directory: only the socket, not its folder.
	if got := SessionSocketPaths([]string{"CLAUDE_CODE_MESSAGING_SOCKET=/tmp/x.sock"}); slices.Contains(got, "/tmp") {
		t.Errorf("denies all of /tmp: %q", got)
	}
}

func TestSeatbeltDeniesSessionSockets(t *testing.T) {
	for _, proxy := range []int{0, 4321} {
		j := testJail("/Users/me", "/Users/me/Developer", "/Users/me/scratch")
		// An allow that covers the socket folders must not reopen them.
		j.RW = append(j.RW, "/private/tmp", "/tmp")
		j.Allow = []string{"/private/tmp/**"}
		j.ProxyPort = proxy
		j.SessionSockets = []string{"/private/var/folders/x/T/cc-socks"}
		p := j.Seatbelt()
		lastAllow := strings.LastIndex(p, "(allow ")
		for _, d := range []string{"/tmp/cc-socks", "/private/tmp/cc-socks", "/private/tmp/cc-socks-" + strconv.Itoa(os.Getuid()), "/private/var/folders/x/T/cc-socks"} {
			for _, rule := range []string{
				`(deny file-read* file-write* (subpath "` + d + `"))`,
				`(deny network-outbound (remote unix-socket (subpath "` + d + `")))`,
			} {
				i := strings.Index(p, rule)
				if i < 0 {
					t.Fatalf("proxy %d: profile lacks %s:\n%s", proxy, rule, p)
				}
				if i < lastAllow {
					t.Errorf("proxy %d: %s comes before an allow:\n%s", proxy, rule, p)
				}
			}
		}
	}
}

func TestBwrapMasksSessionSockets(t *testing.T) {
	home := t.TempDir()
	base, _ := filepath.EvalSymlinks(t.TempDir())
	socks := filepath.Join(base, "cc-socks")
	os.MkdirAll(socks, 0o700)
	j := testJail(home, filepath.Join(home, "Developer"), base) // the socket folder's parent is writable
	j.SessionSockets = SessionSocketPaths([]string{"TMPDIR=" + base})
	a := j.Bwrap(nil)
	i := slices.Index(a, socks)
	if i < 1 || a[i-1] != "--tmpfs" {
		t.Fatalf("bwrap args do not mask %s: %q", socks, a)
	}
	if bind := slices.Index(a, base); bind > i {
		t.Errorf("the socket mask comes before the bind of its parent: %q", a)
	}
	if n := strings.Count(strings.Join(a, " "), "--tmpfs "+socks); n != 1 {
		t.Errorf("masked %d times: %q", n, a)
	}
}

// TestSeatbeltBlocksSessionSocket is the smoke test: inside the jail, nc -U
// to a socket in a cc-socks folder fails, even though the folder's parent is
// writable, while a socket elsewhere still connects.
func TestSeatbeltBlocksSessionSocket(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	if _, err := OuterSandbox(context.Background()); err != nil {
		t.Skipf("no Seatbelt here: %v", err)
	}
	// Socket paths are limited to 104 bytes: a short folder under /tmp.
	base, err := os.MkdirTemp("/tmp", "kcc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	listen := func(dir string) string {
		os.MkdirAll(dir, 0o700)
		p := filepath.Join(dir, "1.sock")
		ln, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		return p
	}
	sock := listen(filepath.Join(base, "cc-socks"))
	other := listen(filepath.Join(base, "other"))
	if out, err := exec.Command("/bin/sh", "-c", "/usr/bin/nc -U -w1 "+sock+" </dev/null").CombinedOutput(); err != nil {
		t.Fatalf("nc -U outside the jail: %v %s", err, out)
	}
	home, _ := filepath.EvalSymlinks(t.TempDir())
	for _, proxy := range []int{0, 1} {
		j := testJail(home, filepath.Join(home, "Developer"), base) // /tmp form; Seatbelt matches /private/tmp
		j.SessionSockets = SessionSocketPaths([]string{"TMPDIR=" + base})
		// With the proxy every Unix socket is closed; the cc-socks rules
		// must hold either way.
		j.ProxyPort = proxy
		for _, c := range []struct {
			cmd  string
			want bool
		}{
			{"/usr/bin/nc -U -w1 " + other + " </dev/null", proxy == 0},
			{"/usr/bin/nc -U -w1 " + sock + " </dev/null", false},
			{"ls " + filepath.Dir(sock), false},
		} {
			out, err := exec.Command(SandboxExec, "-p", j.Seatbelt(), "/bin/sh", "-c", c.cmd).CombinedOutput()
			if (err == nil) != c.want {
				t.Errorf("proxy %d: %q: allowed=%v, want %v (%s)", proxy, c.cmd, err == nil, c.want, strings.TrimSpace(string(out)))
			}
		}
	}
}
