package confine

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kolonnade/Karyatid/cli"
)

func TestGlobRegex(t *testing.T) {
	ws := "/Users/me/Developer"
	deny := NewGlobs(DenyPatterns(ws, "/Users/me", append(DefaultWorkspaceDeny(), "AWS/**", "~/Private/**")))
	for _, p := range []string{
		ws + "/.env", ws + "/app/.env.local", ws + "/a/b/c/.ENV", ws + "/app/tls/server.pem", ws + "/app/.aws/credentials",
		ws + "/AWS/Secrets.md", ws + "/AWS/notes/x.txt", ws + "/app/secrets.yaml", ws + "/app/Secrets.md", ws + "/k/id_rsa", ws + "/k/id_ed25519.pub",
		ws + "/app/credentials.json", "/Users/me/Private/diary.txt", ws + "/app/.env/inner",
	} {
		if !deny.Match(p) {
			t.Errorf("%s should be denied", p)
		}
	}
	for _, p := range []string{ws + "/app/README.md", ws + "/app/environment.go", ws + "/AWSome/x", ws + "/app/main.go", "/Users/me/Developer2/.env", ws + "/app/id_card.png.txt"} {
		if deny.Match(p) {
			t.Errorf("%s should be allowed", p)
		}
	}
	// The regex is plain POSIX ERE (what Seatbelt takes): no (?i), no \d.
	for _, g := range DefaultWorkspaceDeny() {
		re := globRegex(ws + "/" + g)
		if strings.Contains(re, "(?") || strings.Contains(re, `\d`) {
			t.Errorf("%s: %s", g, re)
		}
		if _, err := regexp.CompilePOSIX(re); err != nil {
			t.Errorf("%s: %v", g, err)
		}
	}
}

func TestCheckWorkspace(t *testing.T) {
	home := t.TempDir()
	home, _ = filepath.EvalSymlinks(home)
	dev := filepath.Join(home, "Developer")
	os.MkdirAll(dev, 0o700)
	if got, err := CheckWorkspace("~/Developer", home); err != nil || got != dev {
		t.Errorf("%q %v", got, err)
	}
	for _, bad := range []string{"~", "/", home, filepath.Dir(home), "~/missing", ""} {
		if _, err := CheckWorkspace(bad, home); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func testJail(home, ws, scratch string) *Jail {
	return &Jail{
		Home: home, RW: []string{ws, scratch, filepath.Join(home, ".claude")}, RO: []string{filepath.Join(home, ".gitconfig")},
		RWPatterns: []string{"^" + regexp.QuoteMeta(filepath.Join(home, ".claude.json")) + `\..*$`},
		ROFiles:    []string{filepath.Join(home, "Library/Keychains/login.keychain-db")},
		Deny:       DenyPatterns(ws, home, append(DefaultWorkspaceDeny(), "AWS/**")),
		NoWrite:    DenyPatterns(ws, home, WriteProtected()),
	}
}

func TestSeatbeltProfile(t *testing.T) {
	j := testJail("/Users/me", "/Users/me/Developer", "/Users/me/.local/share/agent-runner/helper/studio")
	j.ProxyPort = 4321
	p := j.Seatbelt()
	order := []string{
		"(allow default)",
		`(deny file-read* file-write* (subpath "/Users/me"))`,
		`(allow file-read-metadata (subpath "/Users/me"))`,
		`(allow file-read* (subpath "/Users/me/.gitconfig"))`,
		`(allow file-read* file-write* (subpath "/Users/me/Developer"))`,
		`(deny file-read* file-write* (subpath "/Users/me/.ssh"))`,
		`(deny file-write* (regex #"^/[uU][sS][eE][rR][sS]/`,
		`(deny file-read* file-write* (regex #"^/[uU][sS][eE][rR][sS]/`,
		`(allow file-read* (literal "/Users/me/Library/Keychains/login.keychain-db"))`,
		"(deny network-outbound)",
		`(allow network-outbound (remote tcp "localhost:*"))`,
		`(allow network-outbound (remote udp "localhost:*"))`,
	}
	last := -1
	for _, s := range order {
		i := strings.Index(p, s)
		if i < 0 || i < last {
			t.Fatalf("profile lacks %q in order:\n%s", s, p)
		}
		last = i
	}
	j.ProxyPort = 0
	if p := j.Seatbelt(); strings.Contains(p, "(deny network-outbound)") || strings.Contains(p, "(allow network-outbound (remote tcp") {
		t.Error("no proxy: the network is not restricted")
	}
}

// TestSeatbeltEnforces applies a generated profile with sandbox-exec, with
// a temporary folder standing in for the home folder.
func TestSeatbeltEnforces(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	if _, err := OuterSandbox(context.Background()); err != nil {
		t.Skipf("no Seatbelt here: %v", err)
	}
	home, _ := filepath.EvalSymlinks(t.TempDir())
	ws, scratch := filepath.Join(home, "Developer"), filepath.Join(home, "runner", "scratch")
	files := map[string]string{
		"Developer/app/main.go": "ok", "Developer/app/.env": "S", "Developer/AWS/Secrets.md": "S", "Developer/app/.git/config": "[core]",
		"Documents/private.txt": "S", ".ssh/id_rsa": "S", ".gitconfig": "[user]", "runner/other-agent/notes.txt": "S",
	}
	for p, b := range files {
		os.MkdirAll(filepath.Join(home, filepath.Dir(p)), 0o700)
		os.WriteFile(filepath.Join(home, p), []byte(b), 0o600)
	}
	os.MkdirAll(scratch, 0o700)
	j := testJail(home, ws, scratch)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	j.ProxyPort = ln.Addr().(*net.TCPAddr).Port
	for _, c := range []struct {
		cmd  string
		want bool
	}{
		{"cat Developer/app/main.go", true},
		{"cat .gitconfig", true},
		{"echo x > Developer/app/new.txt", true},
		{"echo x > runner/scratch/out.txt", true},
		{"mkdir -p Developer/app/.git/objects/ab && echo x > Developer/app/.git/objects/ab/cd", true},
		{"cat Developer/app/.env", false},
		{"cat Developer/AWS/Secrets.md", false},
		{"cat Documents/private.txt", false},
		{"ls Documents", false},
		{"cat .ssh/id_rsa", false},
		{"cat runner/other-agent/notes.txt", false},
		{"echo x > Documents/new.txt", false},
		{"echo x >> Developer/app/.git/config", false},
		{"mkdir -p Developer/app/.git/hooks && echo x > Developer/app/.git/hooks/pre-commit", false},
		{"cat Developer/app/.git/config", true},
		{"/usr/bin/nc -z -w 2 127.0.0.1 " + strconv.Itoa(j.ProxyPort), true},
		{"/usr/bin/nc -z -w 2 1.1.1.1 443", false},
	} {
		cmd := exec.Command(SandboxExec, "-p", j.Seatbelt(), "/bin/sh", "-c", c.cmd)
		cmd.Dir = home
		out, err := cmd.CombinedOutput()
		if (err == nil) != c.want {
			t.Errorf("%q: allowed=%v, want %v (%s)", c.cmd, err == nil, c.want, strings.TrimSpace(string(out)))
		}
	}
}

func TestBwrapArgs(t *testing.T) {
	home := t.TempDir()
	ws := filepath.Join(home, "Developer")
	os.MkdirAll(filepath.Join(ws, "app"), 0o700)
	os.WriteFile(filepath.Join(ws, "app", ".env"), []byte("S"), 0o600)
	j := testJail(home, ws, filepath.Join(home, "missing"))
	denied := ScanDenied(ws, j.Deny, 8, 1000, time.Second)
	a := strings.Join(j.Bwrap(denied), " ")
	for _, want := range []string{"--unshare-pid", "--ro-bind / /", "--tmpfs " + home, "--bind " + ws + " " + ws, "--ro-bind /dev/null " + filepath.Join(ws, "app", ".env")} {
		if !strings.Contains(a, want) {
			t.Errorf("bwrap args lack %q: %s", want, a)
		}
	}
	if strings.Contains(a, "missing") {
		t.Error("missing paths are not bound")
	}
}

// Allow opens dependency trees (pip's CA bundle under .venv) in
// the outer sandbox, and nothing else: the same file names elsewhere stay
// denied, and home secrets stay closed.
func TestSeatbeltWorkspaceAllow(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	if _, err := OuterSandbox(context.Background()); err != nil {
		t.Skipf("no Seatbelt here: %v", err)
	}
	home, _ := filepath.EvalSymlinks(t.TempDir())
	ws, scratch := filepath.Join(home, "Developer"), filepath.Join(home, "runner", "scratch")
	for p, b := range map[string]string{
		"Developer/app/.venv/lib/site-packages/certifi/cacert.pem": "CA", "Developer/app/certs/server.pem": "S",
		"Developer/app/.env": "S", ".ssh/id_rsa": "S",
	} {
		os.MkdirAll(filepath.Join(home, filepath.Dir(p)), 0o700)
		os.WriteFile(filepath.Join(home, p), []byte(b), 0o600)
	}
	os.MkdirAll(scratch, 0o700)
	j := testJail(home, ws, scratch)
	j.Allow = DenyPatterns(ws, home, []string{"**/.venv/**", "**/node_modules/**"})
	for _, c := range []struct {
		cmd  string
		want bool
	}{
		{"cat Developer/app/.venv/lib/site-packages/certifi/cacert.pem", true},
		{"mkdir -p Developer/app/.venv/tmp && echo x > Developer/app/.venv/tmp/tmpab12_cacert.pem", true},
		{"mkdir -p Developer/web/node_modules/pkg/test && echo x > Developer/web/node_modules/pkg/test/fixture.key", true},
		{"cat Developer/app/certs/server.pem", false},
		{"echo x > Developer/app/other.pem", false},
		{"cat Developer/app/.env", false},
		{"cat .ssh/id_rsa", false},
	} {
		cmd := exec.Command(SandboxExec, "-p", j.Seatbelt(), "/bin/sh", "-c", c.cmd)
		cmd.Dir = home
		out, err := cmd.CombinedOutput()
		if (err == nil) != c.want {
			t.Errorf("%q: allowed=%v, want %v (%s)", c.cmd, err == nil, c.want, strings.TrimSpace(string(out)))
		}
	}
	// bwrap masks denied files up front; allowed ones are left alone.
	denied := j.notAllowed(ScanDenied(ws, j.Deny, 8, 1000, time.Second))
	for _, p := range denied {
		if strings.Contains(p, ".venv") {
			t.Errorf("bwrap would mask an allowed file: %s", p)
		}
	}
	if !slices.Contains(denied, filepath.Join(ws, "app", "certs", "server.pem")) {
		t.Errorf("denied %v", denied)
	}
}

func TestCheckWorkspaceAllow(t *testing.T) {
	for g, ok := range map[string]bool{
		"**/.venv/**": true, "**/node_modules/**": true, "./.tmp/**": true,
		"**": false, "**/*": false, "*": false, "": false, "/etc/**": false, "~/.ssh/**": false, "../other/**": false, "a/../../b": false,
	} {
		if err := CheckWorkspaceAllow(g); (err == nil) != ok {
			t.Errorf("CheckWorkspaceAllow(%q) = %v", g, err)
		}
	}
}

// The owner's checkout is read-only to a run under Seatbelt, while a
// linked worktree of it still commits, branches and pushes.
func TestSeatbeltCheckout(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	if _, err := OuterSandbox(context.Background()); err != nil {
		t.Skipf("no Seatbelt here: %v", err)
	}
	home, _ := filepath.EvalSymlinks(t.TempDir())
	ws, scratch := filepath.Join(home, "Developer"), filepath.Join(home, "runner", "helper", "studio")
	os.MkdirAll(scratch, 0o700)
	checkout, origin := ownerRepo(t, home, ws)
	wt := filepath.Join(scratch, "repo")
	gitT(t, checkout, "worktree", "add", "-q", "--detach", wt, "origin/main")
	os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[user]\n\tname = Helper\n\temail = e@example.com\n"), 0o600)
	j := testJail(home, ws, scratch)
	j.RW = append(j.RW, origin)
	j.Checkouts = []string{checkout}
	head := gitT(t, checkout, "rev-parse", "HEAD")
	for _, c := range []struct {
		dir, cmd string
		want     bool
	}{
		{checkout, "cat AGENTS.md && git status --short && git log -1", true},
		{wt, "echo x > new.txt && git add new.txt && git commit -q -m x", true},
		{wt, "git switch -q -c agent/helper/x && echo y > y.txt && git add y.txt && git commit -q -m y", true},
		{wt, "git push -q origin agent/helper/x", true},
		{wt, "git fetch -q origin", true},
		{checkout, "git worktree add -q --no-track -b agent/helper/z " + filepath.Join(scratch, "wt-z") + " origin/main", true},
		{checkout, "echo x > new.txt", false},
		{checkout, "echo x >> AGENTS.md", false},
		{checkout, "git switch -q -c agent/helper/w", false},
		{checkout, "git switch -q --detach HEAD", false},
		{wt, "git update-ref refs/heads/main HEAD", false},
		{wt, "git update-ref refs/stash HEAD", false},
		{checkout, "git config user.name x", false},
	} {
		cmd := exec.Command(SandboxExec, "-p", j.Seatbelt(), "/bin/sh", "-c", c.cmd)
		cmd.Dir = c.dir
		cmd.Env = append(os.Environ(), "HOME="+home, "GIT_CONFIG_NOSYSTEM=1")
		out, err := cmd.CombinedOutput()
		if (err == nil) != c.want {
			t.Errorf("%s: %q: allowed=%v, want %v (%s)", filepath.Base(c.dir), c.cmd, err == nil, c.want, strings.TrimSpace(string(out)))
		}
	}
	if got := gitT(t, checkout, "rev-parse", "--abbrev-ref", "HEAD") + " " + gitT(t, checkout, "rev-parse", "HEAD"); got != "main "+head {
		t.Errorf("owner's checkout moved: %s", got)
	}
	if st := gitT(t, checkout, "status", "--porcelain"); st != "" {
		t.Errorf("owner's checkout changed: %q", st)
	}
	if b := gitT(t, origin, "branch", "--list", "agent/helper/x"); b == "" {
		t.Error("the worktree's branch was not pushed")
	}
}

// bubblewrap binds an owner's checkout read-only, what worktrees share in
// its .git writable, and its HEAD's branch read-only again, in that order
// and before the masks of denied files.
func TestBwrapCheckout(t *testing.T) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	ws := filepath.Join(home, "Developer")
	checkout, _ := ownerRepo(t, home, ws)
	os.WriteFile(filepath.Join(checkout, ".env"), []byte("S"), 0o600)
	j := testJail(home, ws, filepath.Join(home, "missing"))
	j.Checkouts = []string{checkout}
	a := strings.Join(j.Bwrap(ScanDenied(ws, j.Deny, 8, 1000, time.Second)), " ")
	g := filepath.Join(checkout, ".git")
	last := -1
	for _, want := range []string{"--bind " + ws + " " + ws, "--ro-bind " + checkout + " " + checkout, "--bind " + g + "/objects ",
		"--bind " + g + "/worktrees ", "--ro-bind " + g + "/refs/heads/main ", "--ro-bind /dev/null " + filepath.Join(checkout, ".env")} {
		i := strings.Index(a, want)
		if i < 0 || i < last {
			t.Fatalf("bwrap args lack %q in order: %s", want, a)
		}
		last = i
	}
}

// gitT runs git in dir for a test.
func gitT(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Owner", "GIT_AUTHOR_EMAIL=owner@example.com", "GIT_COMMITTER_NAME=Owner",
		"GIT_COMMITTER_EMAIL=owner@example.com", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// ownerRepo makes a bare origin and the owner's checkout of it in ws,
// on main with AGENTS.md, and returns the checkout.
func ownerRepo(t *testing.T, tmp, ws string) (checkout, origin string) {
	t.Helper()
	origin, checkout = filepath.Join(tmp, "origin.git"), filepath.Join(ws, "app")
	gitT(t, tmp, "init", "-q", "--bare", "-b", "main", origin)
	gitT(t, tmp, "clone", "-q", origin, checkout)
	os.WriteFile(filepath.Join(checkout, "AGENTS.md"), []byte("# rules\n"), 0o644)
	gitT(t, checkout, "checkout", "-q", "-b", "main")
	gitT(t, checkout, "add", ".")
	gitT(t, checkout, "commit", "-q", "-m", "first")
	gitT(t, checkout, "push", "-q", "-u", "origin", "main")
	return checkout, origin
}

// DenyHome is closed although a writable path covers it, however it is written,
// and an entry that would close the whole home folder is ignored.
func TestDenyHome(t *testing.T) {
	j := testJail("/Users/me", "/Users/me/Developer", "/Users/me/scratch")
	j.RW = append(j.RW, "/Users/me/.config")
	j.DenyHome = []string{".config/myapp", "~/.config/second", "/Users/me/.config/third", "", ".", "..", "/"}
	p := j.Seatbelt()
	allow := strings.Index(p, `(allow file-read* file-write* (subpath "/Users/me/.config"))`)
	for _, d := range append(AlwaysDeny(), ".config/myapp", ".config/second", ".config/third") {
		if i := strings.Index(p, `(deny file-read* file-write* (subpath "/Users/me/`+d+`"))`); i < allow {
			t.Errorf("%s is not denied after the allow:\n%s", d, p)
		}
	}
	if n := strings.Count(p, `(deny file-read* file-write* (subpath "/Users/me"))`); n != 1 || strings.Contains(p, `(subpath "/Users")`) || strings.Contains(p, `(subpath "/")`) {
		t.Errorf("odd home denials:\n%s", p)
	}
}

// The same under bubblewrap: a bind that covers a denied home path brings it
// back, so it is masked after the bind.
func TestBwrapMasksDeniedHome(t *testing.T) {
	home := t.TempDir()
	conf := filepath.Join(home, ".config")
	os.MkdirAll(filepath.Join(conf, "myapp"), 0o700)
	os.MkdirAll(filepath.Join(conf, "gh"), 0o700)
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	j := &Jail{Home: home, RW: []string{conf}, DenyHome: []string{".config/myapp"}}
	a := strings.Join(j.Bwrap(nil), " ")
	bind := strings.Index(a, "--bind "+conf+" "+conf)
	for _, d := range []string{"myapp", "gh"} {
		if i := strings.Index(a, "--tmpfs "+filepath.Join(conf, d)); bind < 0 || i < bind {
			t.Errorf("%s is not masked after the bind: %s", d, a)
		}
	}
	if strings.Contains(a, ".ssh") {
		t.Errorf("a path that isn't bound needs no mask: %s", a)
	}
}

// Confine applies the caller's own names, scrubs nothing itself, leaves its
// argument alone, and the confined process reaches the internet only through
// the proxy.
func TestSandboxConfine(t *testing.T) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	work := filepath.Join(home, "Developer")
	os.MkdirAll(filepath.Join(work, ".myapp"), 0o700)
	s := &Sandbox{Mech: "seatbelt", Runtime: cli.Claude, Home: home, Work: work, Shared: true, Protect: []string{"**/.myapp/**"},
		DenyHome: []string{".config/myapp"}, Deny: DenyPatterns(work, home, DefaultWorkspaceDeny()), Hosts: ProviderHosts(cli.Claude)}
	in := &Command{Bin: "/bin/sh", Args: []string{"-c", "echo x > .myapp/run.sh"}, Env: []string{"A=1"}, Dir: work}
	out, cleanup, err := s.Confine(in)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if in.Bin != "/bin/sh" || len(in.Env) != 1 || len(in.Args) != 2 {
		t.Errorf("the argument was changed: %+v", in)
	}
	if out.Bin != SandboxExec || out.Dir != work || !slices.Contains(out.Env, "A=1") ||
		!slices.ContainsFunc(out.Env, func(e string) bool { return strings.HasPrefix(e, "HTTPS_PROXY=http://127.0.0.1:") }) {
		t.Errorf("confined %+v", out)
	}
	for _, want := range []string{"(deny network-outbound)", filepath.Join(home, ".config/myapp"), globRegex(work + "/**/.myapp/**"), globRegex(work + "/**/.git/hooks/**")} {
		if !strings.Contains(out.Args[1], want) {
			t.Errorf("profile lacks %s", want)
		}
	}
	if _, err := OuterSandbox(context.Background()); runtime.GOOS == "darwin" && err == nil {
		cmd := exec.Command(out.Bin, out.Args...)
		cmd.Dir = out.Dir
		if b, err := cmd.CombinedOutput(); err == nil {
			t.Errorf("a protected file was written: %s", b)
		}
	}

	// No mechanism: nothing is confined. No home: refused.
	if out, _, err := (&Sandbox{}).Confine(in); err != nil || out != in {
		t.Errorf("no mechanism: %+v %v", out, err)
	}
	if _, _, err := (&Sandbox{Mech: "seatbelt"}).Confine(in); err == nil {
		t.Error("a sandbox without a home folder was accepted")
	}
	s.Mech = "other"
	if _, _, err := s.Confine(in); err == nil {
		t.Error("an unknown mechanism was accepted")
	}
}
