package confine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Kolonnade/Karyatid/cli"
	"github.com/Kolonnade/Karyatid/codexhome"
)

// SandboxExec is macOS's Seatbelt launcher.
var SandboxExec = "/usr/bin/sandbox-exec"

// OuterSandbox reports whether the outer sandbox can run on this machine.
// It returns the mechanism ("seatbelt" or "bwrap") or an error.
func OuterSandbox(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "darwin":
		if _, err := os.Stat(SandboxExec); err != nil {
			return "", fmt.Errorf("%s is missing", SandboxExec)
		}
		// With a rule: inside a sandbox, one that allows everything still works.
		out, err := exec.CommandContext(ctx, SandboxExec, "-p", `(version 1)(allow default)(deny file-read* (subpath "/nonexistent"))`, "/usr/bin/true").CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("sandbox-exec does not work here (already inside a sandbox?): %v %s", err, strings.TrimSpace(string(out)))
		}
		return "seatbelt", nil
	case "linux":
		bw, err := exec.LookPath("bwrap")
		if err != nil {
			return "", errors.New("bubblewrap (bwrap) is not installed; install it (apt install bubblewrap, dnf install bubblewrap)")
		}
		out, err := exec.CommandContext(ctx, bw, "--unshare-pid", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "/bin/true").CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("bwrap does not work here (user namespaces off?): %v %s", err, strings.TrimSpace(string(out)))
		}
		return "bwrap", nil
	}
	return "", fmt.Errorf("no outer sandbox for %s", runtime.GOOS)
}

// Jail is the outer sandbox for one run.
type Jail struct {
	Home string
	// RW are directories (and files) the CLI may read and write; RO it may
	// only read. They are allowed although they lie in the home folder.
	RW, RO []string
	// RWPatterns are regexes for files next to RW entries (Claude Code's
	// ~/.claude.json and its atomic-rename temp files).
	RWPatterns []string
	// ROFiles are single files the CLI may read (the login Keychain).
	ROFiles []string
	// Deny are absolute globs never readable or writable, even inside RW.
	Deny []string
	// NoWrite are absolute globs readable but never writable.
	NoWrite []string
	// Allow are absolute globs inside the workspace that Deny and NoWrite
	// do not cover, such as dependency trees that ship *.pem files.
	Allow []string
	// ReadOnly are absolute paths (files or directories) never writable,
	// whatever else allows them: approved scripts, a package manager's
	// prefix.
	ReadOnly []string
	// Checkouts are the owner's own checkouts of git repositories. Runs work
	// in linked worktrees of them, so a checkout's working tree, HEAD, index,
	// stash and checked-out branch are never writable, while what a linked
	// worktree shares in .git (objects, refs, logs) stays writable.
	Checkouts []string
	// Hide are absolute paths never readable or writable, wherever they
	// are: the calling app's audit log, approvals and other private state.
	Hide []string
	// DenyHome are more paths relative to Home that are denied even when a
	// workspace or extra path covers them, on top of AlwaysDeny. Pass the
	// calling app's own configuration folder here if it holds a key. An
	// absolute path or one starting with ~ works too; one that would cover
	// Home itself is ignored.
	DenyHome []string
	// ProxyPort, when set, limits network traffic to this machine: the CLI
	// reaches the internet only through the caller's proxy on this port. Only
	// Seatbelt enforces it.
	ProxyPort int
	// Ports are the run ports (ListenRun) the CLI may reach besides
	// ProxyPort; the other run ports, which serve other runs, are refused.
	// Seatbelt only.
	Ports []int
	// DenyPorts are more ports of this machine the CLI may not reach, such
	// as a database that asks nobody for a password. Seatbelt only.
	DenyPorts []int
	// SessionSockets are more places interactive agent sessions keep their
	// cross-session messaging sockets (from SessionSocketPaths), on top of
	// the fixed ones every jail closes (SessionSocketDirs).
	SessionSockets []string
	// UnixSockets are folders whose Unix sockets the CLI may connect to, such
	// as a virtual machine manager's control sockets. With the network proxy
	// they are the only ones; without it, sockets outside Home and in RW are
	// open too. Seatbelt only.
	UnixSockets []string
	// Frozen are absolute globs never writable, except their times: some
	// tools touch the source's times when they clone an image. Seatbelt only.
	Frozen []string
	// ownerDirs and ownerFiles are the runtime's OwnerConfig, which is in
	// ReadOnly too.
	ownerDirs, ownerFiles []string
}

// SessionSocketDirs are where Claude Code keeps the Unix sockets its
// interactive sessions message each other over: under $XDG_RUNTIME_DIR or
// the temporary directory, else /tmp/cc-socks-<uid>. Every jail closes them:
// a confined run, fed untrusted text, must not be able to put prompts into its
// person's own interactive sessions.
func SessionSocketDirs() []string {
	uid := strconv.Itoa(os.Getuid())
	return []string{"/tmp/cc-socks", "/private/tmp/cc-socks", "/tmp/cc-socks-" + uid, "/private/tmp/cc-socks-" + uid,
		"/run/user/" + uid + "/cc-socks"}
}

// SessionSocketPaths are the cross-session socket directories environ
// points at besides the fixed ones: cc-socks under $TMPDIR,
// $XDG_RUNTIME_DIR and $CLAUDE_CODE_TMPDIR, and the socket a parent Claude
// Code session named in CLAUDE_CODE_MESSAGING_SOCKET (with its directory
// when that is a cc-socks one). Each comes with the path macOS reports for
// it (/private/var for /var), which is what Seatbelt matches.
func SessionSocketPaths(environ []string) []string {
	var out []string
	add := func(p string) {
		if p == "" || !filepath.IsAbs(p) {
			return
		}
		p = filepath.Clean(p)
		for _, q := range []string{p, privateForm(p), realPath(p)} {
			if q != "" && !slices.Contains(out, q) {
				out = append(out, q)
			}
		}
	}
	for _, n := range []string{"TMPDIR", "XDG_RUNTIME_DIR", "CLAUDE_CODE_TMPDIR"} {
		if d := envValue(environ, n); d != "" {
			add(filepath.Join(d, "cc-socks"))
		}
	}
	if s := envValue(environ, "CLAUDE_CODE_MESSAGING_SOCKET"); s != "" {
		add(s)
		if strings.HasPrefix(filepath.Base(filepath.Dir(s)), "cc-socks") {
			add(filepath.Dir(s))
		}
	}
	return out
}

// privateForm is /private/x for macOS's /tmp, /var and /etc symlinks.
func privateForm(p string) string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	for _, d := range []string{"/tmp", "/var", "/etc"} {
		if p == d || strings.HasPrefix(p, d+"/") {
			return "/private" + p
		}
	}
	return ""
}

// realPath resolves symlinks in p, or in its parent when p does not exist.
func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	if r, err := filepath.EvalSymlinks(filepath.Dir(p)); err == nil {
		return filepath.Join(r, filepath.Base(p))
	}
	return ""
}

// sessionSockets are the cross-session socket paths this jail closes.
func (j *Jail) sessionSockets() []string {
	out := SessionSocketDirs()
	for _, p := range j.SessionSockets {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// alwaysDeny are home paths denied even if a workspace or extra path would
// cover them.
var alwaysDeny = []string{".ssh", ".aws", ".gnupg", ".config/gh", ".netrc", ".git-credentials", ".docker/config.json", ".kube", "Library/Keychains"}

// AlwaysDeny are the home-relative paths every jail denies, even when a
// workspace or extra path covers them (a copy). Jail.DenyHome adds to them.
func AlwaysDeny() []string { return slices.Clone(alwaysDeny) }

// denyHome are the absolute home paths this jail always denies.
func (j *Jail) denyHome() []string {
	var out []string
	for _, p := range append(AlwaysDeny(), j.DenyHome...) {
		if p = ExpandHome(p, j.Home); !filepath.IsAbs(p) {
			p = filepath.Join(j.Home, p)
		}
		// An empty entry, say, would close the whole home folder and
		// everything allowed in it.
		if !within(j.Home, p) {
			out = append(out, filepath.Clean(p))
		}
	}
	return out
}

func sbQuote(p string) string { return strings.ReplaceAll(strings.ReplaceAll(p, `\`, `\\`), `"`, `\"`) }

// Seatbelt returns the sandbox-exec profile. Later rules win.
func (j *Jail) Seatbelt() string {
	var b strings.Builder
	w := func(s string) { b.WriteString(s + "\n") }
	w("(version 1)")
	w("(allow default)")
	home := sbQuote(j.Home)
	w(fmt.Sprintf(`(deny file-read* file-write* (subpath "%s"))`, home))
	// Path lookups (stat) still work, so the CLI can find its way to what
	// it may read; listing and reading denied directories do not.
	w(fmt.Sprintf(`(allow file-read-metadata (subpath "%s"))`, home))
	for _, p := range withCanonical(j.RO) {
		w(fmt.Sprintf(`(allow file-read* (subpath "%s"))`, sbQuote(p)))
	}
	for _, p := range withCanonical(j.RW) {
		w(fmt.Sprintf(`(allow file-read* file-write* (subpath "%s"))`, sbQuote(p)))
	}
	for _, re := range j.RWPatterns {
		w(fmt.Sprintf(`(allow file-read* file-write* (regex #"%s"))`, re))
	}
	for _, p := range j.denyHome() {
		w(fmt.Sprintf(`(deny file-read* file-write* (subpath "%s"))`, sbQuote(p)))
	}
	for _, g := range j.NoWrite {
		w(fmt.Sprintf(`(deny file-write* (regex #"%s"))`, globRegex(g)))
	}
	for _, g := range j.Frozen {
		w(fmt.Sprintf(`(deny file-write* (regex #"%s"))`, globRegex(g)))
		w(fmt.Sprintf(`(allow file-write-times (regex #"%s"))`, globRegex(g)))
	}
	for _, g := range j.Deny {
		w(fmt.Sprintf(`(deny file-read* file-write* (regex #"%s"))`, globRegex(g)))
	}
	// The globs go by path, so a folder they look into keeps its name: or
	// .git could be moved aside, changed there and moved back, and .ssh read
	// under another name. A .git file (a linked worktree's) is no folder.
	for _, d := range globFolders(j.Home, slices.Concat(j.NoWrite, j.Frozen, j.Deny)) {
		for _, kind := range []string{"DIRECTORY", "SYMLINK"} {
			for _, op := range []string{"file-write-unlink", "file-write-create"} {
				w(fmt.Sprintf(`(deny %s (require-all (vnode-type %s) (regex #"%s$")))`, op, kind, strings.TrimSuffix(globRegex(d), "(/.*)?$")))
			}
		}
	}
	for _, g := range j.Allow {
		w(fmt.Sprintf(`(allow file-read* file-write* (regex #"%s"))`, globRegex(g)))
	}
	for _, c := range j.Checkouts {
		frozen, shared, pinned := checkoutRules(c)
		for _, p := range withCanonical(frozen) {
			w(fmt.Sprintf(`(deny file-write* (subpath "%s"))`, sbQuote(p)))
		}
		for _, p := range withCanonical(shared) {
			w(fmt.Sprintf(`(allow file-write* (subpath "%s"))`, sbQuote(p)))
		}
		for _, p := range withCanonical(pinned) {
			w(fmt.Sprintf(`(deny file-write* (literal "%s"))`, sbQuote(p)))
		}
	}
	for _, f := range withCanonical(j.ROFiles) {
		w(fmt.Sprintf(`(allow file-read* (literal "%s"))`, sbQuote(f)))
	}
	for _, p := range withCanonical(j.ReadOnly) {
		w(fmt.Sprintf(`(deny file-write* (subpath "%s"))`, sbQuote(p)))
	}
	for _, p := range withCanonical(j.Hide) {
		w(fmt.Sprintf(`(deny file-read* file-write* (subpath "%s"))`, sbQuote(p)))
	}
	// Nor can a folder above one of these paths be moved aside, changed or
	// read there and moved back.
	for _, p := range j.above() {
		w(fmt.Sprintf(`(deny file-write-unlink (literal "%s"))`, sbQuote(p)))
	}
	if j.ProxyPort > 0 {
		w("(deny network-outbound)")
		// TCP and UDP by themselves. With one rule for both (remote ip),
		// Seatbelt ignores the refusal of a single port below for about half
		// of all ports, which ones depending on the other rules (macOS 27).
		w(`(allow network-outbound (remote tcp "localhost:*"))`)
		w(`(allow network-outbound (remote udp "localhost:*"))`)
		for _, p := range withCanonical(j.UnixSockets) {
			w(fmt.Sprintf(`(allow network-outbound (remote unix-socket (subpath "%s")))`, sbQuote(p)))
		}
	}
	if j.ProxyPort == 0 {
		// The rules for files don't cover a connection to a Unix socket. In a
		// closed folder it is closed too: a database, an SSH agent or a
		// container manager there would act for the run outside the sandbox.
		sock := func(verb, match string) {
			w(fmt.Sprintf(`(%s network-outbound (remote unix-socket (%s)))`, verb, match))
		}
		sub := func(p string) string { return fmt.Sprintf(`subpath "%s"`, sbQuote(p)) }
		for _, p := range withCanonical([]string{j.Home}) {
			sock("deny", sub(p))
		}
		sock("deny", `regex #"^/private/(tmp|var/run)/com\.apple\.launchd\."`) // macOS's SSH agent
		for _, p := range withCanonical(j.RW) {
			sock("allow", sub(p))
		}
		for _, p := range withCanonical(slices.Concat(j.denyHome(), j.Hide)) {
			sock("deny", sub(p))
		}
		for _, p := range withCanonical(j.UnixSockets) {
			sock("allow", sub(p))
		}
	}
	// Written for any address these cover IPv6 too, and nothing but this
	// machine is reachable then anyway. Without the proxy only this machine's
	// ports are refused.
	where := "localhost"
	if j.ProxyPort > 0 {
		where = "*"
	}
	for _, p := range j.deniedPorts() {
		w(fmt.Sprintf(`(deny network-outbound (remote ip "%s:%d"))`, where, p))
	}
	// What macOS starts on request runs outside this sandbox: an app the run
	// made and opened, or one told by an Apple event to run something.
	w("(deny lsopen)")
	w("(deny appleevent-send)")
	w("(deny job-creation)")
	// Last, so no allow above reopens them: interactive Claude Code
	// sessions' cross-session messaging sockets. A run must not be able to
	// put prompts into its person's own sessions.
	for _, p := range j.sessionSockets() {
		w(fmt.Sprintf(`(deny file-read* file-write* (subpath "%s"))`, sbQuote(p)))
		w(fmt.Sprintf(`(deny network-outbound (remote unix-socket (subpath "%s")))`, sbQuote(p)))
	}
	return b.String()
}

// above are the folders a run can write to that lead to a path it must not
// change or see.
func (j *Jail) above() []string {
	var out []string
	rw := withCanonical(j.RW)
	for _, p := range withCanonical(slices.Concat(j.denyHome(), j.Checkouts, j.ReadOnly, j.Hide)) {
		for d := filepath.Dir(p); d != filepath.Dir(d); d = filepath.Dir(d) {
			if !slices.ContainsFunc(rw, func(r string) bool { return within(d, r) }) {
				break
			}
			if !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
	}
	return out
}

// Bwrap returns bubblewrap arguments for the same model: the system read
// only, an empty home with the allowed paths bound back in, and denied
// files that exist at the start masked. The run has a process list of its
// own: it can't see or stop other programs, and whatever it started ends with
// it. Linux gets no network filtering:
// bwrap can only cut the network off entirely.
func (j *Jail) Bwrap(existingDenied []string) []string {
	a := []string{"--die-with-parent", "--unshare-pid", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", j.Home}
	for _, p := range j.RO {
		if exists(p) {
			a = append(a, "--ro-bind", p, p)
		}
	}
	for _, p := range j.RW {
		if exists(p) {
			a = append(a, "--bind", p, p)
		}
	}
	// Denied home paths a bind above has brought back in. The rest of the
	// home folder is an empty tmpfs, so there is nothing to mask in it.
	for _, p := range j.denyHome() {
		if j.bound(p) {
			a = mask(a, p)
		}
	}
	for _, f := range j.ROFiles {
		if exists(f) {
			a = append(a, "--ro-bind", f, f)
		}
	}
	// Before the masks below, which would otherwise be bound over again.
	for _, c := range j.Checkouts {
		frozen, shared, pinned := checkoutRules(c)
		if len(shared) > 0 {
			// Only a folder that exists can be bound writable: make the
			// one git would make for the first linked worktree.
			_ = os.MkdirAll(filepath.Join(c, ".git", "worktrees"), 0o755)
		}
		bind := func(flag string, ps []string) {
			for _, p := range ps {
				if exists(p) {
					a = append(a, flag, p, p)
				}
			}
		}
		bind("--ro-bind", frozen)
		bind("--bind", shared)
		bind("--ro-bind", pinned)
	}
	for _, p := range existingDenied {
		a = mask(a, p)
	}
	for _, p := range j.ReadOnly {
		// One in the home folder that nothing opens stays closed.
		if exists(p) && (!within(p, j.Home) || j.bound(p)) {
			a = append(a, "--ro-bind", p, p)
		}
	}
	for _, p := range j.Hide {
		if within(p, j.Home) && !j.bound(p) {
			continue // the home folder is an empty tmpfs: already hidden
		}
		a = mask(a, p)
	}
	// Last: an empty tmpfs over each cross-session socket directory, so a
	// run cannot connect to its person's interactive sessions.
	var masked []string
	for _, p := range j.sessionSockets() {
		if r := realPath(p); r != "" {
			p = r // mount on the real path, once
		}
		fi, err := os.Stat(p)
		if err != nil || slices.Contains(masked, p) {
			continue
		}
		if fi.IsDir() {
			a = append(a, "--tmpfs", p)
		} else {
			a = append(a, "--ro-bind", "/dev/null", p)
		}
		masked = append(masked, p)
	}
	return a
}

// bound reports whether an RW or RO path brings p into the bubblewrap jail.
func (j *Jail) bound(p string) bool {
	in := func(b string) bool { return within(p, b) }
	return slices.ContainsFunc(j.RW, in) || slices.ContainsFunc(j.RO, in)
}

// mask hides p from a bubblewrap jail, if it exists: an empty tmpfs over a
// folder, /dev/null over a file.
func mask(a []string, p string) []string {
	fi, err := os.Stat(p)
	switch {
	case err != nil:
		return a
	case fi.IsDir():
		return append(a, "--tmpfs", p)
	}
	return append(a, "--ro-bind", "/dev/null", p)
}

func within(p, dir string) bool {
	p, dir = filepath.Clean(p), filepath.Clean(dir)
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, string(filepath.Separator))+string(filepath.Separator))
}

func envValue(environ []string, name string) string {
	for _, kv := range environ {
		if v, ok := strings.CutPrefix(kv, name+"="); ok {
			return v
		}
	}
	return ""
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// LoginKeychain is the file the Security framework reads Keychain items
// from. Claude Code's sign-in and git's osxkeychain credential helper need
// it; the items stay encrypted and securityd releases each one only to the
// programs its access list names.
func LoginKeychain(home string) string {
	return filepath.Join(home, "Library/Keychains/login.keychain-db")
}

// CLIState are the home paths a CLI needs for its login, settings, sessions
// and caches (read and write), the paths and single files it may only read,
// and regexes for files next to them (Claude Code's ~/.claude.json and its
// atomic-rename temp files). An unknown runtime gets none.
func CLIState(rt, home, codexHome string) (rw, ro, roFiles, patterns []string) {
	h := func(p string) string { return filepath.Join(home, p) }
	switch rt {
	case cli.Claude:
		rw = []string{h(".claude"), h(".claude.json"), h(".local/share/claude"), h(".local/state/claude"), h(".cache/claude"),
			h("Library/Caches/claude-cli-nodejs"), h(".config/claude")}
		patterns = []string{"^" + regexp.QuoteMeta(h(".claude.json")) + `\..*$`}
	case cli.Codex:
		rw = []string{codexHome}
	case cli.OpenCode:
		rw = []string{h(".local/share/opencode"), h(".config/opencode"), h(".cache/opencode"), h(".local/state/opencode")}
		ro = []string{h(".opencode")}
	}
	return
}

// OwnerConfig are the paths inside a CLI's state (CLIState) that a run may
// read but not change: settings, hooks, plugins, instructions and the CLI's
// own programs. The CLI follows them the next time its owner starts it,
// outside any sandbox. dirs are folders, files single files; some may not
// exist.
func OwnerConfig(rt, home, codexHome string) (dirs, files []string) {
	in := func(dir string, names ...string) (out []string) {
		for _, n := range names {
			out = append(out, filepath.Join(dir, n))
		}
		return out
	}
	switch rt {
	case cli.Claude:
		c := filepath.Join(home, ".claude")
		dirs = append(in(c, "agents", "commands", "hooks", "output-styles", "plugins", "rules", "scripts", "skills", "workflows"),
			filepath.Join(home, ".local/share/claude"), filepath.Join(home, ".config/claude"))
		// ~/.claude.json names MCP servers. Claude Code runs without
		// writing to it.
		files = append(in(c, "settings.json", "settings.local.json", "CLAUDE.md"), filepath.Join(home, ".claude.json"))
	case cli.Codex:
		dirs = in(codexHome, codexhome.OwnerDirs()...)
		files = in(codexHome, codexhome.OwnerFiles()...)
	case cli.OpenCode:
		c := filepath.Join(home, ".config/opencode")
		dirs = in(c, "agent", "agents", "command", "commands", "mode", "modes", "plugin", "plugins", "skill", "skills", "tool", "tools")
		files = in(c, "opencode.json", "opencode.jsonc", "config.json", "AGENTS.md")
	}
	return dirs, files
}

// Toolchains are home paths shell commands commonly need: Git settings,
// language toolchains and installed tools (read only), and build caches
// (read and write).
func Toolchains(home string) (ro, rw []string) {
	h := func(p string) string { return filepath.Join(home, p) }
	ro = []string{h(".gitconfig"), h(".config/git"), h(".gitignore_global"), h(".local/bin"), h("go"), h(".cargo"), h(".rustup"),
		h(".nvm"), h(".bun"), h(".deno"), h(".pyenv"), h(".rbenv"), h(".volta"), h(".local/share/mise"), h(".swiftpm")}
	rw = []string{h("Library/Caches/go-build"), h("go/pkg/mod"), h(".npm"), h(".cache/pip"), h(".cache/uv"), h(".cargo/registry"),
		h("Library/Caches/org.swift.swiftpm"), h("Library/Developer/Xcode/DerivedData")}
	return ro, rw
}

// Wrap returns cmd's command line inside the outer sandbox; mech is what
// OuterSandbox reported. cmd itself is not changed.
//
// For bubblewrap it first looks for existing files that Deny matches, within
// limits (depth 8, 50,000 entries, 3 seconds per folder), and masks those: a
// denied file beyond the limits, or created later, is not masked. Seatbelt
// matches the patterns themselves and has no such gap.
func (j *Jail) Wrap(mech string, cmd *Command) (*Command, error) {
	out := *cmd
	switch mech {
	case "seatbelt":
		out.Bin = SandboxExec
		out.Args = append([]string{"-p", j.Seatbelt(), cmd.Bin}, cmd.Args...)
	case "bwrap":
		bw, err := exec.LookPath("bwrap")
		if err != nil {
			return nil, err
		}
		var denied, noWrite []string
		for _, d := range j.denyRoots() {
			denied = append(denied, j.notAllowed(ScanDenied(d, j.Deny, 8, 50000, 3*time.Second))...)
		}
		kept := slices.Concat(j.NoWrite, j.Frozen)
		var roots []string
		for i, g := range kept {
			// A folder itself, not what is in it now: nothing can be added.
			kept[i] = strings.TrimSuffix(g, "/**")
			// Look in the folder before the first wildcard.
			lit, _, _ := strings.Cut(g, "*")
			if d := filepath.Dir(lit + "x"); j.bound(d) && !slices.Contains(roots, d) {
				roots = append(roots, d)
			}
		}
		for _, d := range roots {
			noWrite = append(noWrite, j.notAllowed(ScanDenied(d, kept, 8, 50000, 3*time.Second))...)
		}
		j.makeOwnerConfig()
		in := *j
		in.ReadOnly = slices.Concat(noWrite, j.ReadOnly)
		args := in.Bwrap(denied)
		if cmd.Dir != "" {
			args = append(args, "--chdir", cmd.Dir)
		}
		out.Bin = bw
		out.Args = append(append(args, "--", cmd.Bin), cmd.Args...)
	default:
		return nil, fmt.Errorf("unknown outer sandbox %q", mech)
	}
	return &out, nil
}

// makeOwnerConfig makes the missing settings files and folders among
// OwnerConfig, empty: bubblewrap can only keep what exists read-only, and a
// run could make the others itself.
func (j *Jail) makeOwnerConfig() {
	for _, p := range j.ownerDirs {
		if d := filepath.Dir(p); j.bound(d) && exists(d) && !exists(p) {
			_ = os.Mkdir(p, 0o700)
		}
	}
	for _, p := range j.ownerFiles {
		body := ""
		switch filepath.Ext(p) {
		case ".json":
			body = "{}\n"
		case ".toml":
		default:
			continue
		}
		if d := filepath.Dir(p); !j.bound(d) || !exists(d) {
			continue
		}
		if f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
			_, _ = f.WriteString(body)
			f.Close()
		}
	}
}

// notAllowed drops the paths Allow covers.
func (j *Jail) notAllowed(paths []string) []string {
	if len(j.Allow) == 0 {
		return paths
	}
	m := NewGlobs(j.Allow)
	var out []string
	for _, p := range paths {
		if !m.Match(p) {
			out = append(out, p)
		}
	}
	return out
}

// denyRoots are the RW directories (workspace, scratch) the deny list can
// match in, for bwrap's up-front masking.
func (j *Jail) denyRoots() []string {
	var out []string
	for _, p := range j.RW {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			out = append(out, p)
		}
	}
	return out
}

// ScanDenied lists existing paths under dir that the deny globs match
// (directories once, not their contents), stopping quietly at maxDepth,
// maxEntries and budget. It skips node_modules.
func ScanDenied(dir string, deny []string, maxDepth, maxEntries int, budget time.Duration) []string {
	m := NewGlobs(deny)
	var out []string
	start := time.Now()
	n := 0
	base := strings.Count(filepath.Clean(dir), string(filepath.Separator))
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if n++; n > maxEntries || time.Since(start) > budget {
			return filepath.SkipAll
		}
		if m.Match(p) {
			out = append(out, p)
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() && (d.Name() == "node_modules" || strings.Count(p, string(filepath.Separator))-base >= maxDepth) {
			return filepath.SkipDir
		}
		return nil
	})
	return out
}

// withCanonical adds, for each existing path, the path macOS reports for
// it when that differs (a hard-linked or symlinked dotfile): Seatbelt
// matches that one.
func withCanonical(paths []string) []string {
	out := slices.Clone(paths)
	for _, p := range paths {
		if c := canonicalPath(p); c != "" && c != p && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

// checkoutRules are the outer sandbox's rules for one of the owner's
// checkouts, applied in order: frozen are never writable (the
// checkout, working tree and .git alike); shared, inside .git, are
// writable again, because linked worktrees keep their objects, branches,
// reflogs and own HEAD and index there (packed-refs and its lock, for
// branch updates, only under Seatbelt); pinned, inside shared, are never
// writable: the stash, the checkout's HEAD reflog and its checked-out
// branch, whose move would change the owner's working tree under it.
// .git/config and .git/hooks stay frozen.
func checkoutRules(checkout string) (frozen, shared, pinned []string) {
	frozen = []string{checkout}
	g := filepath.Join(checkout, ".git")
	if fi, err := os.Stat(g); err != nil || !fi.IsDir() {
		return frozen, nil, nil // not a main checkout: all of it stays frozen
	}
	for _, d := range []string{"objects", "refs", "logs", "worktrees", "packed-refs", "packed-refs.lock"} {
		shared = append(shared, filepath.Join(g, d))
	}
	pinned = []string{filepath.Join(g, "refs", "stash"), filepath.Join(g, "refs", "stash.lock"),
		filepath.Join(g, "logs", "refs", "stash"), filepath.Join(g, "logs", "HEAD")}
	if b, err := os.ReadFile(filepath.Join(g, "HEAD")); err == nil {
		if ref, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "ref: "); ok && strings.HasPrefix(ref, "refs/heads/") && !strings.Contains(ref, "..") {
			pinned = append(pinned, filepath.Join(g, ref), filepath.Join(g, ref+".lock"), filepath.Join(g, "logs", ref))
		}
	}
	return frozen, shared, pinned
}
