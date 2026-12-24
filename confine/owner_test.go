package confine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Kolonnade/Karyatid/cli"
)

// A run can't change what its CLI does the next time the owner starts it, nor
// anything else read-only by moving a folder above it (0013, 0014).
func TestRunKeepsOwnerConfig(t *testing.T) {
	mech, err := OuterSandbox(context.Background())
	if err != nil {
		t.Skipf("no outer sandbox here: %v", err)
	}
	for _, c := range []struct {
		rt, cmd string
		want    bool
	}{
		{cli.Claude, "echo x > .claude/settings.json", false},
		{cli.Claude, "echo x > .claude/settings.local.json", false},
		{cli.Claude, "echo x > n && mv n .claude/settings.json", false},
		{cli.Claude, "mkdir -p .claude/hooks && echo x > .claude/hooks/h", false},
		{cli.Claude, "echo x > .claude/plugins/p", false},
		{cli.Claude, "echo x > .local/share/claude/versions/1", false},
		{cli.Claude, "mv .claude .claude.json.x && echo x > .claude.json.x/settings.json", false},
		{cli.Claude, "mv .claude/plugins .claude/q", false},
		{cli.Claude, "echo x > .claude.json", false},
		{cli.Claude, "echo x > .claude.json.t && mv .claude.json.t .claude.json", false},
		{cli.Claude, "cat .claude/settings.json && echo x > .claude/history.jsonl && mkdir -p .claude/projects/p && echo x > .claude/projects/p/s", true},
		{cli.Codex, "echo x >> .codex/config.toml", false},
		{cli.Codex, "echo x > .codex/hooks.json", false},
		{cli.Codex, "echo x > .codex/auth.json && mkdir -p .codex/sessions/1", true},
		{cli.OpenCode, "echo x > .config/opencode/opencode.json", false},
		{cli.OpenCode, "echo x > .config/opencode/plugin/p.js", false},
		{cli.OpenCode, "echo x > .local/share/opencode/auth.json", true},
		// An approved script, and a checkout, below a folder that isn't protected.
		{cli.Claude, "echo x > Developer/app/tools/deploy.sh", false},
		{cli.Claude, "mv Developer/app/tools Developer/app/t && echo x > Developer/app/t/deploy.sh", false},
		{cli.Claude, "mv Developer/repos Developer/r && echo x > Developer/r/own/main.go", false},
		{cli.Claude, "mkdir Developer/app/src && mv Developer/app/src Developer/app/s && echo x > Developer/app/s/a", true},
		// Files that run code later, in a shared workspace.
		{cli.Claude, "echo x > Developer/app/.git/hooks/pre-commit", false},
		{cli.Claude, "echo x >> Developer/app/.git/config", false},
		{cli.Claude, "echo x > Developer/app/.git/HEAD", true},
	} {
		home, _ := filepath.EvalSymlinks(t.TempDir())
		for _, f := range []string{".claude.json", ".claude/settings.json", ".claude/plugins/p", ".local/share/claude/versions/1", ".codex/config.toml",
			".config/opencode/opencode.json", ".local/share/opencode/x", "Developer/app/tools/deploy.sh", "Developer/repos/own/main.go",
			"Developer/app/.git/config", "Developer/app/.git/HEAD", "Developer/app/.git/hooks/h"} {
			os.MkdirAll(filepath.Dir(filepath.Join(home, f)), 0o700)
			os.WriteFile(filepath.Join(home, f), []byte("S\n"), 0o600)
		}
		scratch := filepath.Join(home, "scratch")
		os.Mkdir(scratch, 0o700)
		s := &Sandbox{Mech: mech, Runtime: c.rt, Home: home, CodexHome: filepath.Join(home, ".codex"), Work: filepath.Join(home, "Developer"),
			Scratch: scratch, Shared: true, Hosts: []string{"*"}, Checkouts: []string{filepath.Join(home, "Developer/repos/own")}}
		j := s.Jail()
		j.ReadOnly = append(j.ReadOnly, filepath.Join(home, "Developer/app/tools/deploy.sh"))
		w, err := j.Wrap(mech, &Command{Bin: "/bin/sh", Args: []string{"-c", "cd " + home + " && " + c.cmd}})
		if err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(w.Bin, w.Args...).CombinedOutput()
		if (err == nil) != c.want {
			t.Errorf("%s %q: allowed=%v, want %v (%s)", c.rt, c.cmd, err == nil, c.want, out)
		}
	}
}
