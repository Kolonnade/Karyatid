package codexhome

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMirror(t *testing.T) {
	real, dir := t.TempDir(), filepath.Join(t.TempDir(), ".codex-home")
	for _, f := range []string{"AGENTS.md", "auth.json", "config.toml"} {
		os.WriteFile(filepath.Join(real, f), []byte(f), 0o600)
	}
	os.MkdirAll(filepath.Join(real, "sessions"), 0o700)
	m := Mirror{Real: real, Dir: dir, Sweep: []string{"myapp-run-*.config.toml"}}
	if err := m.Link(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"auth.json", "config.toml", "sessions"} {
		if l, err := os.Readlink(filepath.Join(dir, f)); err != nil || l != filepath.Join(real, f) {
			t.Errorf("%s: %q %v", f, l, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "AGENTS.md")); err == nil {
		t.Error("the user's global AGENTS.md is visible")
	}
	// Codex rewrote auth.json atomically (replacing the link): copy back.
	os.Remove(filepath.Join(dir, "auth.json"))
	os.WriteFile(filepath.Join(dir, "auth.json"), []byte("refreshed"), 0o600)
	future := time.Now().Add(time.Minute)
	os.Chtimes(filepath.Join(dir, "auth.json"), future, future)
	if err := m.Relink(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(real, "auth.json")); string(b) != "refreshed" {
		t.Errorf("auth.json not copied back: %q", b)
	}
	if l, _ := os.Readlink(filepath.Join(dir, "auth.json")); l != filepath.Join(real, "auth.json") {
		t.Error("auth.json not relinked")
	}
	// No CODEX_HOME: still a mirror (empty), where run profiles go.
	if err := (Mirror{Real: filepath.Join(real, "missing"), Dir: dir + "2"}).Link(); err != nil {
		t.Error(err)
	}
	if fi, err := os.Stat(dir + "2"); err != nil || !fi.IsDir() {
		t.Errorf("no mirror for a missing home: %v", err)
	}
	if _, err := os.Stat(filepath.Join(real, "missing")); err == nil {
		t.Error("created the user's CODEX_HOME")
	}
	// Run profiles survive relinking; a crashed run's day-old one is swept.
	live, stale := filepath.Join(dir, "myapp-run-a.config.toml"), filepath.Join(dir, "myapp-run-b.config.toml")
	os.WriteFile(live, nil, 0o600)
	os.WriteFile(stale, nil, 0o600)
	old := time.Now().Add(-25 * time.Hour)
	os.Chtimes(stale, old, old)
	if err := m.Relink(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(live); err != nil {
		t.Error("a live run's profile was removed")
	}
	if _, err := os.Stat(stale); err == nil {
		t.Error("a stale profile was kept")
	}
}

// A mirror of a folder onto itself would replace its files by links to
// themselves.
func TestMirrorRefusesRealHome(t *testing.T) {
	real := t.TempDir()
	auth := filepath.Join(real, "auth.json")
	os.WriteFile(auth, []byte("{}"), 0o600)
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{real, real + "/", alias, ""} {
		if err := (Mirror{Real: real, Dir: dir}).Link(); err == nil {
			t.Errorf("Dir %q accepted", dir)
		}
	}
	if err := (Mirror{Real: real, Dir: real}).Relink(); err != nil {
		t.Error(err)
	}
	if b, err := os.ReadFile(auth); err != nil || string(b) != "{}" {
		t.Errorf("auth.json: %q %v", b, err)
	}
}

func TestDir(t *testing.T) {
	t.Setenv("CODEX_HOME", "/from/process")
	for _, c := range []struct {
		env  []string
		want string
	}{
		{nil, "/from/process"},
		{[]string{}, filepath.Join("/h", ".codex")},
		{[]string{"CODEX_HOME="}, filepath.Join("/h", ".codex")},
		{[]string{"CODEX_HOME=/from/env"}, "/from/env"},
	} {
		if got := Dir("/h", c.env); got != c.want {
			t.Errorf("Dir(%q) = %q, want %q", c.env, got, c.want)
		}
	}
}

// What a run wrote over the user's settings, hooks or instructions, or added
// to them, stays out of the user's folder and out of the next run's; its
// refreshed sign-in is kept.
func TestMirrorKeepsOwnerSettings(t *testing.T) {
	real, dir := t.TempDir(), filepath.Join(t.TempDir(), "mirror")
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		later := time.Now().Add(time.Minute)
		os.Chtimes(p, later, later)
	}
	write(filepath.Join(real, "config.toml"), "owner")
	write(filepath.Join(real, "auth.json"), "old")
	m := Mirror{Real: real, Dir: dir}
	if err := m.Link(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"config.toml", "auth.json", "hooks.json", "skills/x/SKILL.md"} {
		os.Remove(filepath.Join(dir, n))
		write(filepath.Join(dir, n), "run")
		later := time.Now().Add(time.Hour)
		os.Chtimes(filepath.Join(dir, n), later, later)
	}
	if err := m.Relink(); err != nil {
		t.Fatal(err)
	}
	for n, want := range map[string]string{"config.toml": "owner", "auth.json": "run", "hooks.json": "", "skills/x/SKILL.md": ""} {
		for _, d := range []string{real, dir} {
			if b, _ := os.ReadFile(filepath.Join(d, n)); string(b) != want {
				t.Errorf("%s in %s: %q, want %q", n, d, b, want)
			}
		}
	}
}
