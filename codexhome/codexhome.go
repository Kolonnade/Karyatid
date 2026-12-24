// Package codexhome gives Codex a private CODEX_HOME that shares the user's
// sign-in, settings and sessions, but not their global instructions.
package codexhome

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Dir is the user's CODEX_HOME: from env, else (env nil) this process's own
// environment, else ~/.codex under home.
func Dir(home string, env []string) string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "CODEX_HOME="); ok && v != "" {
			return v
		}
	}
	if env == nil {
		if v := os.Getenv("CODEX_HOME"); v != "" {
			return v
		}
	}
	return filepath.Join(home, ".codex")
}

// skip are the files of the user's CODEX_HOME that a mirror leaves out: the
// user's own global instructions, which are not the agent's.
var skip = []string{"AGENTS.md", "AGENTS.override.md"}

// OwnerFiles and OwnerDirs are the names in a CODEX_HOME that tell Codex what
// to run and follow: settings, hooks, instructions, plugins, programs. A run
// must not change the user's, so confine keeps them read-only and a mirror
// never copies one back.
func OwnerFiles() []string {
	return []string{"config.toml", "hooks.json", "AGENTS.md", "AGENTS.override.md"}
}

// OwnerDirs are the folders among them (see OwnerFiles).
func OwnerDirs() []string {
	return []string{"computer-use", "packages", "plugins", "prompts", "rules", "skills"}
}

func ownerName(n string) bool {
	eq := func(o string) bool { return strings.EqualFold(o, n) }
	return slices.ContainsFunc(OwnerFiles(), eq) || slices.ContainsFunc(OwnerDirs(), eq)
}

// Mirror is a folder of symlinks to everything in the user's CODEX_HOME but
// its global AGENTS.md. Codex, run with CODEX_HOME set to Dir, keeps its login,
// settings, sessions and caches, and files the caller writes for a run (a Codex
// profile) go to the mirror and never to the user's own folder.
//
// The caller serializes Link and Relink for one Dir.
type Mirror struct {
	// Real is the user's CODEX_HOME (see Dir). It need not exist: the mirror
	// is then empty.
	Real string
	// Dir is the mirror's folder. It belongs to the mirror: an entry with the
	// name of one in Real is replaced by a link.
	Dir string
	// Sweep are file name patterns (filepath.Match) of the files the caller
	// writes to Dir for a run, such as "myapp-run-*.config.toml". Link removes
	// those a crash has left behind for more than a day.
	Sweep []string
}

// Link makes the mirror, or repairs it. Call it before each run.
func (m Mirror) Link() error {
	real, dir := m.Real, m.Dir
	if real == "" || dir == "" {
		return errors.New("codexhome: a mirror needs both Real and Dir")
	}
	if same(real, dir) {
		// Replacing entries by links to themselves would destroy them.
		return errors.New("codexhome: the mirror can't be the user's own CODEX_HOME")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	ents, _ := os.ReadDir(real)
	m.sweep()
	want := map[string]bool{}
	for _, e := range ents {
		n := e.Name()
		if slices.Contains(skip, n) {
			continue
		}
		want[n] = true
		link, target := filepath.Join(dir, n), filepath.Join(real, n)
		if cur, err := os.Readlink(link); err == nil && cur == target {
			continue
		}
		if fi, err := os.Lstat(link); err == nil && fi.Mode()&os.ModeSymlink == 0 {
			// Codex replaced a link with a file (an atomic rewrite, e.g. a
			// refreshed auth.json): copy it back to the user's home.
			if !ownerName(n) {
				syncBack(link, target)
			}
		}
		os.RemoveAll(link)
		if err := os.Symlink(target, link); err != nil {
			return err
		}
	}
	// Drop links to entries that are gone, any skipped file, and settings a
	// run made that the user has none of.
	cur, _ := os.ReadDir(dir)
	for _, e := range cur {
		if !want[e.Name()] && (e.Type()&os.ModeSymlink != 0 || ownerName(e.Name())) || slices.Contains(skip, e.Name()) {
			os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
	return nil
}

func same(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	x, err := os.Stat(a)
	if err != nil {
		return false
	}
	y, err := os.Stat(b)
	return err == nil && os.SameFile(x, y)
}

// sweep removes regular files that match Sweep and are more than a day old.
func (m Mirror) sweep() {
	ents, _ := os.ReadDir(m.Dir)
	for _, e := range ents {
		if !slices.ContainsFunc(m.Sweep, func(p string) bool { ok, _ := filepath.Match(p, e.Name()); return ok }) {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() && time.Since(fi.ModTime()) > 24*time.Hour {
			os.Remove(filepath.Join(m.Dir, e.Name()))
		}
	}
}

// syncBack copies a regular file Codex wrote into the mirror over the
// user's original, if it is newer, atomically.
func syncBack(from, to string) {
	fi, err := os.Stat(from)
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	if ti, err := os.Stat(to); err == nil && !fi.ModTime().After(ti.ModTime()) {
		return
	}
	b, err := os.ReadFile(from)
	if err != nil {
		return
	}
	tmp := to + ".karyatid.tmp"
	if os.WriteFile(tmp, b, fi.Mode().Perm()) == nil {
		os.Rename(tmp, to)
	}
}

// Relink repairs the mirror after a run. Codex replaces files atomically, which
// turns a link into a file: a sign-in token it refreshed is then only in the
// mirror until Relink copies it to the user's CODEX_HOME. With no mirror (Dir is
// Real) it does nothing.
func (m Mirror) Relink() error {
	if m.Dir == m.Real {
		return nil
	}
	return m.Link()
}
