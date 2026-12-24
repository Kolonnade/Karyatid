package confine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// A protected folder can't be moved aside to change or read what is in it,
// nor another put in its place.
func TestSeatbeltKeepsFolderNames(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	if _, err := OuterSandbox(context.Background()); err != nil {
		t.Skipf("no Seatbelt here: %v", err)
	}
	for _, c := range []struct {
		cmd  string
		want bool
	}{
		{"mv .git x && echo y >> x/config && mv x .git", false},
		{"mv .git/hooks h", false},
		{"mv .vscode v", false},
		{"mv .ssh q && cat q/id", false},
		{"mv ../AWS ../w && cat ../w/notes", false},
		{"mkdir g && echo y > g/config && mv g ../new/.git", false},
		{"mkdir g && ln -s $PWD/g ../new/.git", false},
		{"mv ../app ../app2 && echo y >> ../app2/.git/config", false},
		{"mv ../app ../app2 && mv ../app2 ../app", true},
		{"echo 'gitdir: x' > ../new/.git && rm ../new/.git", true},
		{"mkdir .git/refs/x && rmdir .git/refs/x && echo z > .git/HEAD.lock && mv .git/HEAD.lock .git/HEAD", true},
		{"mkdir -p src/a && mv src/a src/b && rm -r src", true},
	} {
		home, _ := filepath.EvalSymlinks(t.TempDir())
		ws := filepath.Join(home, "Developer")
		for _, f := range []string{"app/.git/config", "app/.git/HEAD", "app/.git/refs/r", "app/.git/hooks/h", "app/.vscode/tasks.json", "app/.ssh/id", "AWS/notes", "new/f"} {
			os.MkdirAll(filepath.Dir(filepath.Join(ws, f)), 0o700)
			os.WriteFile(filepath.Join(ws, f), []byte("S"), 0o600)
		}
		j := testJail(home, ws, filepath.Join(home, "scratch"))
		cmd := exec.Command(SandboxExec, "-p", j.Seatbelt(), "/bin/sh", "-c", c.cmd)
		cmd.Dir = filepath.Join(ws, "app")
		out, err := cmd.CombinedOutput()
		if (err == nil) != c.want {
			t.Errorf("%q: allowed=%v, want %v (%s)", c.cmd, err == nil, c.want, out)
		}
	}
}
