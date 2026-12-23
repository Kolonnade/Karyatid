package detect

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A CLI asked for its models must not start in the caller's folder, which
// for a service is the home folder: OpenCode opens and watches all of it.
func TestOutputRunsInAnEmptyFolder(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "cli")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\npwd -P\nls -A\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := (&Detector{}).output(context.Background(), 10*time.Second, bin, "models")
	if err != nil {
		t.Fatal(err)
	}
	wd, _ := os.Getwd()
	dir := string(b[:len(b)-1])
	if home, _ := os.UserHomeDir(); dir == wd || dir == home || filepath.Clean(dir) != dir {
		t.Fatalf("ran in %q", b) // more than one line: the folder wasn't empty
	}
	if _, err := os.Stat(dir); err == nil {
		t.Errorf("%s was left behind", dir)
	}
}
