package runtime

import (
	"strings"
	"testing"

	"github.com/Kolonnade/Karyatid/cli"
)

func TestPromptIsNeverAnOption(t *testing.T) {
	for _, rt := range []string{cli.Codex, cli.OpenCode} {
		inv, err := Build(rt, "/nonexistent/"+rt, &Job{ID: "1", Prompt: "--help me", WorkDir: t.TempDir(), StateDir: t.TempDir(), Env: []string{"PATH=/bin"}})
		if err != nil {
			t.Logf("%s: %v", rt, err)
			continue
		}
		if last := inv.Args[len(inv.Args)-1]; strings.HasPrefix(last, "-") || !strings.Contains(last, "--help me") {
			t.Errorf("%s: prompt argument %q", rt, last)
		}
	}
	if promptArg("plain") != "plain" || strings.HasPrefix(promptArg("-x"), "-") {
		t.Error("promptArg")
	}
}
