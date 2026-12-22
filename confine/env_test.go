package confine

import (
	"slices"
	"strings"
	"testing"

	"github.com/Kolonnade/Karyatid/cli"
)

func TestCleanEnv(t *testing.T) {
	environ := []string{
		"HOME=/h", "PATH=/bin", "LC_ALL=C", "HTTPS_PROXY=http://p",
		"MYAPP_KEY=k", "MYAPP_RUN_TOKEN=old", "OPENCODE_CONFIG_CONTENT={}", "TERMINAL_PANE_ID=p",
		"AWS_PROFILE=x", "AWS_SECRET_ACCESS_KEY=s", "GITHUB_TOKEN=ghp_x", "STRIPE_API_KEY=sk", "SSH_AUTH_SOCK=/tmp/s",
		"ANTHROPIC_API_KEY=a", "CLAUDE_CODE_OAUTH_TOKEN=c", "OPENAI_API_KEY=o", "OPENROUTER_API_KEY=r",
		"MY_VAR=1", "MY_TOKEN=t",
	}
	got := CleanEnv(environ, EnvOptions{Runtime: cli.Claude, Extra: []string{"MY_VAR", "MY_TOKEN"}, Pass: []string{"GITHUB_TOKEN"}})
	want := []string{"HOME=/h", "PATH=/bin", "LC_ALL=C", "HTTPS_PROXY=http://p", "ANTHROPIC_API_KEY=a", "CLAUDE_CODE_OAUTH_TOKEN=c", "MY_VAR=1"}
	if !slices.Equal(got, want) {
		t.Errorf("claude workspace:\n got %q\nwant %q", got, want)
	}
	// Codex gets OpenAI's key, not Anthropic's.
	got = CleanEnv(environ, EnvOptions{Runtime: cli.Codex})
	if !slices.Contains(got, "OPENAI_API_KEY=o") || slices.Contains(got, "ANTHROPIC_API_KEY=a") {
		t.Errorf("codex: %q", got)
	}
	// Pass only reaches full access.
	got = CleanEnv(environ, EnvOptions{Runtime: cli.Claude, Pass: []string{"GITHUB_TOKEN"}, Full: true})
	if !slices.Contains(got, "GITHUB_TOKEN=ghp_x") || slices.Contains(got, "AWS_PROFILE=x") {
		t.Errorf("full with Pass: %q", got)
	}
	// Bedrock needs AWS credentials.
	got = CleanEnv(append(environ, "CLAUDE_CODE_USE_BEDROCK=1"), EnvOptions{Runtime: cli.Claude})
	if !slices.Contains(got, "AWS_PROFILE=x") || slices.Contains(got, "GITHUB_TOKEN=ghp_x") {
		t.Errorf("bedrock: %q", got)
	}
	for _, kv := range CleanEnv(environ, EnvOptions{}) {
		for _, bad := range []string{"MYAPP_", "OPENCODE_CONFIG_CONTENT", "AWS_", "GITHUB_", "SSH_AUTH_SOCK", "STRIPE_", "TERMINAL_"} {
			if strings.HasPrefix(kv, bad) {
				t.Errorf("detection env has %s", kv)
			}
		}
	}
}

func TestSecretName(t *testing.T) {
	for _, n := range []string{"GITHUB_TOKEN", "AWS_PROFILE", "STRIPE_API_KEY", "DB_PASSWORD", "SSH_AUTH_SOCK", "MY_SECRET"} {
		if !SecretName(n) {
			t.Errorf("%s should be secret", n)
		}
	}
	for _, n := range []string{"EDITOR", "GOPATH", "NODE_ENV", "JAVA_HOME"} {
		if SecretName(n) {
			t.Errorf("%s should not be secret", n)
		}
	}
}

func TestCheckAgentEnv(t *testing.T) {
	for _, c := range []struct {
		name   string
		secret bool
		ok     bool
	}{
		{"AWS_PROFILE", false, true},
		{"AWS_REGION", false, true},
		{"AWS_SECRET_ACCESS_KEY", false, false},
		{"AWS_SESSION_TOKEN", false, false},
		{"GITHUB_TOKEN", false, false},
		{"AWS_SECRET_ACCESS_KEY", true, true},
		{"MYAPP_KEY", true, false},
		{"MYAPP_URL", false, false},
		{"OPENCODE_PERMISSION", true, false},
		{"OTHERAPP_URL", false, true},
		{"BAD-NAME", false, false},
		{"", false, false},
	} {
		if err := CheckAgentEnv(c.name, c.secret, "MYAPP_KEY", "MYAPP_URL"); (err == nil) != c.ok {
			t.Errorf("CheckAgentEnv(%q, %v) = %v", c.name, c.secret, err)
		}
	}
}

// The caller's own names never pass, however they are asked for; without Drop a
// harmless-looking one would.
func TestCleanEnvDrop(t *testing.T) {
	environ := []string{"HOME=/h", "MYAPP_KEY=k", "MYAPP_URL=u", "RUN_REF=r", "OPENCODE_PERMISSION={}", "OPENCODE_CONFIG_CONTENT={}"}
	names := []string{"MYAPP_KEY", "MYAPP_URL", "RUN_REF", "OPENCODE_PERMISSION", "OPENCODE_CONFIG_CONTENT"}
	for _, rt := range append(slices.Clone(cli.AllRuntimes), "", "unknown") {
		got := CleanEnv(environ, EnvOptions{Runtime: rt, Extra: names, Pass: names, Full: true, Agent: names, Drop: []string{"MYAPP_", "RUN_REF"}})
		if !slices.Equal(got, []string{"HOME=/h"}) {
			t.Errorf("%q: %q", rt, got)
		}
	}
	if got := CleanEnv(environ, EnvOptions{Extra: names}); !slices.Equal(got, []string{"HOME=/h", "MYAPP_URL=u", "RUN_REF=r"}) {
		t.Errorf("without Drop: %q", got)
	}
}
