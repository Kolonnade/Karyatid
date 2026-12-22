package confine

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Kolonnade/Karyatid/cli"
)

// envBase are passed to every CLI: what a shell and a login (Keychain, OAuth
// files under $HOME) need, and nothing secret.
var envBase = []string{
	"HOME", "USER", "LOGNAME", "SHELL", "PATH", "TMPDIR", "TERM", "TZ", "LANG",
	"__CF_USER_TEXT_ENCODING",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
}

// envBasePrefix are passed to every CLI by prefix.
var envBasePrefix = []string{"LC_", "XDG_"}

// envRuntime are what each CLI needs to reach its model provider: its own
// settings and credentials, and nothing for the other CLIs. Names ending in
// "_" are prefixes.
var envRuntime = map[string][]string{
	cli.Claude:   {"ANTHROPIC_", "CLAUDE_CODE_", "CLAUDE_CONFIG_DIR", "DISABLE_TELEMETRY", "DISABLE_AUTOUPDATER"},
	cli.Codex:    {"OPENAI_", "CODEX_HOME", "CODEX_SANDBOX_", "AZURE_OPENAI_"},
	cli.OpenCode: {"OPENCODE_", "OPENROUTER_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "LMSTUDIO_", "LM_STUDIO_", "OLLAMA_HOST"},
}

// Cloud credentials Claude Code needs only when it is set up to use Bedrock
// or Vertex (CLAUDE_CODE_USE_BEDROCK / CLAUDE_CODE_USE_VERTEX).
var (
	envBedrock = []string{"AWS_"}
	envVertex  = []string{"GOOGLE_", "GCLOUD_", "CLOUDSDK_", "CLOUD_ML_REGION", "VERTEX_"}
)

// envDrop are never passed through, because the caller sets OpenCode's
// permissions itself: OPENCODE_CONFIG_CONTENT carries them, and an inherited
// OPENCODE_PERMISSION would be merged over them. EnvOptions.Drop adds the
// caller's own names.
var envDrop = []string{"OPENCODE_CONFIG_CONTENT", "OPENCODE_PERMISSION"}

// envSession are the variables an interactive agent session sets for what
// it starts: Claude Code's cross-session messaging socket and token, its
// session and process ids, and Codex's and OpenCode's equivalents. A program
// started from inside such a session inherits them; passing them on would
// let a confined run, fed untrusted text, message the person's own sessions.
// They are never passed, whatever EnvOptions says. Names ending in "_" are prefixes.
var envSession = []string{
	"CLAUDE_CODE_MESSAGING_", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_CHILD_", "CLAUDE_CODE_SESSION_ATTENDED",
	"CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_EXECPATH", "CLAUDECODE", "CLAUDE_PID",
	"CODEX_SESSION_ID", "CODEX_THREAD_ID", "CODEX_TOOL_CALL_ID",
	"OPENCODE", "OPENCODE_PID", "OPENCODE_SERVER_",
}

// SessionVar reports whether name is a variable an interactive Claude Code,
// Codex or OpenCode session sets for its children (see envSession).
func SessionVar(name string) bool { return matchAny(name, envSession) }

// SessionVars lists the names in environ that SessionVar matches, sorted.
func SessionVars(environ []string) []string {
	var out []string
	for _, kv := range environ {
		if k, _, _ := strings.Cut(kv, "="); SessionVar(k) && !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

var secretNameRE = regexp.MustCompile(`(?i)(KEY|TOKEN|SECRET|PASSW|PWD|CREDENTIAL|AUTH|COOKIE|SESSION|PRIVATE|CERT)`)

// secretPrefixes are variables that grant access to other systems even
// when their names look harmless (AWS_PROFILE, GITHUB_*, SSH_AUTH_SOCK).
var secretPrefixes = []string{"AWS_", "GITHUB_", "GH_", "GITLAB_", "GOOGLE_", "GCLOUD_", "AZURE_", "SSH_", "GPG_", "NPM_", "DOCKER_", "KUBE", "VAULT_", "DATABASE_", "PG", "MYSQL_", "REDIS_", "STRIPE_", "SLACK_"}

// SecretName reports whether an environment variable's name suggests it
// grants access to something: such variables pass to a CLI only through
// EnvOptions.Pass with Full, or EnvOptions.Agent.
func SecretName(name string) bool {
	if secretNameRE.MatchString(name) {
		return true
	}
	for _, p := range secretPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// EnvOptions says which variables a CLI gets.
type EnvOptions struct {
	// Runtime picks the provider variables (see package cli); "" means every
	// runtime's, for detecting the CLIs, which runs no agent. An unknown one
	// gets none.
	Runtime string
	// Extra are more names to pass. Those that look secret (SecretName) are
	// left out all the same.
	Extra []string
	// Pass are names to pass, secret or not, only when Full is set: for runs
	// that have full access to the machine anyway.
	Pass []string
	Full bool
	// Agent are names this run's agent was granted, secret or not. Check
	// them with CheckAgentEnv when they are configured.
	Agent []string
	// Drop are the calling app's own names, never passed whatever the fields
	// above say: its API key, its server's URL, the variable that carries a
	// run's token. A name here that ends in "_" is a prefix.
	Drop []string
}

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// CheckAgentEnv vets a name for EnvOptions.Agent. secret says that whoever
// granted it knows it is a secret: a name that looks like one is refused
// without it. The names in drop (EnvOptions.Drop) and an interactive agent
// session's own variables can never be granted.
func CheckAgentEnv(name string, secret bool, drop ...string) error {
	switch {
	case !envNameRE.MatchString(name):
		return fmt.Errorf("%q is not an environment variable name", name)
	case dropped(name, drop):
		return fmt.Errorf("%s is reserved and is never passed to agents", name)
	case SessionVar(name):
		return fmt.Errorf("%s belongs to an interactive agent session and is never passed to agents", name)
	case !secret && secretNameRE.MatchString(name):
		return fmt.Errorf("%s looks like a secret; grant it as a secret if this agent really needs it", name)
	}
	return nil
}

// dropped reports whether name is never passed: built in, or the caller's.
func dropped(name string, drop []string) bool {
	return slices.Contains(envDrop, name) || matchAny(name, drop)
}

func matchAny(k string, names []string) bool {
	for _, n := range names {
		if strings.HasSuffix(n, "_") && strings.HasPrefix(k, n) || k == n {
			return true
		}
	}
	return false
}

// CleanEnv filters environ down to what a CLI needs. Everything else,
// including cloud and Git credentials, SSH agents, other tools' API keys and
// a parent agent session's variables, is dropped.
func CleanEnv(environ []string, o EnvOptions) []string {
	allow := slices.Clone(envBase)
	for _, p := range envBasePrefix {
		allow = append(allow, p)
	}
	rts := cli.AllRuntimes
	if o.Runtime != "" {
		rts = []string{o.Runtime}
	}
	for _, rt := range rts {
		allow = append(allow, envRuntime[rt]...)
	}
	if slices.Contains(rts, cli.Claude) {
		for _, kv := range environ {
			if v, ok := strings.CutPrefix(kv, "CLAUDE_CODE_USE_BEDROCK="); ok && truthy(v) {
				allow = append(allow, envBedrock...)
			}
			if v, ok := strings.CutPrefix(kv, "CLAUDE_CODE_USE_VERTEX="); ok && truthy(v) {
				allow = append(allow, envVertex...)
			}
		}
	}
	for _, n := range o.Extra {
		if !SecretName(n) {
			allow = append(allow, n)
		}
	}
	if o.Full {
		allow = append(allow, o.Pass...)
	}
	for _, n := range o.Agent {
		if !dropped(n, o.Drop) {
			allow = append(allow, n)
		}
	}
	var out []string
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || dropped(k, o.Drop) || SessionVar(k) {
			continue
		}
		if matchAny(k, allow) {
			out = append(out, kv)
		}
	}
	return out
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
