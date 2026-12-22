// Package cli names the coding-agent command-line tools Karyatid knows.
//
// The names are also the tools' executable names, and the keys every other
// package uses where behaviour differs between the tools.
package cli

// The runtimes, by the name of their executable.
const (
	// Claude is Anthropic's Claude Code.
	Claude = "claude"
	// Codex is OpenAI's Codex CLI.
	Codex = "codex"
	// OpenCode is the OpenCode CLI.
	OpenCode = "opencode"
)

// AllRuntimes is every runtime the module knows, in a stable order. Treat it
// as read-only.
var AllRuntimes = []string{Claude, Codex, OpenCode}
