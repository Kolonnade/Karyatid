package runtime

import (
	"github.com/Kolonnade/Karyatid/confine"

	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Defaults for the names an app gives its MCP server.
const (
	// DefaultTokenEnv is the environment variable that carries the MCP
	// bearer to the CLI when Spec.TokenEnv (Job.TokenEnv) is empty. The
	// bearer never appears on a command line.
	DefaultTokenEnv = "KARYATID_MCP_TOKEN"
	// DefaultMCPName is the MCP server's name in the CLI's config when
	// Spec.MCPName (Job.MCPName) is empty.
	DefaultMCPName = "app"
)

// Job is everything needed to build one CLI invocation: a one-shot run
// (Build), or the settings a long-lived adapter takes over from one
// (Spec.Job).
type Job struct {
	// ID names the run. Codex's profile file carries it, so concurrent
	// runs that share a CODEX_HOME mirror must have different ids.
	ID string
	// Model and Effort are the CLI's own names ("" for its defaults).
	Model, Effort string
	// Access is AccessChat, AccessWorkspace or AccessFull. "" is
	// AccessChat, the least; anything else is an error.
	Access string
	// System is added to the CLI's system prompt, Prompt is the user
	// message.
	System, Prompt string

	// WorkDir is the folder the run works in.
	WorkDir string
	// StateDir holds per-run files (instructions, MCP config, last
	// message). It holds secrets: a private 0700 folder outside WorkDir.
	StateDir string
	// SessionID resumes an earlier CLI session ("" starts a new one).
	SessionID string

	// MCPURL is the app's MCP endpoint (streamable HTTP), the only MCP
	// server the CLI gets; "" gives it none. MCPSecret is the bearer it
	// wants. MCPName is the server's name in the CLI's config, which the
	// model sees as a prefix of its tools ("" for DefaultMCPName): letters,
	// digits, - and _. All its tools are pre-approved. Choose a name the
	// person whose CLI this is won't have used in their own config: Codex
	// merges two servers of one name.
	MCPURL, MCPSecret, MCPName string
	// TokenEnv is the environment variable that carries MCPSecret to
	// Codex and OpenCode ("" for DefaultTokenEnv). Whoever runs an
	// Invocation from Build must set it; the long-lived adapters do.
	TokenEnv string

	// CodexHome is the user's $CODEX_HOME (for disabling the user's own
	// MCP servers).
	CodexHome string
	// CodexEnvHome is the CODEX_HOME the CLI runs with: a mirror of
	// CodexHome (package codexhome). The run's Codex profile is written
	// there, never in the user's own CODEX_HOME.
	CodexEnvHome string

	// Scratch is the agent's private directory. It equals WorkDir unless
	// agents share a workspace.
	Scratch string
	// Deny are absolute globs the CLI's own file tools must refuse.
	Deny []string
	// HomeDeny are paths that are always denied, on top of the built-in
	// ones (.ssh, .aws, …): the app's own config folder, where its keys
	// are. Relative to Home, starting with ~/ or absolute. Give the outer
	// sandbox the same list (confine.Sandbox.DenyHome).
	HomeDeny []string
	// Outer is set when an outer sandbox confines the CLI; the CLI's own
	// sandbox is then turned off (Seatbelt cannot nest: a CLI that applies
	// its own Seatbelt profile inside another fails to start). Setting it
	// with no outer sandbox leaves the CLI unconfined.
	Outer bool
	// UnsandboxedShell lets OpenCode, which has no sandbox of its own, run
	// shell commands at AccessWorkspace without the outer sandbox. Without
	// it (and without Outer) that combination is an error.
	UnsandboxedShell bool
	// CodexNetwork gives Codex's sandbox network access.
	CodexNetwork bool
	// NetHosts are the hosts the CLI's own sandbox may reach (Claude Code,
	// without the outer sandbox).
	NetHosts []string
	// StartDir is where the CLI starts, when that isn't WorkDir: a
	// checkout inside the workspace, so the CLI loads that repository's
	// AGENTS.md or CLAUDE.md. WorkDir stays reachable as before.
	StartDir string
	// Skills is the owner's Claude Code skills folder (~/.claude/skills).
	// --restricted skips it, so chat and workspace runs load it as a
	// skills-only plugin instead. "" or a missing folder loads none.
	Skills string
	// Compact makes the session compact its context instead of growing
	// until it is full: the tokens at which it compacts, -1 for the CLI's
	// own choice, 0 for none (the default). Claude Code: --autocompact;
	// Codex: model_auto_compact_token_limit in the run's profile;
	// OpenCode: compaction.auto in its config (OpenCode compacts when the
	// model's context is full; it takes no size).
	Compact int64

	// Home is the owner's home folder and Env the run's environment after
	// the scrub: where OpenCode finds the owner's own configs, whose MCP
	// servers are turned off. OpenCodePlugins lets OpenCode load the
	// owner's plugins; without it a run starts with OPENCODE_PURE.
	Home            string
	Env             []string
	OpenCodePlugins bool
	// OpenCodeVersion is the installed OpenCode's version, such as
	// "2.6.7". Without it Build runs the executable with --version.
	OpenCodeVersion string
}

// MinCompact is the smallest context Claude Code compacts at
// (--autocompact takes at least 100k tokens); smaller sizes are raised to
// it.
const MinCompact = 100000

// Access levels: what the agent may do on this machine.
const (
	// AccessChat: file tools in the workspace, no shell and no web (Codex
	// cannot turn its shell off, so there it runs sandboxed).
	AccessChat = "chat"
	// AccessWorkspace: a shell and the web too, sandboxed.
	AccessWorkspace = "workspace"
	// AccessFull: no permission checks and no sandbox of the CLI's own.
	AccessFull = "full"
)

// access is the job's access level, checked by check.
func (j *Job) access() string {
	if j.Access == "" {
		return AccessChat
	}
	return j.Access
}

func (j *Job) mcpName() string { return orStr(j.MCPName, DefaultMCPName) }

func (j *Job) tokenEnv() string { return orStr(j.TokenEnv, DefaultTokenEnv) }

// envValue is the last value of name in env ("" when unset).
func envValue(env []string, name string) string {
	v := ""
	for _, kv := range env {
		if k, x, ok := strings.Cut(kv, "="); ok && k == name {
			v = x
		}
	}
	return v
}

func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

var (
	mcpNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
	envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// check refuses what would widen the CLI's rights by accident: an unknown
// access level, and names that would break out of the lists and config
// files they are written into.
func (j *Job) check() error {
	switch j.access() {
	case AccessChat, AccessWorkspace, AccessFull:
	default:
		return fmt.Errorf("runtime: unknown access level %q", j.Access)
	}
	if !mcpNameRE.MatchString(j.mcpName()) {
		return fmt.Errorf("runtime: MCP server name %q: want letters, digits, - and _", j.MCPName)
	}
	if !envNameRE.MatchString(j.tokenEnv()) {
		return fmt.Errorf("runtime: %q is not an environment variable name", j.TokenEnv)
	}
	return nil
}

func (j *Job) scratch() string {
	if j.Scratch != "" {
		return j.Scratch
	}
	return j.WorkDir
}

func (j *Job) shared() bool { return j.scratch() != j.WorkDir }

// start is the CLI's working directory.
func (j *Job) start() string {
	if j.StartDir != "" {
		return j.StartDir
	}
	return j.WorkDir
}

// extraDirs are the directories besides start() the CLI must reach: the
// workspace when the run starts in a checkout inside it, and the
// scratch directory of a shared workspace.
func (j *Job) extraDirs() []string {
	var d []string
	if j.start() != j.WorkDir {
		d = append(d, j.WorkDir)
	}
	if j.shared() {
		d = append(d, j.scratch())
	}
	return d
}

// claudeSettings is the --settings JSON: deny rules for the file tools,
// cross-session messaging refused, and, without the outer sandbox, Claude
// Code's own Bash sandbox. --settings adds to the owner's settings for this
// run only; their settings files are untouched.
func claudeSettings(j *Job, sandbox bool) string {
	var deny []string
	for _, g := range j.Deny {
		// Claude Code writes absolute paths in rules with a leading //.
		deny = append(deny, "Read(/"+g+")", "Edit(/"+g+")")
	}
	// A hosted agent takes no messages from the person's own Claude Code
	// sessions on this machine: it is reached only through its host.
	set := map[string]any{"crossSessionInbound": "refuse"}
	perms := map[string]any{}
	if len(deny) > 0 {
		perms["deny"] = deny
	}
	if extra := j.extraDirs(); len(extra) > 0 {
		// These are also passed with --add-dir. Reads
		// outside the working directories are refused by the sandbox
		// (outer, or Claude Code's own via denyRead), not by
		// blockReadsOutsideWorkingDirectories, which also refuses shell
		// commands that merely name /dev/null.
		perms["additionalDirectories"] = extra
	}
	if len(perms) > 0 {
		set["permissions"] = perms
	}
	if sandbox {
		sb := map[string]any{"enabled": true, "autoAllowBashIfSandboxed": true, "allowUnsandboxedCommands": false, "failIfUnavailable": true}
		fsys := map[string]any{"allowWrite": []string{j.WorkDir, j.scratch()}}
		var denyRead []string
		for _, p := range append(confine.AlwaysDeny(), j.HomeDeny...) {
			if !filepath.IsAbs(p) && !strings.HasPrefix(p, "~/") {
				p = "~/" + p
			}
			denyRead = append(denyRead, p)
		}
		denyRead = append(denyRead, j.Deny...)
		denyRead = append(denyRead, confine.SessionSocketDirs()...)
		fsys["denyRead"] = denyRead
		fsys["denyWrite"] = j.Deny
		sb["filesystem"] = fsys
		if len(j.NetHosts) > 0 {
			sb["network"] = map[string]any{"allowedDomains": j.NetHosts}
		}
		set["sandbox"] = sb
	}
	b, _ := json.Marshal(set)
	return string(b)
}

// Invocation is a command line ready to run.
type Invocation struct {
	// Command is what to run. Its Env is added to the scrubbed environment
	// (confine.CleanEnv).
	confine.Command
	// LastMessage is a file the CLI writes its final answer to (Codex).
	LastMessage string
	// Remove are files Build wrote outside StateDir, to delete once the
	// CLI exits (the run's Codex profile).
	Remove []string
}

// Claude Code tools per access level. Skill runs the owner's installed
// skills; a skill can only use the tools listed here. Agent runs subagents
// they run inside the same claude process, so the outer sandbox,
// the proxy, the env scrub and these tool lists apply to them unchanged.
var (
	claudeChatTools      = []string{"Read", "Write", "Edit", "Glob", "Grep", "Skill", "Agent"}
	claudeWorkspaceTools = []string{"Read", "Write", "Edit", "Glob", "Grep", "Bash", "WebFetch", "WebSearch", "Skill", "Agent"}
)

// claudeSkillsPlugin is the name of the plugin that carries the owner's
// skills; they show up as "user:<skill>".
const claudeSkillsPlugin = "user"

// claudeSkills makes a plugin in the run's state directory whose only
// content is the owner's skills folder, and returns its path ("" when there
// are no skills). --restricted ignores user settings, and with them
// ~/.claude/skills; a plugin made of skills alone loads them without the
// hooks, permission rules or MCP servers in the owner's settings.json.
func claudeSkills(j *Job) (string, error) {
	if j.Skills == "" {
		return "", nil
	}
	if fi, err := os.Stat(j.Skills); err != nil || !fi.IsDir() {
		return "", nil
	}
	dir := filepath.Join(j.StateDir, "skills-plugin")
	if err := os.MkdirAll(filepath.Join(dir, ".claude-plugin"), 0o700); err != nil {
		return "", err
	}
	manifest, _ := json.Marshal(map[string]string{"name": claudeSkillsPlugin, "description": "The owner's Claude Code skills"})
	if err := os.WriteFile(filepath.Join(dir, ".claude-plugin", "plugin.json"), manifest, 0o600); err != nil {
		return "", err
	}
	link := filepath.Join(dir, "skills")
	_ = os.Remove(link)
	if err := os.Symlink(j.Skills, link); err != nil {
		return "", err
	}
	return dir, nil
}

// Build returns the one-shot invocation for a job: `claude -p`, `codex exec`
// or `opencode run`. rt is cli.Claude, cli.Codex or cli.OpenCode, bin its
// executable. Set Job.TokenEnv's variable to Job.MCPSecret in the process's
// environment, and read the output with Parse.
func Build(rt, bin string, j *Job) (*Invocation, error) {
	if err := j.check(); err != nil {
		return nil, err
	}
	switch rt {
	case Claude:
		return buildClaude(bin, j)
	case Codex:
		return buildCodex(bin, j)
	case OpenCode:
		return buildOpenCode(bin, j)
	}
	return nil, fmt.Errorf("unknown runtime %q", rt)
}

// claudeMCPConfig writes Claude Code's MCP config to a 0600 file in the
// run's private state directory (never the workspace, never argv) and
// returns its path. The bearer is written literally: with
// CLAUDE_CODE_SUBPROCESS_ENV_SCRUB set, Claude Code no longer expands
// ${VARIABLE} in MCP headers. Delete the directory when the run ends.
func claudeMCPConfig(j *Job) (string, error) {
	servers := map[string]any{}
	if j.MCPURL != "" {
		servers[j.mcpName()] = map[string]any{
			"type": "http", "url": j.MCPURL,
			"headers": map[string]string{"Authorization": "Bearer " + j.MCPSecret},
		}
	}
	b, _ := json.Marshal(map[string]any{"mcpServers": servers})
	if err := os.MkdirAll(j.StateDir, 0o700); err != nil {
		return "", err
	}
	p := filepath.Join(j.StateDir, "mcp.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return "", err
	}
	return p, os.Chmod(p, 0o600)
}

func buildClaude(bin string, j *Job) (*Invocation, error) {
	inv := &Invocation{Command: confine.Command{Bin: bin, Dir: j.start()}}
	// stream-json (which needs --verbose with -p) prints an event per step,
	// so the host sees progress; the result event is the reply.
	// --forward-subagent-text adds subagents' text and thinking to the
	// stream, marked with parent_tool_use_id like their tool calls, so the
	// steps show which subagent does what.
	a := []string{"-p", j.Prompt, "--output-format", "stream-json", "--verbose", "--forward-subagent-text"}
	if m := strings.TrimSpace(j.Model); m != "" {
		a = append(a, "--model", m)
	}
	if e := strings.TrimSpace(j.Effort); e != "" {
		a = append(a, "--effort", e)
	}
	if j.SessionID != "" {
		a = append(a, "--resume", j.SessionID)
	}
	switch {
	case j.Compact > 0:
		a = append(a, "--autocompact", strconv.FormatInt(max(j.Compact, MinCompact), 10))
	case j.Compact < 0:
		a = append(a, "--autocompact", "auto")
	}
	for _, d := range j.extraDirs() {
		a = append(a, "--add-dir", d)
	}
	// --strict-mcp-config: this server only, none of the owner's.
	mcp, err := claudeMCPConfig(j)
	if err != nil {
		return nil, err
	}
	a = append(a, "--strict-mcp-config", "--mcp-config", mcp)
	if j.System != "" {
		a = append(a, "--append-system-prompt", j.System)
	}
	if acc := j.access(); acc == AccessChat || acc == AccessWorkspace {
		plug, err := claudeSkills(j)
		if err != nil {
			return nil, err
		}
		if plug != "" {
			a = append(a, "--plugin-dir", plug)
		}
	}
	allowed := func(tools []string) []string {
		if j.MCPURL == "" {
			return tools
		}
		return append(slices.Clone(tools), "mcp__"+j.mcpName())
	}
	switch j.access() {
	case AccessChat:
		a = append(a, "--restricted",
			"--tools", strings.Join(claudeChatTools, ","),
			"--allowedTools", strings.Join(allowed(claudeChatTools), ","),
			"--settings", claudeSettings(j, false),
			"--permission-mode", "dontAsk", "--permission-prompts", "none")
	case AccessWorkspace:
		a = append(a, "--restricted",
			"--tools", strings.Join(claudeWorkspaceTools, ","),
			"--allowedTools", strings.Join(allowed(claudeWorkspaceTools), ","),
			"--settings", claudeSettings(j, !j.Outer),
			"--permission-mode", "dontAsk", "--permission-prompts", "none")
	case AccessFull:
		a = append(a, "--dangerously-skip-permissions", "--settings", claudeSettings(j, false))
	}
	if j.access() != AccessFull {
		// Keep Claude Code's own provider credentials out of the shell
		// commands it runs.
		inv.Env = append(inv.Env, "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1")
	}
	inv.Env = append(inv.Env, claudeSubagentModelEnv(j.Model)...)
	inv.Args = a
	return inv, nil
}

// claudeSubagentModelEnv keeps every subagent on the run's model.
// Without it a built-in type picks its own (statusline-setup runs on
// Sonnet in a Haiku run) and the model may pass the Agent tool a costlier
// "model". CLAUDE_CODE_SUBAGENT_MODEL alone is only a default that neither
// overrides; with CLAUDE_CODE_SUBAGENT_MODEL_FORCE both are overridden, and
// FORCE alone pins subagents to the session's model when the agent names
// none. The owner picks an agent's model, so this holds at every access.
//
// Remote isolation needs no setting here: --restricted (chat and
// workspace) makes Claude Code refuse isolation "remote" and run the
// subagent locally, inside the sandbox and proxy. Full access doesn't pass
// --restricted, so there a subagent can start a cloud session: the owner's
// choice, like the rest of full access.
func claudeSubagentModelEnv(model string) []string {
	env := []string{"CLAUDE_CODE_SUBAGENT_MODEL_FORCE=1"}
	if m := strings.TrimSpace(model); m != "" {
		env = append(env, "CLAUDE_CODE_SUBAGENT_MODEL="+m)
	}
	return env
}

// tomlString quotes s as a TOML basic string (JSON's escapes are valid TOML).
func tomlString(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSpace(b.String())
}

var codexServerRE = regexp.MustCompile(`^\s*\[mcp_servers\.("?)([A-Za-z0-9_-]+)("?)\]\s*$`)

// codexUserMCPServers lists the MCP servers in the user's Codex config, so
// they can be turned off: an agent gets the app's tools only. own is the
// app's server's name, left out.
func codexUserMCPServers(codexHome, own string) []string {
	if codexHome == "" {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(codexHome, "config.toml"))
	if err != nil {
		return nil
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		m := codexServerRE.FindStringSubmatch(sc.Text())
		if m != nil && m[2] != own && !slices.Contains(out, m[2]) {
			out = append(out, m[2])
		}
	}
	return out
}

// codexProfilePrefix starts every profile file's name.
const codexProfilePrefix = "karyatid-run-"

// CodexProfileGlob matches the profile files Build writes in
// Job.CodexEnvHome. Put it in codexhome.Mirror.Sweep, so profiles a
// crashed process left behind are removed when the mirror is linked again.
const CodexProfileGlob = codexProfilePrefix + "*.config.toml"

// codexProfileName is the run's Codex profile (codex -p NAME layers
// $CODEX_HOME/NAME.config.toml on the user's config.toml), one per run so
// concurrent runs sharing the mirror don't overwrite each other's.
func codexProfileName(runID string) string {
	var b strings.Builder
	for _, r := range runID {
		if r < 128 && (r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return codexProfilePrefix + b.String()
}

// codexProfile is the run's settings as a Codex config layer, not as
// -c key=value arguments, which codex-cli 0.177 deprecates.
// The bearer token stays in the environment variable it names.
func codexProfile(j *Job) string {
	var b strings.Builder
	line := func(k, v string) { fmt.Fprintf(&b, "%s = %s\n", k, v) }
	if e := strings.TrimSpace(j.Effort); e != "" {
		line("model_reasoning_effort", tomlString(e))
	}
	if j.System != "" {
		line("developer_instructions", tomlString(j.System))
	}
	if j.Compact > 0 {
		// Without it Codex compacts near the model's own window.
		line("model_auto_compact_token_limit", strconv.FormatInt(j.Compact, 10))
	}
	sandboxed := !(j.Outer || j.access() == AccessFull)
	if sandboxed && j.SessionID != "" {
		// exec resume has no -s.
		line("sandbox_mode", tomlString("workspace-write"))
	}
	if sandboxed {
		extra := j.extraDirs()
		if len(extra) > 0 || j.CodexNetwork {
			b.WriteString("\n[sandbox_workspace_write]\n")
		}
		if len(extra) > 0 {
			roots, _ := json.Marshal(extra)
			line("writable_roots", string(roots))
		}
		if j.CodexNetwork {
			line("network_access", "true")
		}
	}
	own := ""
	if j.MCPURL != "" {
		own = j.mcpName()
		fmt.Fprintf(&b, "\n[mcp_servers.%s]\n", tomlKey(own))
		line("url", tomlString(j.MCPURL))
		line("bearer_token_env_var", tomlString(j.tokenEnv()))
		// exec mode never asks, so MCP calls that need approval fail; the
		// app's own tools are pre-approved (only this server's).
		line("default_tools_approval_mode", tomlString("approve"))
	}
	// An agent gets the app's tools only.
	for _, s := range codexUserMCPServers(j.CodexHome, own) {
		fmt.Fprintf(&b, "\n[mcp_servers.%s]\nenabled = false\n", tomlKey(s))
	}
	return b.String()
}

// tomlKey quotes a table key unless it is bare (letters, digits, - and _).
func tomlKey(k string) string {
	for _, r := range k {
		if !(r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return tomlString(k)
		}
	}
	return k
}

func buildCodex(bin string, j *Job) (*Invocation, error) {
	inv := &Invocation{Command: confine.Command{Bin: bin, Dir: j.start()}, LastMessage: filepath.Join(j.StateDir, "last-message.txt")}
	// The run's settings go in a profile in the mirror of CODEX_HOME,
	// layered on the user's config.toml for this run only.
	if j.CodexEnvHome == "" {
		return nil, errors.New("codex: no CODEX_HOME for the run's profile")
	}
	if err := os.MkdirAll(j.CodexEnvHome, 0o700); err != nil {
		return nil, err
	}
	profile := codexProfileName(j.ID)
	pf := filepath.Join(j.CodexEnvHome, profile+".config.toml")
	if err := os.WriteFile(pf, []byte(codexProfile(j)), 0o600); err != nil {
		return nil, fmt.Errorf("writing the Codex profile: %w", err)
	}
	inv.Remove = append(inv.Remove, pf)
	// -p is an exec option: before "resume", which has none of its own.
	a := []string{"exec", "-p", profile}
	if j.SessionID != "" {
		a = append(a, "resume")
	}
	a = append(a, "--json", "--skip-git-repo-check", "-o", inv.LastMessage)
	if j.SessionID == "" {
		a = append(a, "-C", j.start())
	}
	if m := strings.TrimSpace(j.Model); m != "" {
		a = append(a, "-m", m)
	}
	switch {
	case j.Outer || j.access() == AccessFull:
		// Under the outer sandbox Codex's own Seatbelt sandbox cannot
		// start (no nesting); the outer one confines files and network.
		a = append(a, "--dangerously-bypass-approvals-and-sandbox")
	case j.SessionID == "":
		// Codex cannot turn its shell off; chat gets the same sandbox
		// (writes only in the work directory and scratch). A resumed
		// run gets sandbox_mode from the profile.
		a = append(a, "-s", "workspace-write")
	}
	if j.SessionID != "" {
		a = append(a, j.SessionID, promptArg(j.Prompt))
	} else {
		a = append(a, promptArg(j.Prompt))
	}
	inv.Args = a
	return inv, nil
}

func buildOpenCode(bin string, j *Job) (*Invocation, error) {
	if j.access() == AccessWorkspace && !j.Outer && !j.UnsandboxedShell {
		return nil, errors.New("opencode: it has no sandbox of its own, so workspace access needs the outer sandbox (Outer) or UnsandboxedShell; use chat access for no shell")
	}
	version := j.OpenCodeVersion
	if version == "" {
		var err error
		if version, err = openCodeVersion(bin, j.Env); err != nil {
			return nil, err
		}
	}
	major, err := openCodeMajor(version)
	if err != nil {
		return nil, err
	}
	if major == 2 {
		return buildOpenCode2(bin, j)
	}
	inv := &Invocation{Command: confine.Command{Bin: bin, Dir: j.start()}}
	servers := map[string]any{}
	own := ""
	if j.MCPURL != "" {
		own = j.mcpName()
		servers[own] = map[string]any{
			"type": "remote", "url": j.MCPURL, "enabled": true,
			"headers": map[string]string{"Authorization": "Bearer {env:" + j.tokenEnv() + "}"},
		}
	}
	cfg := map[string]any{"$schema": "https://opencode.ai/config.json", "mcp": servers}
	// An agent gets the app's tools only: OpenCode merges this
	// config over the owner's own (global, project, OPENCODE_CONFIG…), so
	// every MCP server they define is turned off by name.
	for _, name := range openCodeUserMCPServers(j, own) {
		servers[name] = map[string]any{"enabled": false}
	}
	if j.Compact != 0 {
		// On whatever the owner's own config says.
		cfg["compaction"] = map[string]any{"auto": true}
	}
	if j.System != "" {
		p := filepath.Join(j.StateDir, "instructions.md")
		if err := os.WriteFile(p, []byte(j.System+"\n"), 0o600); err != nil {
			return nil, err
		}
		cfg["instructions"] = []string{p}
	}
	a := []string{"run", "--format", "json", "--dir", j.start()}
	// Files outside the workspace: only the agent's scratch directory.
	var external any = "deny"
	if extra := j.extraDirs(); len(extra) > 0 {
		m := map[string]string{"*": "deny"}
		for _, d := range extra {
			m[d], m[d+"/*"], m[d+"/**"] = "allow", "allow", "allow"
		}
		external = m
	}
	fileRule := func() any {
		if len(j.Deny) == 0 {
			return "allow"
		}
		m := map[string]string{"*": "allow"}
		for _, g := range j.Deny {
			m[g] = "deny"
		}
		return m
	}
	// OpenCode's task tool runs its subagents (explore, general), allowed
	// by its defaults. They inherit these rules (opencode agent list shows
	// it) and run in this process, under the same outer
	// sandbox and proxy. An explicit "task" rule here would also apply to
	// OpenCode's internal agents (compaction, title), so there is none.
	switch j.access() {
	case AccessChat:
		cfg["permission"] = map[string]any{"read": fileRule(), "edit": fileRule(), "bash": "deny", "webfetch": "deny", "external_directory": external}
	case AccessWorkspace:
		// OpenCode has no sandbox of its own: see the check above.
		cfg["permission"] = map[string]any{"read": fileRule(), "edit": fileRule(), "bash": "allow", "webfetch": "allow", "external_directory": external}
		a = append(a, "--auto")
	case AccessFull:
		cfg["permission"] = map[string]any{"read": fileRule(), "edit": fileRule(), "bash": "allow", "webfetch": "allow", "external_directory": "allow"}
		a = append(a, "--auto")
	}
	if m := strings.TrimSpace(j.Model); m != "" {
		a = append(a, "-m", m)
	}
	if e := strings.TrimSpace(j.Effort); e != "" {
		a = append(a, "--variant", e)
	}
	if j.SessionID != "" {
		a = append(a, "-s", j.SessionID)
	}
	a = append(a, promptArg(j.Prompt))
	b, _ := json.Marshal(cfg)
	inv.Env = append(inv.Env, "OPENCODE_CONFIG_CONTENT="+string(b))
	if !j.OpenCodePlugins {
		// The owner's plugins (their config's plugin list, plugins/
		// folders) run inside OpenCode with its rights: not unless asked.
		inv.Env = append(inv.Env, "OPENCODE_PURE=1")
	}
	inv.Args = a
	return inv, nil
}

// openCodeConfigFiles are the OpenCode config files a run started in dir
// would merge (OpenCode 1.19.5's Config.loadInstanceState): the global
// folder ($XDG_CONFIG_HOME/opencode, else ~/.config/opencode), the file
// OPENCODE_CONFIG names, opencode.json(c) and .opencode/ in dir and the
// folders above it, ~/.opencode, and OPENCODE_CONFIG_DIR. Remote configs
// (an organization's, a .well-known one) can't be read here.
func openCodeConfigFiles(j *Job) []string {
	var out []string
	add := func(dir string, names ...string) {
		if dir == "" {
			return
		}
		for _, n := range names {
			out = append(out, filepath.Join(dir, n))
		}
	}
	both := []string{"opencode.json", "opencode.jsonc"}
	cfgHome := envValue(j.Env, "XDG_CONFIG_HOME")
	if cfgHome == "" && j.Home != "" {
		cfgHome = filepath.Join(j.Home, ".config")
	}
	if cfgHome != "" {
		add(filepath.Join(cfgHome, "opencode"), "config.json", "opencode.json", "opencode.jsonc")
	}
	if f := envValue(j.Env, "OPENCODE_CONFIG"); f != "" {
		out = append(out, f)
	}
	for dir := j.start(); dir != "" && filepath.IsAbs(dir); {
		add(dir, both...)
		add(filepath.Join(dir, ".opencode"), both...)
		up := filepath.Dir(dir)
		if up == dir {
			break
		}
		dir = up
	}
	if j.Home != "" {
		add(filepath.Join(j.Home, ".opencode"), both...)
	}
	add(envValue(j.Env, "OPENCODE_CONFIG_DIR"), both...)
	return out
}

// openCodeUserMCPServers lists the MCP servers the owner's OpenCode
// configs define (openCodeConfigFiles), sorted. own is the app's server's
// name, left out.
func openCodeUserMCPServers(j *Job, own string) []string {
	var out []string
	for _, f := range openCodeConfigFiles(j) {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var c struct {
			MCP map[string]json.RawMessage `json:"mcp"`
		}
		if json.Unmarshal(jsoncToJSON(b), &c) != nil {
			continue
		}
		var v2 map[string]json.RawMessage // OpenCode 2: mcp.servers
		if json.Unmarshal(c.MCP["servers"], &v2) == nil && v2["type"] == nil {
			delete(c.MCP, "servers")
			delete(c.MCP, "timeout")
			maps.Copy(c.MCP, v2)
		}
		for name := range c.MCP {
			if name != own && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	slices.Sort(out)
	return out
}

// jsoncToJSON strips JSONC's comments and trailing commas, which
// OpenCode's config files may have.
func jsoncToJSON(b []byte) []byte {
	out := make([]byte, 0, len(b))
	inStr, esc := false, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			out = append(out, c)
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch {
		case c == '"':
			inStr = true
			out = append(out, c)
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for i < len(b) && b[i] != '\n' {
				i++
			}
			if i < len(b) {
				out = append(out, '\n')
			}
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			i += 2
			for i+1 < len(b) && !(b[i] == '*' && b[i+1] == '/') {
				i++
			}
			i++
		case c == ']' || c == '}':
			// Drop a comma before it (and the space between).
			j := len(out) - 1
			for j >= 0 && (out[j] == ' ' || out[j] == '\t' || out[j] == '\n' || out[j] == '\r') {
				j--
			}
			if j >= 0 && out[j] == ',' {
				out = append(out[:j], out[j+1:]...)
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out
}

// openCodeServerEnv is what an `opencode serve` gets on top of the scrubbed
// environment: the scrub drops OPENCODE_SERVER_* and
// OPENCODE_CONFIG_CONTENT, so the server's password and config are set
// here, after it. Without the password the server runs with no auth at
// all: the adapter also checks that a request without it gets 401 before
// it uses the server.
func openCodeServerEnv(password, config string, plugins bool) []string {
	env := []string{"OPENCODE_SERVER_PASSWORD=" + password, "OPENCODE_CONFIG_CONTENT=" + config}
	if !plugins {
		env = append(env, "OPENCODE_PURE=1")
	}
	return env
}

// promptArg is a prompt as a positional argument. The text can be anybody's,
// so one that starts with a dash gets a line break first: the CLI must not
// read it as an option.
func promptArg(p string) string {
	if strings.HasPrefix(p, "-") {
		return "\n" + p
	}
	return p
}
