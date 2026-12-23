package runtime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Kolonnade/Karyatid/confine"
	"github.com/Kolonnade/Karyatid/redact"
)

// Steps: a CLI's tool calls become short, redacted one-line status steps,
// safe to show to people who may not see the agent's files. They never hold
// file contents, command outputs, reasoning text, tokens or denied paths.

const (
	maxStepTextRunes = 120
	maxStepPathRunes = 70
	maxStepCmdRunes  = 60
)

// Step is one short, safe one-line status step.
type Step struct {
	// Text is the line: "Reading main.go".
	Text string `json:"text"`
	// Tool is the tool's short name: "read", "bash".
	Tool string    `json:"tool,omitempty"`
	At   time.Time `json:"at"`
}

// StepSanitizer trims paths relative to the run's workspace, enforces the
// workspace deny list and secret redaction, and strips credentials from
// commands and URLs.
type StepSanitizer struct {
	StartDir string
	WorkDir  string
	Scratch  string
	Home     string
	// Redactor finds secrets in what a step would show (nil:
	// redact.Redact). Give it the app's own key format (redact.New).
	Redactor *redact.Redactor
	homeDeny []string // home-relative paths always denied
	deny     confine.Globs
	relDeny  confine.Globs
}

// NewStepSanitizer builds a sanitizer for a run's directories and deny
// patterns (absolute globs). homeDeny are paths denied besides
// confine.AlwaysDeny, relative to home, starting with ~/ or absolute: the
// app's own config folder.
func NewStepSanitizer(startDir, workDir, scratch, home string, denyPatterns, homeDeny []string) *StepSanitizer {
	s := &StepSanitizer{
		StartDir: cleanReal(startDir),
		WorkDir:  cleanReal(workDir),
		Scratch:  cleanReal(scratch),
		Home:     cleanReal(home),
		homeDeny: confine.AlwaysDeny(),
	}
	var allDeny []string
	allDeny = append(allDeny, denyPatterns...)
	for _, p := range homeDeny {
		p = strings.TrimPrefix(p, "~/")
		if filepath.IsAbs(p) {
			allDeny = append(allDeny, p, p+"/**")
			continue
		}
		s.homeDeny = append(s.homeDeny, p)
	}
	if s.Home != "" {
		for _, p := range s.homeDeny {
			allDeny = append(allDeny, filepath.Join(s.Home, p))
		}
	}
	if len(allDeny) > 0 {
		s.deny = confine.NewGlobs(allDeny)
	}
	// Match default secret globs against relative paths too (e.g. ".env",
	// "AWS/Secrets.md", ".ssh/id_rsa") even when WorkDir is empty.
	var relPatterns []string
	for _, g := range confine.DefaultWorkspaceDeny() {
		relPatterns = append(relPatterns, "/"+strings.TrimPrefix(g, "./"))
	}
	for _, p := range s.homeDeny {
		relPatterns = append(relPatterns, "/**/"+p, "/**/"+p+"/**")
	}
	s.relDeny = confine.NewGlobs(relPatterns)
	return s
}

// redact finds and replaces secrets in text.
func (s *StepSanitizer) redact(text string) (string, []string) {
	if s != nil && s.Redactor != nil {
		return s.Redactor.Redact(text)
	}
	return redact.Redact(text)
}

func cleanReal(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Clean(r)
	}
	return filepath.Clean(p)
}

// IsDeniedPath reports whether raw names a secret or denied file/directory.
func (s *StepSanitizer) IsDeniedPath(raw string) bool {
	p := strings.TrimSpace(strings.Trim(raw, `"'`))
	if p == "" {
		return false
	}
	if blockedFile(p) {
		return true
	}
	// Check every path component for the home paths always denied (like
	// .ssh, .aws, .gnupg, Library/Keychains).
	slashed := filepath.ToSlash(p)
	lower := strings.ToLower(slashed)
	homeDeny := confine.AlwaysDeny()
	if s != nil {
		homeDeny = s.homeDeny
	}
	for _, d := range homeDeny {
		dl := strings.ToLower(d)
		if lower == dl || strings.HasPrefix(lower, dl+"/") || strings.Contains(lower, "/"+dl+"/") || strings.HasSuffix(lower, "/"+dl) {
			return true
		}
	}
	if s == nil {
		return false
	}
	if s.relDeny.Match("/" + strings.TrimPrefix(slashed, "/")) {
		return true
	}
	expanded := confine.ExpandHome(p, s.Home)
	if filepath.IsAbs(expanded) {
		c := filepath.Clean(expanded)
		if s.deny.Match(c) {
			return true
		}
		if r := cleanReal(c); r != c && s.deny.Match(r) {
			return true
		}
	} else {
		for _, base := range []string{s.StartDir, s.WorkDir, s.Scratch} {
			if base == "" {
				continue
			}
			c := filepath.Clean(filepath.Join(base, expanded))
			if s.deny.Match(c) {
				return true
			}
		}
	}
	return false
}

// SafePath returns a short workspace-relative path for display, or "" if
// the path is denied, contains a secret, or lies outside the workspace.
func (s *StepSanitizer) SafePath(raw string) string {
	p := strings.TrimSpace(strings.Trim(raw, `"'`))
	if p == "" {
		return ""
	}
	if s.IsDeniedPath(p) {
		return ""
	}
	if _, kinds := s.redact(p); len(kinds) > 0 {
		return ""
	}
	if strings.HasPrefix(p, "~") {
		if s != nil && s.Home != "" {
			p = confine.ExpandHome(p, s.Home)
		} else {
			return ""
		}
	}
	if filepath.IsAbs(p) {
		clean := filepath.Clean(p)
		real := cleanReal(clean)
		rel := ""
		if s != nil {
			for _, base := range []string{s.StartDir, s.WorkDir, s.Scratch} {
				if base == "" {
					continue
				}
				for _, cand := range []string{clean, real} {
					if r, err := filepath.Rel(base, cand); err == nil && r != "." && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)) && !filepath.IsAbs(r) {
						rel = filepath.ToSlash(r)
						break
					}
				}
				if rel != "" {
					break
				}
			}
		}
		if rel == "" {
			// Outside workspace/scratch: never expose home dir or external paths.
			return ""
		}
		p = rel
	} else {
		p = filepath.ToSlash(filepath.Clean(p))
		if p == "." || p == ".." || strings.HasPrefix(p, "../") {
			return ""
		}
	}
	if s.IsDeniedPath(p) {
		return ""
	}
	return trimPath(p, maxStepPathRunes)
}

func trimPath(p string, maxRunes int) string {
	if utf8.RuneCountInString(p) <= maxRunes {
		return p
	}
	rs := []rune(p)
	tail := string(rs[len(rs)-(maxRunes-1):])
	if i := strings.IndexByte(tail, '/'); i >= 0 && i < len(tail)-1 {
		return "…" + tail[i:]
	}
	return "…" + tail
}

// SafeHost returns only the hostname of a URL (never userinfo, path tokens
// or query strings).
func (s *StepSanitizer) SafeHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	host := u.Hostname()
	if _, kinds := s.redact(host); len(kinds) > 0 {
		return ""
	}
	return excerpt(host, 60)
}

var sensitiveFlags = map[string]bool{
	"--header": true, "-u": true, "--user": true,
	"--token": true, "--api-key": true, "--apikey": true, "--key": true,
	"--password": true, "--passwd": true, "--pass": true, "--secret": true,
	"--auth": true, "--bearer": true, "-p": true,
	"-d": true, "--data": true, "--data-raw": true, "--data-binary": true, "--data-urlencode": true,
	"--form": true, "-e": true, "--env": true,
}

func isSensitiveSeparateFlag(arg string) bool {
	if arg == "-H" || arg == "-F" {
		return true
	}
	return sensitiveFlags[strings.ToLower(arg)]
}

// isJoinedSensitiveShortFlag catches short flags with values glued directly
// onto the flag, such as `mysql -pS3cret` or `curl -HAuthorization:...`.
func isJoinedSensitiveShortFlag(arg string) bool {
	if len(arg) <= 2 || arg[0] != '-' || arg[1] == '-' {
		return false
	}
	switch arg[1] {
	case 'H', 'p', 'u', 'd', 'F', 'e':
		return true
	}
	return false
}

func sensitiveFlagPrefix(arg string) bool {
	lower := strings.ToLower(arg)
	if !strings.HasPrefix(lower, "-") {
		return false
	}
	name, _, hasEq := strings.Cut(lower, "=")
	if !hasEq {
		return false
	}
	if sensitiveFlags[name] {
		return true
	}
	for _, word := range []string{"token", "secret", "pass", "key", "auth", "cred", "header"} {
		if strings.Contains(name, word) {
			return true
		}
	}
	return false
}

// SafeCommand returns a short, redacted summary of a shell command's first
// command name and up to a few safe arguments, stripping shell wrappers,
// pipelines, env assignments, secrets, URL credentials/queries, home paths
// and denied paths.
func (s *StepSanitizer) SafeCommand(raw string) string {
	cmd := strings.TrimSpace(raw)
	if cmd == "" {
		return ""
	}
	cmd = unwrapShell(cmd)
	cmd = firstCommand(cmd)
	toks := splitShellWords(cmd)
	// Skip leading ENV=VAL assignments.
	for len(toks) > 0 && isEnvAssign(toks[0]) {
		toks = toks[1:]
	}
	if len(toks) == 0 {
		return ""
	}
	bin := toks[0]
	if strings.Contains(bin, "/") {
		bin = filepath.Base(bin)
	}
	if s.IsDeniedPath(bin) || bin == "" {
		return ""
	}
	if _, kinds := s.redact(bin); len(kinds) > 0 {
		return ""
	}
	parts := []string{bin}
	skipNext := false
	for _, arg := range toks[1:] {
		if len(parts) >= 4 {
			break
		}
		if skipNext {
			skipNext = false
			continue
		}
		if arg == "" {
			continue
		}
		if isSensitiveSeparateFlag(arg) {
			skipNext = true
			continue
		}
		if isJoinedSensitiveShortFlag(arg) || sensitiveFlagPrefix(arg) || isEnvAssign(arg) {
			continue
		}
		// Strip URL credentials, path tokens and query strings before redaction
		// so a safe hostname still shows without leaking credentials/tokens.
		if strings.Contains(arg, "://") {
			if h := s.SafeHost(arg); h != "" {
				parts = append(parts, h)
			}
			continue
		}
		// Never expose denied paths or secrets in command args.
		if s.IsDeniedPath(arg) {
			continue
		}
		if _, kinds := s.redact(arg); len(kinds) > 0 {
			continue
		}
		// Shorten absolute/home paths to workspace-relative, or drop if outside.
		if strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "~") {
			if rel := s.SafePath(arg); rel != "" {
				parts = append(parts, rel)
			}
			continue
		}
		// Drop long opaque tokens / base64 blobs.
		if len(arg) > 36 && !strings.Contains(arg, "/") {
			continue
		}
		parts = append(parts, arg)
	}
	out := strings.Join(parts, " ")
	out, _ = s.redact(out)
	out = oneLine(out)
	if utf8.RuneCountInString(out) > maxStepCmdRunes {
		out = string([]rune(out)[:maxStepCmdRunes-1]) + "…"
	}
	return out
}

// unwrapShell strips a leading `/bin/zsh -lc '...'` or `bash -c "..."`
// wrapper (as Codex emits for command_execution).
func unwrapShell(s string) string {
	toks := splitShellWords(s)
	if len(toks) < 3 {
		return s
	}
	base := filepath.Base(toks[0])
	switch base {
	case "sh", "bash", "zsh", "dash", "fish":
	default:
		return s
	}
	for i := 1; i < len(toks)-1; i++ {
		f := toks[i]
		if f == "-c" || f == "-lc" || f == "-cl" {
			return toks[i+1]
		}
	}
	return s
}

// firstCommand returns the portion of s before the first unquoted command
// separator (newline, &&, ||, ;, |, >, <, backtick, $().
func firstCommand(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '\n', '\r', ';', '|', '>', '<', '`':
			return strings.TrimSpace(s[:i])
		case '&':
			return strings.TrimSpace(s[:i])
		case '$':
			if i+1 < len(s) && s[i+1] == '(' {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return strings.TrimSpace(s)
}

func splitShellWords(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	inWord := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if c == quote {
				quote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			inWord = true
		case ' ', '\t', '\n', '\r':
			if inWord {
				out = append(out, cur.String())
				cur.Reset()
				inWord = false
			}
		case '\\':
			if i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				inWord = true
			}
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		out = append(out, cur.String())
	}
	return out
}

func isEnvAssign(tok string) bool {
	k, _, ok := strings.Cut(tok, "=")
	if !ok || k == "" || strings.HasPrefix(k, "-") {
		return false
	}
	for i, r := range k {
		if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_' || (i > 0 && r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

func (e *StepExtractor) finalizeStep(text, tool string, now time.Time) (Step, bool) {
	text = oneLine(text)
	if text == "" {
		return Step{}, false
	}
	text, _ = e.San.redact(text)
	if utf8.RuneCountInString(text) > maxStepTextRunes {
		text = string([]rune(text)[:maxStepTextRunes-1]) + "…"
	}
	tool = oneLine(tool)
	if utf8.RuneCountInString(tool) > 40 {
		tool = string([]rune(tool)[:40])
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return Step{Text: text, Tool: tool, At: now.UTC()}, true
}

// formatToolStep turns a tool name and JSON input map into a safe one-line
// step. It never reads file contents, patches, command outputs or secrets.
func (e *StepExtractor) formatToolStep(tool string, input map[string]json.RawMessage) (Step, bool) {
	san, now := e.San, e.now()
	rawTool := strings.TrimSpace(tool)
	if rawTool == "" {
		return Step{}, false
	}
	lower := strings.ToLower(rawTool)
	if name, ok := e.cutMCPName(lower); ok {
		text := e.label(e.mcpName(), name)
		if text == "" {
			text = "Calling " + name
		}
		return e.finalizeStep(text, name, now)
	}
	if text := e.label("", lower); text != "" {
		return e.finalizeStep(text, lower, now)
	}

	pathArg := func() string {
		for _, k := range []string{"file_path", "filePath", "path", "target_file"} {
			if v := str(input, k); v != "" {
				return san.SafePath(v)
			}
		}
		return ""
	}

	switch lower {
	case "read", "view", "cat":
		if p := pathArg(); p != "" {
			return e.finalizeStep("Reading "+p, "read", now)
		}
		return e.finalizeStep("Reading file", "read", now)
	case "edit", "multiedit", "apply_patch", "patch":
		if p := pathArg(); p != "" {
			return e.finalizeStep("Editing "+p, "edit", now)
		}
		return e.finalizeStep("Editing file", "edit", now)
	case "write", "create":
		if p := pathArg(); p != "" {
			return e.finalizeStep("Writing "+p, "write", now)
		}
		return e.finalizeStep("Writing file", "write", now)
	case "glob", "find", "list", "ls":
		if p := pathArg(); p != "" {
			return e.finalizeStep("Listing "+p, "glob", now)
		}
		return e.finalizeStep("Finding files", "glob", now)
	case "grep", "search", "ripgrep":
		if p := pathArg(); p != "" {
			return e.finalizeStep("Searching "+p, "grep", now)
		}
		return e.finalizeStep("Searching code", "grep", now)
	case "bash", "shell", "exec", "command_execution", "terminal":
		cmd := str(input, "command")
		if cmd == "" {
			cmd = str(input, "cmd")
		}
		if safe := san.SafeCommand(cmd); safe != "" {
			return e.finalizeStep("Running "+safe, "bash", now)
		}
		return e.finalizeStep("Running command", "bash", now)
	case "webfetch", "web_fetch", "fetch":
		if h := san.SafeHost(str(input, "url")); h != "" {
			return e.finalizeStep("Fetching "+h, "webfetch", now)
		}
		return e.finalizeStep("Fetching web page", "webfetch", now)
	case "websearch", "web_search":
		return e.finalizeStep("Searching the web", "websearch", now)
	case "skill":
		if sk := strings.TrimSpace(str(input, "skill")); sk != "" && len(sk) <= 40 && !strings.ContainsAny(sk, " \t\r\n/") {
			return e.finalizeStep("Loading skill "+sk, "skill", now)
		}
		return e.finalizeStep("Loading skill", "skill", now)
	case "task", "agent", "subagent":
		return e.finalizeStep("Running subagent", "agent", now)
	case "todowrite", "todo_write":
		return e.finalizeStep("Updating plan", "todo", now)
	default:
		// Generic tool: show tool name only, never raw arguments.
		clean := strings.TrimPrefix(rawTool, "mcp__")
		return e.finalizeStep("Calling "+clean, clean, now)
	}
}

// cutMCPName is the bare name of a tool of the app's MCP server. The
// CLIs prefix the server's name in their own ways: Claude Code
// mcp__app__search, OpenCode app_search, Codex app:search or app/search.
func (e *StepExtractor) cutMCPName(lower string) (string, bool) {
	server := strings.ToLower(e.mcpName())
	for _, pfx := range []string{"mcp__" + server + "__", server + "_", server + ":", server + "/"} {
		if strings.HasPrefix(lower, pfx) && len(lower) > len(pfx) {
			return strings.TrimPrefix(lower, pfx), true
		}
	}
	return "", false
}

func (e *StepExtractor) mcpName() string { return orStr(e.MCPName, DefaultMCPName) }

func (e *StepExtractor) label(server, tool string) string {
	if e.Label == nil {
		return ""
	}
	return e.Label(server, tool)
}

// StepExtractor turns one runtime's stdout JSON lines into deduplicated,
// redacted Steps. Calls must not overlap.
type StepExtractor struct {
	// Runtime is the CLI whose stream Feed reads.
	Runtime string
	// San redacts paths and commands.
	San *StepSanitizer
	// Now is the clock (nil: time.Now).
	Now func() time.Time
	// MCPName is the app's MCP server's name ("" for DefaultMCPName), so
	// its tools are recognized under each CLI's prefix.
	MCPName string
	// Label names a tool call in the app's words ("Searching the wiki"),
	// or returns "" for the default. For the app's own MCP tools server is
	// MCPName and tool the bare name, in lower case; any other tool comes
	// with server "" and its full name, before the built-in wording. nil
	// labels nothing. Its text is redacted and shortened like any step's.
	Label func(server, tool string) string
	seen  map[string]bool
	// subagents numbers each subagent by the id of the tool call that
	// started it (Claude's Agent, OpenCode's task), in order.
	subagents map[string]int
}

// subagentNum is the number of the subagent started by tool call id,
// giving it the next number the first time.
func (e *StepExtractor) subagentNum(id string) int {
	if e.subagents == nil {
		e.subagents = map[string]int{}
	}
	if n, ok := e.subagents[id]; ok {
		return n
	}
	n := len(e.subagents) + 1
	if id != "" {
		e.subagents[id] = n
	}
	return n
}

// subagentType is a subagent's type ("general-purpose", "Explore") when
// it is a plain name, else "". It is never free text from the model.
func subagentType(input map[string]json.RawMessage) string {
	t := strings.TrimSpace(str(input, "subagent_type"))
	if t == "" || len(t) > 30 {
		return ""
	}
	for _, r := range t {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return ""
		}
	}
	return t
}

// subagentStep is the step for a tool call that starts a subagent:
// "Starting subagent 2 (general-purpose)". verb is "Starting", or "Ran"
// for a runtime that reports the call only when it has finished.
func (e *StepExtractor) subagentStep(verb, id string, input map[string]json.RawMessage) (Step, bool) {
	text := fmt.Sprintf("%s subagent %d", verb, e.subagentNum(id))
	if t := subagentType(input); t != "" {
		text += " (" + t + ")"
	}
	return e.finalizeStep(text, "agent", e.now())
}

// isSubagentTool reports whether a tool call starts a subagent.
func isSubagentTool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "agent", "task", "subagent":
		return true
	}
	return false
}

// ToolStep is the redacted one-line step for one tool call, as one-shot
// runs show it: id deduplicates (a call seen again returns false), parent
// is the id of the subagent call it runs under ("" for the main agent).
// Long-lived adapters whose stream differs from the one-shot format (the
// Codex app server, OpenCode's event stream) map each tool call to its
// name and input and call this.
func (e *StepExtractor) ToolStep(id, name string, input map[string]json.RawMessage, parent string) (Step, bool) {
	if id != "" && e.markSeen("tool:"+id) {
		return Step{}, false
	}
	var st Step
	var ok bool
	if isSubagentTool(name) {
		st, ok = e.subagentStep("Starting", id, input)
	} else {
		st, ok = e.formatToolStep(name, input)
	}
	if ok && parent != "" {
		st, ok = e.finalizeStep(fmt.Sprintf("Subagent %d: %s", e.subagentNum(parent), st.Text), st.Tool, st.At)
	}
	return st, ok
}

func (e *StepExtractor) now() time.Time {
	if e != nil && e.Now != nil {
		return e.Now()
	}
	return time.Now().UTC()
}

func (e *StepExtractor) markSeen(id string) bool {
	if id == "" {
		return false
	}
	if e.seen == nil {
		e.seen = map[string]bool{}
	}
	if e.seen[id] {
		return true
	}
	e.seen[id] = true
	return false
}

// Feed parses one JSON line from the CLI's stdout and returns any new
// steps extracted from it (usually 0 or 1).
func (e *StepExtractor) Feed(line []byte) []Step {
	l := bytes.TrimSpace(line)
	if len(l) == 0 || l[0] != '{' {
		return nil
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(l, &m) != nil {
		return nil
	}
	switch e.Runtime {
	case Claude:
		return e.feedClaude(m)
	case Codex:
		return e.feedCodex(m)
	case OpenCode:
		return e.feedOpenCode(m)
	}
	return nil
}

func (e *StepExtractor) feedClaude(m map[string]json.RawMessage) []Step {
	if str(m, "type") != "assistant" {
		return nil
	}
	var msg struct {
		Content []struct {
			Type  string                     `json:"type"`
			ID    string                     `json:"id"`
			Name  string                     `json:"name"`
			Input map[string]json.RawMessage `json:"input"`
		} `json:"content"`
	}
	if json.Unmarshal(m["message"], &msg) != nil {
		return nil
	}
	// A subagent's messages carry the id of the Agent call that started
	// it; the parent's carry null.
	parent := str(m, "parent_tool_use_id")
	var out []Step
	for _, c := range msg.Content {
		if c.Type != "tool_use" {
			continue
		}
		if e.markSeen("claude:" + c.ID) {
			continue
		}
		// A subagent's step carries only text the step already has; the
		// subagent's own text and thinking are never shown.
		if st, ok := e.ToolStep(c.ID, c.Name, c.Input, parent); ok {
			out = append(out, st)
		}
	}
	return out
}

func (e *StepExtractor) feedCodex(m map[string]json.RawMessage) []Step {
	typ := str(m, "type")
	if typ != "item.started" && typ != "item.completed" {
		return nil
	}
	var it struct {
		ID        string                     `json:"id"`
		Type      string                     `json:"type"`
		Command   string                     `json:"command"`
		Server    string                     `json:"server"`
		Tool      string                     `json:"tool"`
		Arguments map[string]json.RawMessage `json:"arguments"`
		Path      string                     `json:"path"`
		Changes   []struct {
			Path string `json:"path"`
			Kind string `json:"kind"`
		} `json:"changes"`
	}
	if json.Unmarshal(m["item"], &it) != nil {
		return nil
	}
	switch it.Type {
	case "command_execution":
		if e.markSeen("codex:" + it.ID) {
			return nil
		}
		raw, _ := json.Marshal(it.Command)
		if st, ok := e.formatToolStep("command_execution", map[string]json.RawMessage{"command": raw}); ok {
			return []Step{st}
		}
	case "mcp_tool_call":
		if e.markSeen("codex:" + it.ID) {
			return nil
		}
		name := it.Tool
		if it.Server != "" && name != "" {
			name = it.Server + ":" + name
		}
		if st, ok := e.formatToolStep(name, it.Arguments); ok {
			return []Step{st}
		}
	case "file_change":
		if e.markSeen("codex:" + it.ID) {
			return nil
		}
		path := it.Path
		if path == "" && len(it.Changes) > 0 {
			path = it.Changes[0].Path
		}
		if safe := e.San.SafePath(path); safe != "" {
			if st, ok := e.finalizeStep("Editing "+safe, "edit", e.now()); ok {
				return []Step{st}
			}
		}
		if st, ok := e.finalizeStep("Editing files", "edit", e.now()); ok {
			return []Step{st}
		}
	case "web_search":
		if e.markSeen("codex:" + it.ID) {
			return nil
		}
		if st, ok := e.finalizeStep("Searching the web", "websearch", e.now()); ok {
			return []Step{st}
		}
	}
	return nil
}

func (e *StepExtractor) feedOpenCode(m map[string]json.RawMessage) []Step {
	if str(m, "type") != "tool_use" {
		return nil
	}
	var p struct {
		ID     string `json:"id"`
		CallID string `json:"callID"`
		Tool   string `json:"tool"`
		State  struct {
			Input map[string]json.RawMessage `json:"input"`
		} `json:"state"`
	}
	if json.Unmarshal(m["part"], &p) != nil || p.Tool == "" {
		return nil
	}
	key := p.CallID
	if key == "" {
		key = p.ID
	}
	if key != "" && e.markSeen("opencode:"+key) {
		return nil
	}
	if isSubagentTool(p.Tool) {
		// OpenCode reports a task call when the subagent has finished,
		// and not the subagent's own tool calls.
		if st, ok := e.subagentStep("Ran", key, p.State.Input); ok {
			return []Step{st}
		}
		return nil
	}
	if st, ok := e.formatToolStep(p.Tool, p.State.Input); ok {
		return []Step{st}
	}
	return nil
}

// blockedNames are files that usually hold secrets: a step never names
// them.
var blockedNames = []string{
	".env", ".env.*", "*.env", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.kdbx",
	"credentials*", "*credentials.json", ".netrc", ".npmrc", ".pypirc", ".git-credentials",
	"*.ovpn", "*.ppk", "known_hosts", "authorized_keys", "secrets.*", "*.secret", "*.secrets",
}

// blockedFile reports whether a file's name marks it as likely secret.
func blockedFile(name string) bool {
	n := strings.ToLower(filepath.Base(name))
	// SSH keys: id_rsa, id_ed25519, id_ecdsa.pub; not id_card.png.
	if strings.HasPrefix(n, "id_") && (!strings.Contains(n, ".") || strings.HasSuffix(n, ".pub")) {
		return true
	}
	for _, pat := range blockedNames {
		if ok, _ := filepath.Match(pat, n); ok {
			return true
		}
	}
	return false
}

func excerpt(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }
