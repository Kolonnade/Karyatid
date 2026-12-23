package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kolonnade/Karyatid/confine"
	"github.com/Kolonnade/Karyatid/usage"
)

// OpenCode 2 differs from 1.x where it matters here:
//
//   - `opencode run` hands its work to a background service that the owner's
//     own sessions share, and that runs outside any sandbox. A run gets
//     --standalone, and neither the service's password nor its database.
//   - The service runs automations it finds in its database, and OpenCode
//     keeps sign-ins there too. So an agent gets a data folder of its own
//     (openCode2Home): what it writes there runs only in its own sandbox.
//   - There is no OPENCODE_PURE. The owner's plugins and MCP servers stay out
//     because the run doesn't read the owner's config: the settings an agent
//     needs (models and their providers) are copied into its own config, and
//     so are API keys, by environment variable.
//   - Permissions are an ordered list and most tools are new, so everything
//     is denied and the tools of the access level are allowed by name.

// The OpenCode versions this package works with.
const (
	openCodeMin2 = 6 // the first 2.x release it was tested with is 2.6
	openCodeVers = "1.x and 2.6 or later 2.x"
)

// CheckOpenCodeVersion returns an error that says so when this package
// doesn't work with the OpenCode version v, such as "2.6.7".
func CheckOpenCodeVersion(v string) error {
	_, err := openCodeMajor(v)
	return err
}

func openCodeMajor(v string) (int, error) {
	p := strings.SplitN(strings.TrimPrefix(strings.TrimSpace(v), "v"), ".", 3)
	major, err := strconv.Atoi(p[0])
	if err != nil || len(p) < 2 {
		return 0, fmt.Errorf("opencode: can't tell the version from %q", v)
	}
	minor, _ := strconv.Atoi(p[1])
	switch {
	case major == 1, major == 2 && minor >= openCodeMin2:
		return major, nil
	case major == 2:
		return 0, fmt.Errorf("OpenCode %s isn't supported (%s are): run opencode upgrade", v, openCodeVers)
	}
	return 0, fmt.Errorf("OpenCode %s isn't supported (%s are)", v, openCodeVers)
}

// OpenCodeVersion is the version of the OpenCode at bin, such as "2.6.7",
// asked for again when the file changes. OpenCode 2 doesn't have the sessions
// of 1.x, and a one-shot run that resumes one starts an empty session with
// that id and says nothing: an app that saves session ids has to keep the
// version with them, and start a new session when the major version changed.
// env is the CLI's environment (nil for this process's).
func OpenCodeVersion(bin string, env []string) (string, error) { return openCodeVersion(bin, env) }

var openCodeVersions sync.Map // executable, time and size → version

// openCodeVersion asks bin for its version, once per executable file.
func openCodeVersion(bin string, env []string) (string, error) {
	key := bin
	if p, err := exec.LookPath(bin); err == nil {
		if fi, err := os.Stat(p); err == nil {
			key = fmt.Sprintf("%s %d %d", p, fi.ModTime().UnixNano(), fi.Size())
		}
	}
	if v, ok := openCodeVersions.Load(key); ok {
		return v.(string), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--version")
	if env != nil {
		cmd.Env = env
	}
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("opencode: asking for its version: %w", err)
	}
	for _, f := range strings.Fields(string(out)) { // "opencode v2.6.7", "1.19.5"
		if _, err := strconv.Atoi(strings.SplitN(strings.TrimPrefix(f, "v"), ".", 2)[0]); err == nil && strings.Contains(f, ".") {
			v := strings.TrimPrefix(f, "v")
			openCodeVersions.Store(key, v)
			return v, nil
		}
	}
	return "", fmt.Errorf("opencode: can't tell the version from %q", excerptBytes(out))
}

// openCode2Home is the agent's own OpenCode data folder: sessions, so that it
// outlives runs, and state. It is the agent's (its scratch folder's), never
// shared: agents have different rights, and OpenCode runs automations it
// finds there.
func openCode2Home(j *Job) (string, error) {
	if j.Home == "" {
		return "", errors.New("opencode: no home folder (Home) for the agent's sessions")
	}
	sum := sha256.Sum256([]byte(filepath.Clean(j.scratch())))
	d := filepath.Join(j.Home, ".local", "share", "karyatid", "opencode", hex.EncodeToString(sum[:8]))
	for _, p := range []string{filepath.Join(d, "data"), filepath.Join(d, "state")} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			return "", fmt.Errorf("opencode: the agent's data folder: %w", err)
		}
	}
	// Whose it is, for whoever cleans up.
	if err := os.WriteFile(filepath.Join(d, "agent"), []byte(filepath.Clean(j.scratch())+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("opencode: the agent's data folder: %w", err)
	}
	return d, nil
}

type oc2Rule struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Effect   string `json:"effect"`
}

// openCode2Rules are the permission rules for the job's access; the last
// rule that matches wins.
func openCode2Rules(j *Job, mcp string) []oc2Rule {
	var r []oc2Rule
	add := func(effect, resource string, actions ...string) {
		for _, a := range actions {
			r = append(r, oc2Rule{a, resource, effect})
		}
	}
	if j.access() == AccessFull {
		add("allow", "*", "*")
	} else {
		add("deny", "*", "*")
		add("allow", "*", "read", "edit", "glob", "grep", "skill", "subagent", "todowrite")
		if mcp != "" {
			add("allow", "*", mcp+"_*")
		}
		if j.access() == AccessWorkspace {
			add("allow", "*", "shell", "webfetch", "websearch")
		}
		// Files outside the workspace: only the agent's scratch directory.
		for _, d := range j.extraDirs() {
			add("allow", d, "external_directory")
			add("allow", d+"/*", "external_directory")
		}
	}
	for _, g := range openCode2Globs(j) {
		add("deny", g, "read", "edit")
	}
	// No one is there to answer. And without execute (a tool that runs a
	// script of tool calls) every tool is listed and called by name, so the
	// steps show what the agent does.
	add("deny", "*", "question", "execute")
	return r
}

// openCode2Globs are Job.Deny as OpenCode 2 matches them: * also matches /,
// a folder's contents need a pattern of their own, and a path inside the
// workspace is relative to it.
func openCode2Globs(j *Job) []string {
	var out []string
	add := func(g string) {
		for strings.Contains(g, "**") {
			g = strings.ReplaceAll(g, "**", "*")
		}
		for _, p := range []string{g, strings.TrimSuffix(g, "/*") + "/*"} {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	for _, g := range j.Deny {
		add(g)
		for _, dir := range []string{j.WorkDir, j.start()} {
			if rel, ok := strings.CutPrefix(g, strings.TrimSuffix(dir, "/")+"/"); ok {
				rel = strings.TrimPrefix(rel, "**/")
				add(rel)
				add("*/" + rel)
			}
		}
	}
	return out
}

func buildOpenCode2(bin string, j *Job) (*Invocation, error) {
	home, err := openCode2Home(j)
	if err != nil {
		return nil, err
	}
	inv := &Invocation{Command: confine.Command{Bin: bin, Dir: j.start()}}
	servers := map[string]any{}
	own := ""
	if j.MCPURL != "" {
		own = j.mcpName()
		servers[own] = map[string]any{
			"type": "remote", "url": j.MCPURL,
			"headers": map[string]string{"Authorization": "Bearer {env:" + j.tokenEnv() + "}"},
		}
	}
	mcp := map[string]any{"servers": servers}
	none := map[string]any{"permissions": []oc2Rule{{"*", "*", "deny"}}}
	cfg := map[string]any{"$schema": "https://opencode.ai/config.json", "mcp": mcp,
		"permissions": openCode2Rules(j, own),
		// OpenCode's internal agents get no tools; the rules above would
		// otherwise come after their own.
		"agents": map[string]any{"title": none, "summary": none, "compaction": none},
	}
	if j.access() != AccessFull {
		// OpenCode's tools for its own sessions and worktrees. The rules can't
		// deny them all: removing a worktree, also with uncommitted work in
		// it, only asks for edit.
		cfg["plugins"] = []string{"-opencode.tools"}
	}
	if j.Compact != 0 {
		cfg["compaction"] = map[string]any{"auto": true}
	}
	var instructions []string
	cfgHome := openCodeConfigHome(j)
	if j.OpenCodePlugins {
		// The owner's own config loads, with its plugins: turn its MCP
		// servers off by name.
		for _, name := range openCodeUserMCPServers(j, own) {
			servers[name] = map[string]any{"type": "local", "command": []string{"false"}, "disabled": true}
		}
	} else {
		dir := filepath.Join(j.StateDir, "opencode-config")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		inv.Env = append(inv.Env, "OPENCODE_CONFIG_DIR="+dir, "OPENCODE_CONFIG=", "OPENCODE_DISABLE_PROJECT_CONFIG=1")
		maps.Copy(cfg, openCodeOwnerModels(j))
		// The setting that keeps the project's config out keeps its
		// AGENTS.md out too.
		instructions = openCodeAgentsFiles(j, cfgHome)
	}
	if j.System != "" {
		p := filepath.Join(j.StateDir, "instructions.md")
		if err := os.WriteFile(p, []byte(j.System+"\n"), 0o600); err != nil {
			return nil, err
		}
		instructions = append(instructions, p)
	}
	if len(instructions) > 0 {
		cfg["instructions"] = instructions
	}
	keys, err := openCode2Keys(bin, j)
	if err != nil {
		return nil, err
	}
	for i, k := range keys {
		name := fmt.Sprintf("KARYATID_OPENCODE_KEY_%d", i)
		if setOpenCodeKey(cfg, k.provider, "{env:"+name+"}") {
			inv.Env = append(inv.Env, name+"="+k.key)
		}
	}

	a := []string{"run", "--standalone", "--format", "json"}
	if j.access() != AccessChat {
		a = append(a, "--auto")
	}
	if m := strings.TrimSpace(j.Model); m != "" {
		if e := strings.TrimSpace(j.Effort); e != "" {
			if p, id := splitModel(m); p != "" {
				setOpenCodeEffort(cfg, p, id, e)
			}
			m += "#" + e
		}
		a = append(a, "-m", m)
	}
	if j.SessionID != "" {
		a = append(a, "-s", j.SessionID)
	}
	inv.Args = append(a, promptArg(j.Prompt))

	b, _ := json.Marshal(cfg)
	inv.Env = append(inv.Env, "OPENCODE_CONFIG_CONTENT="+string(b),
		"XDG_DATA_HOME="+filepath.Join(home, "data"), "XDG_STATE_HOME="+filepath.Join(home, "state"))
	if envValue(j.Env, "MISE_DATA_DIR") == "" {
		// The one toolchain the jail opens that XDG_DATA_HOME would move.
		data := envValue(j.Env, "XDG_DATA_HOME")
		if data == "" {
			data = filepath.Join(j.Home, ".local", "share")
		}
		inv.Env = append(inv.Env, "MISE_DATA_DIR="+filepath.Join(data, "mise"))
	}
	cache := envValue(j.Env, "XDG_CACHE_HOME")
	if cache == "" {
		cache = filepath.Join(j.Home, ".cache")
	}
	// The owner's cache holds programs their own OpenCode runs: read only.
	inv.CLIState = &confine.StatePaths{RW: []string{home}, RO: []string{filepath.Join(j.Home, ".opencode"), filepath.Join(cache, "opencode")}}
	if j.OpenCodePlugins {
		inv.CLIState.RO = append(inv.CLIState.RO, cfgHome)
	} else {
		for _, p := range instructions {
			if strings.HasPrefix(p, cfgHome+string(filepath.Separator)) {
				inv.CLIState.RO = append(inv.CLIState.RO, p)
			}
		}
	}
	return inv, nil
}

// openCodeConfigHome is the owner's OpenCode config folder.
func openCodeConfigHome(j *Job) string {
	d := envValue(j.Env, "XDG_CONFIG_HOME")
	if d == "" {
		d = filepath.Join(j.Home, ".config")
	}
	return filepath.Join(d, "opencode")
}

// openCodeOwnerModels are the settings about models in the owner's own
// config, not the project's (a repository could send prompts elsewhere).
func openCodeOwnerModels(j *Job) map[string]any {
	out := map[string]any{}
	d := openCodeConfigHome(j)
	files := []string{filepath.Join(d, "config.json"), filepath.Join(d, "opencode.json"), filepath.Join(d, "opencode.jsonc")}
	if f := envValue(j.Env, "OPENCODE_CONFIG"); f != "" {
		files = append(files, f)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var c map[string]any
		if json.Unmarshal(jsoncToJSON(b), &c) != nil {
			continue
		}
		for _, k := range []string{"model", "small_model", "provider", "providers", "enabled_providers", "disabled_providers"} {
			v, ok := c[k]
			if !ok {
				continue
			}
			if was, ok := out[k].(map[string]any); ok {
				if now, ok := v.(map[string]any); ok {
					maps.Copy(was, now)
					continue
				}
			}
			out[k] = v
		}
	}
	return out
}

// openCodeAgentsFiles are the instruction files OpenCode would load itself:
// the owner's own, then from the repository's root down to where the run
// starts; AGENTS.md, else CLAUDE.md.
func openCodeAgentsFiles(j *Job, cfgHome string) []string {
	var out []string
	first := func(dir string) string {
		for _, n := range []string{"AGENTS.md", "CLAUDE.md"} {
			if fi, err := os.Stat(filepath.Join(dir, n)); err == nil && fi.Mode().IsRegular() {
				return filepath.Join(dir, n)
			}
		}
		return ""
	}
	root := false
	for dir := j.start(); filepath.IsAbs(dir) && !root; {
		if f := first(dir); f != "" {
			out = append(out, f)
		}
		_, err := os.Stat(filepath.Join(dir, ".git"))
		root = err == nil
		up := filepath.Dir(dir)
		if up == dir {
			break
		}
		dir = up
	}
	if !root && len(out) > 0 {
		// Not a repository: only the start folder's own.
		if filepath.Dir(out[0]) == filepath.Clean(j.start()) {
			out = out[:1]
		} else {
			out = nil
		}
	}
	if f := filepath.Join(cfgHome, "AGENTS.md"); exists(f) {
		out = append(out, f)
	}
	slices.Reverse(out)
	return out
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// subMap is m[k], made if it isn't a map.
func subMap(m map[string]any, k string) map[string]any {
	v, ok := m[k].(map[string]any)
	if !ok {
		v = map[string]any{}
		m[k] = v
	}
	return v
}

// openCodeProvider is a provider's settings in cfg, in the form (1.x's or
// 2.x's) cfg already uses for it.
func openCodeProvider(cfg map[string]any, provider string) (p map[string]any, v1 bool) {
	if old, ok := cfg["provider"].(map[string]any); ok && old[provider] != nil {
		return subMap(old, provider), true
	}
	return subMap(subMap(cfg, "providers"), provider), false
}

// setOpenCodeEffort declares an effort level for a model. OpenCode 2 refuses
// one the model doesn't have, such as medium on a model with low and high,
// where 1.x ran the model's default: a declared one without settings does
// that too. One the model has keeps its settings: OpenCode merges the two.
func setOpenCodeEffort(cfg map[string]any, provider, model, effort string) {
	p, v1 := openCodeProvider(cfg, provider)
	m := subMap(subMap(p, "models"), model)
	if v1 {
		subMap(subMap(m, "variants"), effort)
		return
	}
	vs, _ := m["variants"].([]any)
	for _, v := range vs {
		if v, ok := v.(map[string]any); ok && v["id"] == effort {
			return
		}
	}
	m["variants"] = append(slices.Clone(vs), map[string]any{"id": effort})
}

// setOpenCodeKey gives a provider its API key, in the form (1.x or 2.x) the
// config already uses for it. A key the owner's config sets stays.
func setOpenCodeKey(cfg map[string]any, provider, key string) bool {
	p, v1 := openCodeProvider(cfg, provider)
	opts := "settings"
	if v1 {
		opts = "options"
	}
	o := subMap(p, opts)
	if o["apiKey"] != nil {
		return false
	}
	o["apiKey"] = key
	return true
}

// OpenCodeAPIKey is the API key OpenCode 2 has saved for a provider, such as
// "openrouter" ("" when there is none). home and env are the owner's.
func OpenCodeAPIKey(bin, home string, env []string, provider string) (string, error) {
	dir, err := os.MkdirTemp("", "karyatid-opencode-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	keys, err := openCode2Keys(bin, &Job{Home: home, Env: env, StateDir: dir})
	if err != nil {
		return "", err
	}
	for _, k := range keys {
		if k.provider == provider {
			return k.key, nil
		}
	}
	return "", nil
}

type openCodeKey struct{ provider, key string }

var openCodeKeyCache struct {
	sync.Mutex
	at   string
	keys []openCodeKey
}

// openCode2Keys are the API keys the owner saved with `opencode auth login`,
// read outside the sandbox: OpenCode 2 keeps them in the database with
// everything else, which the agent doesn't get. Other sign-ins (OAuth) are
// left out: their refresh tokens can work only once, so a second copy could
// sign the owner out.
func openCode2Keys(bin string, j *Job) ([]openCodeKey, error) {
	data := envValue(j.Env, "XDG_DATA_HOME")
	if data == "" {
		data = filepath.Join(j.Home, ".local", "share")
	}
	at := bin
	for _, n := range []string{"auth.json", "opencode.db", "opencode.db-wal"} {
		if fi, err := os.Stat(filepath.Join(data, "opencode", n)); err == nil {
			at += fmt.Sprintf(" %s/%s %d %d", data, n, fi.ModTime().UnixNano(), fi.Size())
		}
	}
	if at == bin {
		return nil, nil // the owner has never used OpenCode here
	}
	openCodeKeyCache.Lock()
	defer openCodeKeyCache.Unlock()
	if openCodeKeyCache.at == at {
		return openCodeKeyCache.keys, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "auth", "export", "--standalone")
	cmd.Dir = j.StateDir
	cmd.Env = append(slices.Clone(j.Env), "HOME="+j.Home, "OPENCODE_DISABLE_PROJECT_CONFIG=1", "OPENCODE_CONFIG_DIR="+j.StateDir, "OPENCODE_CONFIG=")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("opencode: reading the saved API keys: %w: %s", err, excerptBytes(stderr.Bytes()))
	}
	var creds []struct {
		IntegrationID string `json:"integrationID"`
		Active        bool   `json:"active"`
		Value         struct {
			Type string `json:"type"`
			Key  string `json:"key"`
		} `json:"value"`
	}
	if err := json.Unmarshal(out, &creds); err != nil {
		return nil, fmt.Errorf("opencode: reading the saved API keys: %w", err)
	}
	var keys []openCodeKey
	for _, c := range creds {
		if c.Active && c.Value.Type == "key" && c.Value.Key != "" && c.IntegrationID != "" {
			keys = append(keys, openCodeKey{c.IntegrationID, c.Value.Key})
		}
	}
	openCodeKeyCache.at, openCodeKeyCache.keys = at, keys
	return keys, nil
}

// oc2Event is one event of OpenCode 2's stream (GET /api/event).
type oc2Event struct {
	Type string `json:"type"`
	Data struct {
		SessionID string `json:"sessionID"`
		MessageID string `json:"assistantMessageID"`
		ID        string `json:"id"` // a tool call, a permission request
		Name      string `json:"name"`
		Ordinal   int    `json:"ordinal"`
		Text      string `json:"text"`
		Reason    string `json:"reason"`
		Model     *struct {
			ID         string `json:"id"`
			ProviderID string `json:"providerID"`
		} `json:"model"`
		Input  json.RawMessage `json:"input"`
		Error  *oc2Error       `json:"error"`
		Cost   *float64        `json:"cost"`
		Tokens *ocTokens       `json:"tokens"`
		Form   *struct {
			ID        string `json:"id"`
			SessionID string `json:"sessionID"`
		} `json:"form"`
	} `json:"data"`
}

type oc2Error struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

func (e *oc2Error) v1() *ocError {
	if e == nil {
		return nil
	}
	if e.Type == "aborted" {
		return &ocError{Name: "MessageAbortedError", Message: e.Message}
	}
	o := &ocError{Name: e.Type}
	o.Data.Message = e.Message
	return o
}

// oc2Translator turns OpenCode 2's events into the 1.x events the adapter
// handles. It is one stream's: a tool's name comes in an earlier event than
// its input.
type oc2Translator struct{ tools map[string]string }

func (t *oc2Translator) events(line []byte) []ocEvent {
	var e oc2Event
	if json.Unmarshal(line, &e) != nil {
		return nil
	}
	d := e.Data
	ev := func(typ string, p ocProps) ocEvent {
		p.SessionID = d.SessionID
		return ocEvent{Type: typ, Properties: p}
	}
	info := func(completed bool) *ocInfo {
		i := &ocInfo{ID: d.MessageID, SessionID: d.SessionID, Role: "assistant", Cost: d.Cost, Error: d.Error.v1()}
		if d.Tokens != nil {
			i.Tokens = *d.Tokens
		}
		if d.Model != nil {
			i.ProviderID, i.ModelID = d.Model.ProviderID, d.Model.ID
		}
		if completed {
			i.Time.Completed = 1
		}
		return i
	}
	idle := ev("session.idle", ocProps{})
	switch e.Type {
	case "server.connected":
		return []ocEvent{{Type: e.Type}}
	case "session.execution.started":
		return []ocEvent{ev("session.status", ocProps{Status: &ocStatus{Type: "busy"}})}
	case "session.execution.succeeded":
		return []ocEvent{idle}
	case "session.execution.failed":
		return []ocEvent{ev("session.error", ocProps{Error: d.Error.v1()}), idle}
	case "session.execution.interrupted":
		err := &ocError{Name: "MessageAbortedError"}
		if d.Reason != "user" && d.Reason != "" {
			err = &ocError{Message: "interrupted: " + d.Reason}
		}
		return []ocEvent{ev("session.error", ocProps{Error: err}), idle}
	case "session.step.started":
		return []ocEvent{ev("message.updated", ocProps{Info: info(false)})}
	case "session.step.ended":
		return []ocEvent{ev("message.updated", ocProps{Info: info(true)})}
	case "session.step.failed":
		// OpenCode may try the step again; session.execution.failed says
		// when it gave up.
		i := info(true)
		i.Error = nil
		return []ocEvent{ev("message.updated", ocProps{Info: i})}
	case "session.text.ended":
		return []ocEvent{ev("message.part.updated", ocProps{Part: &ocPart{ID: strconv.Itoa(d.Ordinal), SessionID: d.SessionID,
			MessageID: d.MessageID, Type: "text", Text: d.Text}})}
	case "session.tool.input.started":
		t.tools[d.ID] = d.Name
	case "session.tool.called":
		p := &ocPart{ID: d.ID, CallID: d.ID, SessionID: d.SessionID, MessageID: d.MessageID, Type: "tool", Tool: t.tools[d.ID]}
		delete(t.tools, d.ID)
		p.State.Status, p.State.Input = "running", d.Input
		return []ocEvent{ev("message.part.updated", ocProps{Part: p})}
	case "session.compaction.ended":
		d.MessageID, d.Text = "compaction", ""
		return []ocEvent{ev("message.updated", ocProps{Info: info(true)}), ev("session.compacted", ocProps{})}
	case "session.compaction.failed":
		if d.Reason == "manual" {
			return []ocEvent{ev("session.error", ocProps{Error: d.Error.v1()})}
		}
	case "permission.asked":
		return []ocEvent{ev("permission.asked", ocProps{ID: d.ID})}
	case "form.created":
		if d.Form != nil {
			d.SessionID = d.Form.SessionID
			return []ocEvent{ev("question.asked", ocProps{ID: d.Form.ID})}
		}
	}
	return nil
}

// oc2Message is a message of GET /api/session/{id}/message.
type oc2Message struct {
	Type    string `json:"type"` // user, assistant, idle, compaction, …
	Outcome string `json:"outcome"`
	Model   *struct {
		ID         string `json:"id"`
		ProviderID string `json:"providerID"`
	} `json:"model"`
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	Cost   *float64  `json:"cost"`
	Tokens *ocTokens `json:"tokens"`
}

func oc2Session(id string) string { return "/api/session/" + url.PathEscape(id) }

// open2 opens the spec's session on an OpenCode 2 server: a new one, or
// ResumeID's. The session holds the model and effort, not each prompt.
func (o *openCode) open2(ctx context.Context, srv *ocServer, spec *Spec) (string, error) {
	var model map[string]string
	if p, m := splitModel(spec.Model); p != "" {
		model = map[string]string{"providerID": p, "id": m}
		if e := strings.TrimSpace(spec.Effort); e != "" {
			model["variant"] = e
		}
	}
	if spec.ResumeID != "" {
		if _, err := srv.do(ctx, http.MethodGet, oc2Session(spec.ResumeID), "", nil, nil, nil); err != nil {
			return "", fmt.Errorf("opencode: resuming session %s: %w", spec.ResumeID, err)
		}
		if model != nil {
			if _, err := srv.do(ctx, http.MethodPost, oc2Session(spec.ResumeID)+"/model", "", nil, map[string]any{"model": model}, nil); err != nil {
				return "", fmt.Errorf("opencode: resuming session %s: %w", spec.ResumeID, err)
			}
		}
		return spec.ResumeID, nil
	}
	body := map[string]any{"title": orStr(spec.Name, spec.clientName()), "location": map[string]string{"directory": spec.Dir()}}
	if model != nil {
		body["model"] = model
	}
	var out struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if _, err := srv.do(ctx, http.MethodPost, "/api/session", "", nil, body, &out); err != nil {
		return "", fmt.Errorf("opencode: creating a session: %w", err)
	}
	if out.Data.ID == "" {
		return "", errors.New("opencode: POST /api/session gave no id")
	}
	return out.Data.ID, nil
}

// messages2 are the session's last messages, newest first.
func (o *openCode) messages2(ctx context.Context, srv *ocServer, sid string, limit int) ([]oc2Message, error) {
	var out struct {
		Data []oc2Message `json:"data"`
	}
	_, err := srv.do(ctx, http.MethodGet, oc2Session(sid)+"/message", "", url.Values{"limit": {strconv.Itoa(limit)}, "order": {"desc"}}, nil, &out)
	return out.Data, err
}

func (o *openCode) checkAborted2(ctx context.Context) {
	msgs, err := o.messages2(ctx, o.srv, o.SessionID(), 10)
	if err != nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	ended := false
	for _, m := range msgs {
		if m.Type == "idle" && !ended {
			ended = true
			o.noteNext = m.Outcome == "interrupted"
		}
		if o.provider == "" && m.Type == "assistant" && m.Model != nil {
			o.provider, o.model = m.Model.ProviderID, m.Model.ID
		}
	}
}

func (o *openCode) fetchTurn2(ctx context.Context, srv *ocServer, sid string) (*usage.Usage, string) {
	msgs, err := o.messages2(ctx, srv, sid, 50)
	if err != nil {
		return nil, ""
	}
	u := &usage.Usage{Runtime: OpenCode}
	var cost float64
	priced := false
	text := ""
	for _, m := range msgs {
		if m.Type == "user" {
			break
		}
		if m.Type != "assistant" {
			continue
		}
		in := &ocInfo{Cost: m.Cost}
		if m.Tokens != nil {
			in.Tokens = *m.Tokens
		}
		if m.Model != nil {
			in.ProviderID, in.ModelID = m.Model.ProviderID, m.Model.ID
		}
		addOCInfo(u, in, &cost, &priced)
		u.Turns++
		var b []string
		for _, c := range m.Content {
			switch {
			case c.Type == "text" && strings.TrimSpace(c.Text) != "":
				b = append(b, c.Text)
			case c.Type == "tool":
				u.ToolCalls++
			}
		}
		if text == "" { // newest first
			text = strings.TrimSpace(strings.Join(b, "\n"))
		}
	}
	if priced {
		u.CostUSD = &cost
	}
	if u.Turns == 0 {
		return nil, ""
	}
	return u, text
}

func (o *openCode) mcpStatus2(ctx context.Context, srv *ocServer) (map[string]string, error) {
	var m struct {
		Data []struct {
			Name   string `json:"name"`
			Status struct {
				Status string `json:"status"`
			} `json:"status"`
		} `json:"data"`
	}
	if _, err := srv.do(ctx, http.MethodGet, "/api/mcp", o.dir, nil, nil, &m); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(m.Data))
	for _, s := range m.Data {
		out[s.Name] = s.Status.Status
	}
	return out, nil
}
