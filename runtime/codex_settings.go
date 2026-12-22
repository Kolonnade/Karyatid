package runtime

import "strings"

// codexThread is a job's settings for the Codex app server's thread/start
// and thread/resume.
type codexThread struct {
	// Sandbox is the thread's sandbox mode: "danger-full-access" under
	// the outer sandbox (Codex's Seatbelt can't nest) or at full access,
	// else "workspace-write", as one-shot runs choose.
	Sandbox string
	// Config is the thread's config overrides (config.toml's keys): the
	// effort, the compaction limit, the workspace-write roots and network,
	// the app's MCP server with the bearer in TokenEnv, the user's MCP
	// servers and ChatGPT apps (codex_apps) off. The system prompt is not
	// in it: thread/start takes it as developerInstructions.
	Config map[string]any
}

// codexThreadSettings is what codexProfile writes for a one-shot run, as
// the app server wants it, plus the built-in codex_apps server off
// (features.apps), which one-shot runs leave on.
func codexThreadSettings(j *Job) codexThread {
	cfg := map[string]any{}
	if e := strings.TrimSpace(j.Effort); e != "" {
		cfg["model_reasoning_effort"] = e
	}
	if j.Compact > 0 {
		cfg["model_auto_compact_token_limit"] = j.Compact
	}
	t := codexThread{Sandbox: "danger-full-access", Config: cfg}
	if !(j.Outer || j.access() == AccessFull) {
		t.Sandbox = "workspace-write"
		ww := map[string]any{}
		if extra := j.extraDirs(); len(extra) > 0 {
			ww["writable_roots"] = extra
		}
		if j.CodexNetwork {
			ww["network_access"] = true
		}
		if len(ww) > 0 {
			cfg["sandbox_workspace_write"] = ww
		}
	}
	servers := map[string]any{}
	own := ""
	if j.MCPURL != "" {
		own = j.mcpName()
		servers[own] = map[string]any{
			"url": j.MCPURL, "bearer_token_env_var": j.tokenEnv(),
			// Nobody answers approvals; the app's own tools are pre-approved.
			"default_tools_approval_mode": "approve",
		}
	}
	for _, s := range codexUserMCPServers(j.CodexHome, own) {
		servers[s] = map[string]any{"enabled": false}
	}
	cfg["mcp_servers"] = servers
	// ChatGPT apps (the built-in codex_apps MCP server) start with every
	// thread otherwise.
	cfg["features"] = map[string]any{"apps": false}
	return t
}
