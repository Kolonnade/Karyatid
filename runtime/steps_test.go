package runtime

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Kolonnade/Karyatid/confine"
	"github.com/Kolonnade/Karyatid/redact"
)

// acmeSteps words the steps of the app's own tools.
func acmeSteps(server, tool string) string {
	if server != "acme" {
		return ""
	}
	return map[string]string{"create_report": "Publishing report", "search": "Searching Acme", "claim_task": "Claiming task"}[tool]
}

func TestStepExtractionAllRuntimes(t *testing.T) {
	deny := confine.DenyPatterns("/ws", "/Users/alice", append(append([]string(nil), confine.DefaultWorkspaceDeny()...), "**/private-notes/**"))
	san := NewStepSanitizer("/ws/repo", "/ws", "/scratch", "/Users/alice", deny, nil)
	fixed := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)

	t.Run("claude", func(t *testing.T) {
		ex := &StepExtractor{Runtime: Claude, San: san, MCPName: "acme", Label: acmeSteps, Now: func() time.Time { return fixed }}
		lines := []string{
			`{"type":"assistant","message":{"id":"m1","content":[{"type":"tool_use","id":"tu1","name":"Read","input":{"file_path":"/ws/repo/internal/web/web.go"}}]}}`,
			// Duplicate id is ignored.
			`{"type":"assistant","message":{"id":"m1","content":[{"type":"tool_use","id":"tu1","name":"Read","input":{"file_path":"/ws/repo/internal/web/web.go"}}]}}`,
			`{"type":"assistant","message":{"id":"m2","content":[{"type":"tool_use","id":"tu2","name":"Bash","input":{"command":"go test ./internal/api/..."}}]}}`,
			`{"type":"assistant","message":{"id":"m3","content":[{"type":"tool_use","id":"tu3","name":"mcp__acme__create_report","input":{"title":"Report","files":[{"path":"index.html","content":"SECRET BODY"}]}}]}}`,
			`{"type":"assistant","message":{"id":"m4","content":[{"type":"tool_use","id":"tu4","name":"Edit","input":{"file_path":"/ws/repo/internal/api/status.go","old_string":"old secret","new_string":"new secret"}}]}}`,
			`{"type":"assistant","message":{"id":"m5","content":[{"type":"tool_use","id":"tu5","name":"WebFetch","input":{"url":"https://docs.example.com/path?api_key=sk-` + `ant-123456789012345678901234"}}]}}`,
		}
		var got []string
		for _, l := range lines {
			for _, st := range ex.Feed([]byte(l)) {
				got = append(got, st.Text)
			}
		}
		want := []string{
			"Reading internal/web/web.go",
			"Running go test ./internal/api/...",
			"Publishing report",
			"Editing internal/api/status.go",
			"Fetching docs.example.com",
		}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("claude steps = %q, want %q", got, want)
		}
	})

	t.Run("codex", func(t *testing.T) {
		ex := &StepExtractor{Runtime: Codex, San: san, MCPName: "acme", Label: acmeSteps, Now: func() time.Time { return fixed }}
		lines := []string{
			`{"type":"item.started","item":{"id":"i1","type":"command_execution","command":"/bin/zsh -lc 'go test ./... && echo done'"}}`,
			// item.completed with same id must not duplicate.
			`{"type":"item.completed","item":{"id":"i1","type":"command_execution","command":"/bin/zsh -lc 'go test ./... && echo done'","aggregated_output":"SUPER SECRET OUTPUT"}}`,
			`{"type":"item.started","item":{"id":"i2","type":"mcp_tool_call","server":"acme","tool":"search","arguments":{"query":"secret query"}}}`,
			`{"type":"item.completed","item":{"id":"i3","type":"file_change","changes":[{"path":"/ws/repo/internal/store/status.go","kind":"update"}]}}`,
			`{"type":"item.started","item":{"id":"i4","type":"web_search","query":"something"}}`,
		}
		var got []string
		for _, l := range lines {
			for _, st := range ex.Feed([]byte(l)) {
				got = append(got, st.Text)
			}
		}
		want := []string{
			"Running go test ./...",
			"Searching Acme",
			"Editing internal/store/status.go",
			"Searching the web",
		}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("codex steps = %q, want %q", got, want)
		}
	})

	t.Run("opencode", func(t *testing.T) {
		ex := &StepExtractor{Runtime: OpenCode, San: san, MCPName: "acme", Label: acmeSteps, Now: func() time.Time { return fixed }}
		lines := []string{
			`{"type":"tool_use","part":{"callID":"c1","tool":"read","state":{"status":"completed","input":{"filePath":"/ws/repo/web/static/js/app.js"},"output":"FILE CONTENTS HERE"}}}`,
			`{"type":"tool_use","part":{"callID":"c1","tool":"read","state":{"status":"completed","input":{"filePath":"/ws/repo/web/static/js/app.js"}}}}`,
			`{"type":"tool_use","part":{"callID":"c2","tool":"bash","state":{"status":"running","input":{"command":"git status"}}}}`,
			`{"type":"tool_use","part":{"callID":"c3","tool":"acme_create_report","state":{"status":"completed"}}}`,
		}
		var got []string
		for _, l := range lines {
			for _, st := range ex.Feed([]byte(l)) {
				got = append(got, st.Text)
			}
		}
		want := []string{
			"Reading web/static/js/app.js",
			"Running git status",
			"Publishing report",
		}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("opencode steps = %q, want %q", got, want)
		}
	})
}

func TestStepRedactionAndDeniedPaths(t *testing.T) {
	deny := confine.DenyPatterns("/ws", "/Users/alice", append(append([]string(nil), confine.DefaultWorkspaceDeny()...), "**/top-secret/**"))
	san := NewStepSanitizer("/ws/repo", "/ws", "/scratch", "/Users/alice", deny, nil)
	ex := &StepExtractor{Runtime: Claude, San: san}

	secretTokens := []string{
		"sk-" + "ant-api03-1234567890abcdefghijklmnop",
		"acme_1234567890abcdef123456",
		"gh" + "p_abcdefghijklmnopqrstuvwxyz1234567890",
		"AK" + "IAIOSFODNN7EXAMPLE",
		"supersecretpassword123",
		".env",
		"Secrets.md",
		"id_rsa",
		"credentials",
		"top-secret",
		"/Users/alice",
		"FILE_CONTENT_SHOULD_NEVER_LEAK",
		"TOOL_OUTPUT_SHOULD_NEVER_LEAK",
	}

	lines := []string{
		// Denied paths in Read/Edit/Write: never named.
		`{"type":"assistant","message":{"content":[{"type":"tool_use","id":"d1","name":"Read","input":{"file_path":"/ws/repo/.env"}}]}}`,
		`{"type":"assistant","message":{"content":[{"type":"tool_use","id":"d2","name":"Read","input":{"file_path":"/ws/AWS/Secrets.md"}}]}}`,
		`{"type":"assistant","message":{"content":[{"type":"tool_use","id":"d3","name":"Read","input":{"file_path":"/Users/alice/.ssh/id_rsa"}}]}}`,
		`{"type":"assistant","message":{"content":[{"type":"tool_use","id":"d4","name":"Read","input":{"file_path":"/Users/alice/.aws/credentials"}}]}}`,
		`{"type":"assistant","message":{"content":[{"type":"tool_use","id":"d5","name":"Edit","input":{"file_path":"/ws/repo/top-secret/plan.txt","new_string":"FILE_CONTENT_SHOULD_NEVER_LEAK"}}]}}`,
		`{"type":"assistant","message":{"content":[{"type":"tool_use","id":"d6","name":"Read","input":{"file_path":"/Users/alice/Documents/notes.txt"}}]}}`,
		// Secrets and denied paths in shell commands (including joined short flags).
		`{"type":"assistant","message":{"content":[{"type":"tool_use","id":"d7","name":"Bash","input":{"command":"ANTHROPIC_API_KEY=sk-` + `ant-api03-1234567890abcdefghijklmnop curl -H 'Authorization: Bearer acme_1234567890abcdef123456' https://user:supersecretpassword123@api.example.com/v1?token=gh` + `p_abcdefghijklmnopqrstuvwxyz1234567890"}}]}}`,
		`{"type":"assistant","message":{"content":[{"type":"tool_use","id":"d8","name":"Bash","input":{"command":"cat /ws/repo/.env /Users/alice/.ssh/id_rsa"}}]}}`,
		`{"type":"assistant","message":{"content":[{"type":"tool_use","id":"d9","name":"Bash","input":{"command":"echo AK` + `IAIOSFODNN7EXAMPLE --password=supersecretpassword123"}}]}}`,
		`{"type":"assistant","message":{"content":[{"type":"tool_use","id":"d10","name":"Bash","input":{"command":"mysql -pS3cretPass -uadmin:supersecretpassword123"}}]}}`,
		`{"type":"assistant","message":{"content":[{"type":"tool_use","id":"d11","name":"Bash","input":{"command":"curl -HAuthorization:BearerX -dsecret_payload https://api.example.com/check"}}]}}`,
		// Tool result / file content line (should produce no steps at all).
		`{"type":"user","message":{"content":[{"type":"tool_result","content":"TOOL_OUTPUT_SHOULD_NEVER_LEAK"}]}}`,
	}

	var all []Step
	for _, l := range lines {
		all = append(all, ex.Feed([]byte(l))...)
	}
	if len(all) == 0 {
		t.Fatal("expected sanitized steps, got none")
	}
	for _, st := range all {
		for _, forbidden := range append(secretTokens, "S3cretPass", "BearerX", "secret_payload") {
			if strings.Contains(st.Text, forbidden) {
				t.Errorf("step %q leaked forbidden token/path %q", st.Text, forbidden)
			}
		}
	}
	// Verify denied reads became generic "Reading file".
	if all[0].Text != "Reading file" {
		t.Errorf("denied .env read = %q, want %q", all[0].Text, "Reading file")
	}
	// Verify curl kept safe command + hostname without credentials/headers/query.
	if all[6].Text != "Running curl api.example.com" {
		t.Errorf("redacted curl = %q, want %q", all[6].Text, "Running curl api.example.com")
	}
	if all[9].Text != "Running mysql" {
		t.Errorf("joined short flags mysql = %q, want %q", all[9].Text, "Running mysql")
	}
	if all[10].Text != "Running curl api.example.com" {
		t.Errorf("joined short flags curl = %q, want %q", all[10].Text, "Running curl api.example.com")
	}
}

func TestToolStep(t *testing.T) {
	e := &StepExtractor{San: NewStepSanitizer("/w", "/w", "/w", "/h", nil, nil), MCPName: "acme", Label: acmeSteps}
	st, ok := e.ToolStep("c1", "acme:claim_task", nil, "")
	if !ok || st.Text != "Claiming task" {
		t.Fatalf("Codex-style MCP name: %+v %v", st, ok)
	}
	if _, ok := e.ToolStep("c1", "acme:claim_task", nil, ""); ok {
		t.Error("the same call id twice made two steps")
	}
	raw, _ := json.Marshal("go test ./...")
	st, _ = e.ToolStep("c2", "bash", map[string]json.RawMessage{"command": raw}, "")
	if st.Text != "Running go test ./..." {
		t.Errorf("bash: %q", st.Text)
	}
	if st, _ := e.ToolStep("c3", "Agent", nil, ""); st.Text != "Starting subagent 1" {
		t.Errorf("subagent: %q", st.Text)
	}
	if st, _ := e.ToolStep("c4", "Read", map[string]json.RawMessage{"file_path": json.RawMessage(`"/w/a.go"`)}, "c3"); st.Text != "Subagent 1: Reading a.go" {
		t.Errorf("subagent's step: %q", st.Text)
	}
}

// Without labels, and with the app's own config folder denied.
func TestStepDefaults(t *testing.T) {
	e := &StepExtractor{San: NewStepSanitizer("/w", "/w", "/w", "/h", nil, []string{".config/acme", "~/.acme", "/w/private"})}
	for i, c := range []struct{ tool, path, want string }{
		{"mcp__app__whisper", "", "Calling whisper"},
		{"mcp__other__thing", "", "Calling other__thing"},
		{"Read", "/w/a.go", "Reading a.go"},
		{"Read", "/h/.config/acme/key.json", "Reading file"},
		{"Read", "/w/.env", "Reading file"},
		{"Read", "/h/.acme/key", "Reading file"},
		{"Read", "/w/private/a.txt", "Reading file"},
	} {
		in, _ := json.Marshal(map[string]string{"file_path": c.path})
		if st, ok := e.ToolStep(string(rune('a'+i)), c.tool, ToolInput(in), ""); !ok || st.Text != c.want {
			t.Errorf("%s %s: %q, want %q", c.tool, c.path, st.Text, c.want)
		}
	}
	// A label for a built-in tool wins, and is redacted like any step.
	e.Label = func(server, tool string) string {
		if server == "" && tool == "bash" {
			return "Working on it"
		}
		return ""
	}
	if st, _ := e.ToolStep("z", "Bash", nil, ""); st.Text != "Working on it" {
		t.Errorf("labelled bash: %q", st.Text)
	}
}

// The app's own key format is redacted through Spec.Redactor.
func TestStepRedactor(t *testing.T) {
	key := "acmekey" + "-" + "one"
	in, _ := json.Marshal(map[string]string{"command": "deploy " + key + " now"})
	spec := Spec{WorkDir: "/w", Redactor: redact.New(redact.Pattern{Kind: "Acme key", RE: regexp.MustCompile(`acmekey-\w+`)})}
	if st, _ := spec.Extractor().ToolStep("a", "bash", ToolInput(in), ""); st.Text != "Running deploy now" {
		t.Errorf("step %q", st.Text)
	}
}
