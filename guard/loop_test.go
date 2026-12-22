package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Kolonnade/Karyatid/cli"
)

func openCodeTool(id, tool, input, status, errMsg string) string {
	return fmt.Sprintf(`{"type":"tool_use","part":{"type":"tool","tool":%q,"callID":%q,"state":{"status":%q,"input":%s,"error":%q}}}`, tool, id, status, input, errMsg)
}

func feedAll(t *testing.T, g *Loop, lines ...string) (int, error) {
	t.Helper()
	for i, l := range lines {
		if err := g.Feed([]byte(l)); err != nil {
			return i, err
		}
	}
	return len(lines), nil
}

// A tool that calls other tools, called without the inner one's arguments and
// refused each time. Describe names the inner tool.
func TestLoopGuardSameFailingCall(t *testing.T) {
	g := NewLoop(cli.OpenCode)
	g.Describe = innerTool
	bad := `invalid arguments for get_agent: validating root: required: missing properties: ["agent"]`
	var lines []string
	for i := range 5 {
		lines = append(lines, openCodeTool(fmt.Sprint("c", i), "app_app_call", `{"tool":"get_agent"}`, "error", bad))
	}
	n, err := feedAll(t, g, lines...)
	if !errors.Is(err, ErrLooping) || n != 2 {
		t.Fatalf("stopped at %d: %v", n, err)
	}
	if !strings.Contains(err.Error(), "app_app_call get_agent failed 3 times in a row with the same arguments") || !strings.Contains(err.Error(), "missing properties") {
		t.Fatalf("%v", err)
	}
	// Once only.
	if err := g.Feed([]byte(lines[4])); err != nil {
		t.Fatalf("tripped twice: %v", err)
	}
}

// Invalid arguments, varied each time: still a misuse.
func TestLoopGuardInvalidArgumentsVaried(t *testing.T) {
	g := NewLoop(cli.OpenCode)
	_, err := feedAll(t, g,
		openCodeTool("a", "app_reply", `{"body":"x"}`, "error", "invalid arguments: missing properties: [\"inbox_id\"]"),
		openCodeTool("b", "app_reply", `{"body":"y"}`, "error", "invalid arguments: missing properties: [\"inbox_id\"]"),
		openCodeTool("c", "app_reply", `{"text":"z"}`, "error", "invalid arguments: missing properties: [\"inbox_id\"]"))
	if err == nil || !strings.Contains(err.Error(), "app_reply was called with invalid arguments 3 times in a row") {
		t.Fatalf("%v", err)
	}
}

// Work, not a loop: a failing test, an edit, the test again; and the same
// failure only twice.
func TestLoopGuardNotALoop(t *testing.T) {
	g := NewLoop(cli.OpenCode)
	var lines []string
	for i := range 6 {
		lines = append(lines,
			openCodeTool(fmt.Sprint("t", i), "bash", `{"command":"go test ./..."}`, "error", "exit status 1"),
			openCodeTool(fmt.Sprint("e", i), "edit", fmt.Sprintf(`{"path":"a.go","n":%d}`, i), "completed", ""))
	}
	lines = append(lines,
		openCodeTool("x1", "read", `{"path":"b"}`, "error", "no such file"),
		openCodeTool("x2", "read", `{"path":"b"}`, "error", "no such file"),
		openCodeTool("x3", "read", `{"path":"c"}`, "completed", ""),
		// A repeated event for a call already counted.
		openCodeTool("x3", "read", `{"path":"c"}`, "completed", ""))
	if n, err := feedAll(t, g, lines...); err != nil {
		t.Fatalf("stopped at %d: %v", n, err)
	}
}

// The same call succeeding, over and over.
func TestLoopGuardRepeats(t *testing.T) {
	g := NewLoop(cli.OpenCode)
	var lines []string
	for i := range LoopRepeats + 2 {
		// Key order doesn't matter.
		in := `{"room":"general","limit":5}`
		if i%2 == 1 {
			in = `{"limit":5,"room":"general"}`
		}
		lines = append(lines, openCodeTool(fmt.Sprint("r", i), "app_read_room", in, "completed", ""))
	}
	n, err := feedAll(t, g, lines...)
	if err == nil || n != LoopRepeats-1 || !strings.Contains(err.Error(), "called 10 times in a row") {
		t.Fatalf("stopped at %d: %v", n, err)
	}
}

func TestLoopGuardClaude(t *testing.T) {
	g := NewLoop(cli.Claude)
	var lines []string
	for i := range 3 {
		lines = append(lines,
			fmt.Sprintf(`{"type":"assistant","message":{"content":[{"type":"tool_use","id":"tu%d","name":"mcp__app__get_agent","input":{}}]}}`, i),
			fmt.Sprintf(`{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"tu%d","is_error":true,"content":[{"type":"text","text":"InputValidationError: agent is required"}]}]}}`, i))
	}
	_, err := feedAll(t, g, lines...)
	if err == nil || !strings.Contains(err.Error(), "mcp__app__get_agent failed 3 times") || !strings.Contains(err.Error(), "agent is required") {
		t.Fatalf("%v", err)
	}
}

func TestLoopGuardCodex(t *testing.T) {
	g := NewLoop(cli.Codex)
	var lines []string
	for i := range 3 {
		lines = append(lines,
			fmt.Sprintf(`{"type":"item.started","item":{"id":"m%d","type":"mcp_tool_call","server":"app","tool":"get_agent","arguments":{}}}`, i),
			fmt.Sprintf(`{"type":"item.completed","item":{"id":"m%d","type":"mcp_tool_call","server":"app","tool":"get_agent","arguments":{},"status":"failed","error":{"message":"invalid arguments for get_agent"}}}`, i))
	}
	_, err := feedAll(t, g, lines...)
	if err == nil || !strings.Contains(err.Error(), "app:get_agent failed 3 times") {
		t.Fatalf("%v", err)
	}
}

func innerTool(tool string, input json.RawMessage) string {
	var in struct {
		Tool string `json:"tool"`
	}
	if !strings.HasSuffix(tool, "app_call") || json.Unmarshal(input, &in) != nil || in.Tool == "" {
		return ""
	}
	return tool + " " + in.Tool
}

// Refusals are counted for each inner tool with Describe, and without it for
// the outer one.
func TestLoopGuardDescribe(t *testing.T) {
	var lines []string
	for i, inner := range []string{"a", "b", "c"} {
		lines = append(lines, openCodeTool(fmt.Sprint("c", i), "app_call", `{"tool":"`+inner+`"}`, "error", "invalid arguments"))
	}
	g := NewLoop(cli.OpenCode)
	g.Describe = innerTool
	if _, err := feedAll(t, g, lines...); err != nil {
		t.Errorf("three tools refused once each: %v", err)
	}
	if _, err := feedAll(t, NewLoop(cli.OpenCode), lines...); err == nil || !strings.Contains(err.Error(), "app_call was called with invalid arguments") {
		t.Errorf("without Describe: %v", err)
	}
	// Nothing to watch: no error.
	var none *Loop
	if none.Feed([]byte(lines[0])) != nil {
		t.Error("a nil Loop returned an error")
	}
}
