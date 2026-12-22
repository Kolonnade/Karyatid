package guard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/Kolonnade/Karyatid/cli"
)

// How often is a loop (see Loop).
const (
	// LoopFailures is how many failures in a row stop a run.
	LoopFailures = 3
	// LoopRepeats is how many identical calls in a row stop a run, failing
	// or not.
	LoopRepeats = 10
)

// ErrLooping is what Loop.Feed's error matches with errors.Is. The session of
// a run stopped this way holds the loop, and a resumed model tends to repeat
// it: start the next run in a new session.
var ErrLooping = errors.New("looping")

type loopError struct{ msg string }

func (e loopError) Error() string        { return e.msg }
func (e loopError) Is(target error) bool { return target == ErrLooping }

// toolCall is one tool call as the guard compares them.
type toolCall struct {
	name string // shown
	key  string // name and canonical arguments
}

// Loop watches one run's tool calls and their results, and says when the run
// is plainly looping:
//
//   - the same call (tool and arguments) fails LoopFailures times in a row;
//   - the same tool is refused for invalid arguments LoopFailures times in
//     a row, whatever arguments it was given;
//   - the same call is made LoopRepeats times in a row, failing or not.
//
// "In a row" means no other tool call came in between: a call that fails,
// an edit, then the same call again is work, not a loop.
//
// A model can get stuck calling a tool the same wrong way, over and over,
// without ever going quiet, so a stall check never fires: one model repeated a
// call without its arguments 170 times across three runs, each stopped by hand.
type Loop struct {
	// Describe, when set, names a call from its tool and arguments ("" keeps
	// the tool's name). Set it for a tool that calls other tools by name, so
	// that the error names the inner tool and refusals are counted for each
	// inner tool. Set it before the first Feed.
	Describe func(tool string, input json.RawMessage) string

	mu      sync.Mutex
	runtime string
	pending map[string]toolCall // Claude: tool_use id → its call
	done    map[string]bool

	lastKey string
	same    int
	failKey string
	fails   int
	badTool string
	bad     int
	tripped bool
}

// NewLoop returns a guard for one run of a runtime (see package cli). For an
// unknown runtime it never trips.
func NewLoop(runtime string) *Loop {
	return &Loop{runtime: runtime, pending: map[string]toolCall{}, done: map[string]bool{}}
}

// Feed reads one line of the CLI's JSON stream. When the run should stop it
// returns an error that is ErrLooping, once; other lines, and everything after
// that, return nil. A nil Loop accepts everything.
func (g *Loop) Feed(line []byte) error {
	if g == nil {
		return nil
	}
	l := bytes.TrimSpace(line)
	if len(l) == 0 || l[0] != '{' {
		return nil
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(l, &m) != nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.tripped {
		return nil
	}
	var err error
	switch g.runtime {
	case cli.Claude:
		err = g.feedClaude(m)
	case cli.Codex:
		err = g.feedCodex(m)
	case cli.OpenCode:
		err = g.feedOpenCode(m)
	}
	if err != nil {
		g.tripped = true
	}
	return err
}

func (g *Loop) feedOpenCode(m map[string]json.RawMessage) error {
	if str(m, "type") != "tool_use" {
		return nil
	}
	var p struct {
		ID     string `json:"id"`
		CallID string `json:"callID"`
		Tool   string `json:"tool"`
		State  struct {
			Status string          `json:"status"`
			Input  json.RawMessage `json:"input"`
			Error  string          `json:"error"`
		} `json:"state"`
	}
	if json.Unmarshal(m["part"], &p) != nil || p.Tool == "" {
		return nil
	}
	if p.State.Status != "completed" && p.State.Status != "error" {
		return nil
	}
	id := p.CallID
	if id == "" {
		id = p.ID
	}
	if id != "" {
		if g.done[id] {
			return nil
		}
		g.done[id] = true
	}
	return g.result(g.newToolCall(p.Tool, p.State.Input), p.State.Status == "error", p.State.Error)
}

func (g *Loop) feedClaude(m map[string]json.RawMessage) error {
	var msg struct {
		Content []struct {
			Type      string          `json:"type"`
			ID        string          `json:"id"`
			Name      string          `json:"name"`
			Input     json.RawMessage `json:"input"`
			ToolUseID string          `json:"tool_use_id"`
			IsError   bool            `json:"is_error"`
			Content   json.RawMessage `json:"content"`
		} `json:"content"`
	}
	switch str(m, "type") {
	case "assistant", "user":
	default:
		return nil
	}
	if json.Unmarshal(m["message"], &msg) != nil {
		return nil
	}
	for _, c := range msg.Content {
		switch c.Type {
		case "tool_use":
			if c.ID != "" {
				g.pending[c.ID] = g.newToolCall(c.Name, c.Input)
			}
		case "tool_result":
			call, ok := g.pending[c.ToolUseID]
			if !ok {
				continue
			}
			delete(g.pending, c.ToolUseID)
			if err := g.result(call, c.IsError, resultText(c.Content)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g *Loop) feedCodex(m map[string]json.RawMessage) error {
	if str(m, "type") != "item.completed" {
		return nil
	}
	var it struct {
		ID        string          `json:"id"`
		Type      string          `json:"type"`
		Command   string          `json:"command"`
		ExitCode  *int            `json:"exit_code"`
		Status    string          `json:"status"`
		Server    string          `json:"server"`
		Tool      string          `json:"tool"`
		Arguments json.RawMessage `json:"arguments"`
		Error     *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(m["item"], &it) != nil {
		return nil
	}
	if it.ID != "" {
		if g.done[it.ID] {
			return nil
		}
		g.done[it.ID] = true
	}
	switch it.Type {
	case "command_execution":
		args, _ := json.Marshal(it.Command)
		failed := it.Status == "failed" || (it.ExitCode != nil && *it.ExitCode != 0)
		return g.result(g.newToolCall("shell", args), failed, "")
	case "mcp_tool_call":
		name := it.Tool
		if it.Server != "" {
			name = it.Server + ":" + name
		}
		msg := ""
		if it.Error != nil {
			msg = it.Error.Message
		}
		return g.result(g.newToolCall(name, it.Arguments), it.Status == "failed" || it.Error != nil, msg)
	}
	return nil
}

// result counts one finished call.
func (g *Loop) result(c toolCall, failed bool, msg string) error {
	if c.key == g.lastKey {
		g.same++
	} else {
		g.lastKey, g.same = c.key, 1
	}
	switch {
	case !failed:
		g.failKey, g.fails = "", 0
	case c.key == g.failKey:
		g.fails++
	default:
		g.failKey, g.fails = c.key, 1
	}
	switch {
	case failed && invalidArguments(msg) && c.name == g.badTool:
		g.bad++
	case failed && invalidArguments(msg):
		g.badTool, g.bad = c.name, 1
	default:
		g.badTool, g.bad = "", 0
	}
	why := oneLine(truncate(strings.TrimSpace(msg), 200))
	switch {
	case g.fails >= LoopFailures:
		s := fmt.Sprintf("stopped: %s failed %d times in a row with the same arguments", c.name, g.fails)
		if why != "" {
			s += ": " + why
		}
		return loopError{s}
	case g.bad >= LoopFailures:
		return loopError{fmt.Sprintf("stopped: %s was called with invalid arguments %d times in a row: %s", c.name, g.bad, why)}
	case g.same >= LoopRepeats:
		return loopError{fmt.Sprintf("stopped: %s was called %d times in a row with the same arguments", c.name, g.same)}
	}
	return nil
}

// newToolCall names a call and keys it by its arguments.
func (g *Loop) newToolCall(tool string, input json.RawMessage) toolCall {
	name := tool
	if g.Describe != nil {
		if n := g.Describe(tool, input); n != "" {
			name = n
		}
	}
	var in map[string]json.RawMessage
	_ = json.Unmarshal(input, &in)
	// Re-marshalling a map sorts its keys, so equal arguments compare equal.
	canon := input
	if in != nil {
		canon, _ = json.Marshal(in)
	}
	return toolCall{name: name, key: tool + "\x00" + string(canon)}
}

// invalidArguments reports whether a tool's error says it was called
// wrongly, rather than that it ran and failed.
func invalidArguments(msg string) bool {
	m := strings.ToLower(msg)
	for _, s := range []string{"invalid arguments", "invalid argument", "missing properties", "missing required", "required property",
		"validating \"arguments\"", "inputvalidationerror", "invalid input", "unexpected property", "additional properties"} {
		if strings.Contains(m, s) {
			return true
		}
	}
	return false
}

// resultText is a Claude tool_result's text: a string or text blocks.
func resultText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &blocks) == nil {
		var b strings.Builder
		for _, x := range blocks {
			if x.Type == "text" {
				b.WriteString(x.Text)
			}
		}
		return b.String()
	}
	return ""
}

func str(m map[string]json.RawMessage, k string) string {
	var s string
	_ = json.Unmarshal(m[k], &s)
	return s
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// truncate shortens s to n bytes (on a rune boundary) with an ellipsis.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
