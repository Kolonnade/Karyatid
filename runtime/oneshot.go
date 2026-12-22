package runtime

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Kolonnade/Karyatid/usage"
)

// Result is what a one-shot CLI run produced.
type Result struct {
	// Text is the final answer.
	Text string
	// SessionID resumes the session (Job.SessionID).
	SessionID string
	// Err is an error the CLI reported in its output.
	Err string
	// Usage is what the run used, nil when the CLI reported nothing.
	// Codex's lacks the model and cost: fill them in with
	// usage.CodexRunUsage and usage.CodexPriced.
	Usage *usage.Usage
}

// Parse reads the output of a one-shot run Build made. inv is that
// invocation (Codex's final answer is in its LastMessage file); it may be
// nil.
func Parse(rt string, stdout []byte, inv *Invocation) (Result, error) {
	switch rt {
	case Claude:
		return parseClaude(stdout)
	case Codex:
		return parseCodex(stdout, inv)
	case OpenCode:
		return parseOpenCode(stdout)
	}
	return Result{}, fmt.Errorf("unknown runtime %q", rt)
}

// jsonLines calls f for each line of out that is a JSON object.
func jsonLines(out []byte, f func(map[string]json.RawMessage)) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	for sc.Scan() {
		l := bytes.TrimSpace(sc.Bytes())
		if len(l) == 0 || l[0] != '{' {
			continue
		}
		var m map[string]json.RawMessage
		if json.Unmarshal(l, &m) == nil {
			f(m)
		}
	}
}

func str(m map[string]json.RawMessage, k string) string {
	var s string
	_ = json.Unmarshal(m[k], &s)
	return s
}

func parseClaude(out []byte) (Result, error) {
	var res *Result
	consider := func(m map[string]json.RawMessage) {
		if str(m, "type") != "result" {
			return
		}
		r := Result{Text: str(m, "result"), SessionID: str(m, "session_id")}
		var isErr bool
		_ = json.Unmarshal(m["is_error"], &isErr)
		if isErr {
			r.Err = orStr(strings.TrimSpace(r.Text), orStr(str(m, "subtype"), "error"))
			r.Text = ""
		}
		res = &r
	}
	// --output-format json prints one object, possibly pretty-printed.
	var whole map[string]json.RawMessage
	if json.Unmarshal(bytes.TrimSpace(out), &whole) == nil {
		consider(whole)
	} else {
		jsonLines(out, consider)
	}
	u := usage.FromClaude(out)
	if res == nil {
		return Result{Usage: u}, errors.New("claude printed no result")
	}
	res.Usage = u
	return *res, nil
}

func parseCodex(out []byte, inv *Invocation) (Result, error) {
	var r Result
	var lastMsg string
	jsonLines(out, func(m map[string]json.RawMessage) {
		switch str(m, "type") {
		case "thread.started":
			r.SessionID = str(m, "thread_id")
		case "item.completed":
			var it map[string]json.RawMessage
			if json.Unmarshal(m["item"], &it) == nil && str(it, "type") == "agent_message" {
				lastMsg = str(it, "text")
			}
		case "turn.failed":
			var e map[string]json.RawMessage
			if json.Unmarshal(m["error"], &e) == nil {
				r.Err = str(e, "message")
			}
			if r.Err == "" {
				r.Err = "turn failed"
			}
		case "error":
			if msg := str(m, "message"); msg != "" && r.Err == "" {
				r.Err = msg
			}
		}
	})
	r.Text = lastMsg
	if inv != nil && inv.LastMessage != "" {
		if b, err := os.ReadFile(inv.LastMessage); err == nil && strings.TrimSpace(string(b)) != "" {
			r.Text = string(b)
		}
	}
	if r.Text != "" && r.Err != "" {
		// A transient error (a retried stream) that still ended in an answer.
		r.Err = ""
	}
	r.Usage = usage.FromCodex(out)
	return r, nil
}

func parseOpenCode(out []byte) (Result, error) {
	var r Result
	// The final answer is the text of the last assistant message.
	var lastMsgID string
	texts := map[string][]string{}
	jsonLines(out, func(m map[string]json.RawMessage) {
		if id := str(m, "sessionID"); id != "" {
			r.SessionID = id
		}
		switch str(m, "type") {
		case "text":
			var p map[string]json.RawMessage
			if json.Unmarshal(m["part"], &p) == nil {
				id := str(p, "messageID")
				if t := str(p, "text"); t != "" {
					texts[id] = append(texts[id], t)
					lastMsgID = id
				}
			}
		case "error":
			var e map[string]json.RawMessage
			msg := ""
			if json.Unmarshal(m["error"], &e) == nil {
				var data map[string]json.RawMessage
				if json.Unmarshal(e["data"], &data) == nil {
					msg = str(data, "message")
				}
				if msg == "" {
					msg = str(e, "name")
				}
				if msg == "" {
					msg = str(e, "message")
				}
			}
			if msg == "" {
				msg = str(m, "message")
			}
			r.Err = orStr(msg, "error")
		}
	})
	if lastMsgID != "" || len(texts[""]) > 0 {
		r.Text = strings.Join(texts[lastMsgID], "")
	}
	if r.Text != "" {
		r.Err = ""
	}
	r.Usage = usage.FromOpenCode(out)
	return r, nil
}
