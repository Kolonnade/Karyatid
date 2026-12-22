package usage

import (
	"bufio"
	"bytes"
	"encoding/json"

	"github.com/Kolonnade/Karyatid/cli"
)

// FromClaude reads the usage from what one `claude -p` run printed, with
// --output-format stream-json (all of it, or only the lines guard.KeepClaude
// keeps) or json. It is the run's own usage, also when the run resumed a
// session. It is nil when the output holds none: a run stopped before its result
// has only ClaudeLive's.
func FromClaude(out []byte) *Usage {
	c := &claudeRun{u: Usage{Runtime: cli.Claude}}
	// --output-format json prints one object, possibly pretty-printed.
	var whole map[string]json.RawMessage
	if json.Unmarshal(bytes.TrimSpace(out), &whole) == nil {
		c.feed(whole)
	} else {
		jsonLines(out, c.feed)
	}
	c.finish()
	return nonEmpty(&c.u)
}

// FromCodex reads the usage from what one `codex exec --json` run printed, or
// nil when it holds none. Codex prints the thread's running totals and neither
// model nor cost: after a run that resumed a thread call CodexRunUsage, and then
// always CodexPriced.
func FromCodex(out []byte) *Usage {
	u := &Usage{Runtime: cli.Codex}
	jsonLines(out, func(m map[string]json.RawMessage) { codexUsage(u, m) })
	return nonEmpty(u)
}

// FromOpenCode reads the usage from what one `opencode run --format json` run
// printed, or nil when no model step finished. OpenCode doesn't name the model:
// set Model, then CostKind from OpenCodeCostKind.
func FromOpenCode(out []byte) *Usage {
	steps := map[string]openCodeStep{}
	var order []string
	tools := 0
	jsonLines(out, func(m map[string]json.RawMessage) { openCodeUsage(steps, &order, &tools, m) })
	if len(order) == 0 {
		return nil
	}
	u := &Usage{Runtime: cli.OpenCode}
	openCodeTotal(u, steps, order, tools)
	return u
}

// jsonLines calls f with each line of out that is a JSON object.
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

// nonEmpty is u, or nil when it holds nothing.
func nonEmpty(u *Usage) *Usage {
	if u.Empty() && u.Turns == 0 {
		return nil
	}
	return u
}
