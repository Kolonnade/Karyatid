// Package usage reads what a run cost, in tokens and dollars, from a coding CLI's
// own output.
//
// Token counts are normalized across runtimes:
//   - InputTokens is fresh (uncached) input, cache reads and writes not
//     included;
//   - OutputTokens is all output, reasoning included; ReasoningTokens is
//     the part of it that was reasoning, when the runtime says;
//   - the total is input + cache read + cache write + output.
//
// A resumed session is where this goes wrong: Claude Code and Codex print the
// session's running totals, not the run's. [FromClaude] and [CodexRunUsage] tell
// them apart.
//
// Nothing here is a secret: no key and no prompt text.
package usage

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Kolonnade/Karyatid/cli"
)

// Cost kinds: who pays for the tokens.
const (
	// CostBilled: pay-per-token API use (an API key, OpenRouter): the cost
	// is what was charged, or the list price of what was used.
	CostBilled = "billed"
	// CostAPIEquivalent: a subscription login (Claude Max/Pro, a ChatGPT
	// plan) or another provider login: nothing per token was charged; the
	// cost is what the same tokens would cost through the API.
	CostAPIEquivalent = "api_equivalent"
	// CostUnknown: tokens are known but no price is (a model missing
	// from the price table, a free model).
	CostUnknown = "unknown"
)

// Usage is one run's usage.
type Usage struct {
	// Runtime is the CLI (see package cli), Model the model that did most of
	// the work.
	Runtime string `json:"runtime,omitempty"`
	Model   string `json:"model,omitempty"`
	// The tokens, as the package comment counts them.
	InputTokens      int64 `json:"input_tokens"`
	OutputTokens     int64 `json:"output_tokens"`
	ReasoningTokens  int64 `json:"reasoning_tokens"`
	CacheReadTokens  int64 `json:"cache_read_tokens"`
	CacheWriteTokens int64 `json:"cache_write_tokens"`
	// CostUSD is nil when no price is known. CostKind says who pays it.
	CostUSD  *float64 `json:"cost_usd"`
	CostKind string   `json:"cost_kind"`
	// Turns are the model's turns (requests) in the run, ToolCalls its
	// tool calls, when the runtime reports them (0: not reported).
	Turns     int `json:"turns,omitempty"`
	ToolCalls int `json:"tool_calls,omitempty"`

	// What explains the tokens. These are the caller's to fill in; nothing in
	// this package sets them. Fresh: the run started a new CLI session
	// (FreshReason says why); else it resumed one that had SessionTurns
	// turns and about SessionChars characters before this run.
	Fresh        bool   `json:"fresh"`
	FreshReason  string `json:"fresh_reason,omitempty"`
	SessionTurns int    `json:"session_turns"`
	SessionChars int    `json:"session_chars"`
	// PromptChars is the size of the prompt (system and user), Prompt the
	// sizes of its parts, by names of the caller's own.
	PromptChars int            `json:"prompt_chars"`
	Prompt      map[string]int `json:"prompt_parts,omitempty"`
	// DurationMS is how long the CLI ran, attempts included.
	DurationMS int64 `json:"duration_ms,omitempty"`

	// Context is the session's context at the end of the run, in tokens:
	// the last model call's input (cache reads and writes included) and
	// output, which the next turn reads again. 0: not known. Only ClaudeLive
	// sets it. It is not marshalled.
	Context int64 `json:"-"`
}

// Why a run started a fresh session (Usage.FreshReason). A caller may use more
// reasons of its own.
const (
	// FreshNoSession: none was saved.
	FreshNoSession = "no_session"
	// FreshChanged: the agent's instructions changed.
	FreshChanged = "instructions_changed"
	// FreshProfile: the agent switched to another profile or model.
	FreshProfile = "profile_switched"
	// FreshFull: the saved session reached its turn or size limit.
	FreshFull = "session_full"
	// FreshResumeError: the CLI could not resume the saved session.
	FreshResumeError = "resume_failed"
)

// Tokens is the run's total tokens.
func (u *Usage) Tokens() int64 {
	return u.InputTokens + u.CacheReadTokens + u.CacheWriteTokens + u.OutputTokens
}

// Empty reports whether u holds no tokens and no cost. It is true for nil.
func (u *Usage) Empty() bool { return u == nil || (u.Tokens() == 0 && u.CostUSD == nil) }

// Add adds another attempt's usage (a resume that failed, then a fresh
// session): both were used.
func (u *Usage) Add(o *Usage) {
	if o == nil {
		return
	}
	u.InputTokens += o.InputTokens
	u.OutputTokens += o.OutputTokens
	u.ReasoningTokens += o.ReasoningTokens
	u.CacheReadTokens += o.CacheReadTokens
	u.CacheWriteTokens += o.CacheWriteTokens
	u.Turns += o.Turns
	u.ToolCalls += o.ToolCalls
	if o.CostUSD != nil {
		c := *o.CostUSD
		if u.CostUSD != nil {
			c += *u.CostUSD
		}
		u.CostUSD = &c
	}
	if o.Model != "" {
		u.Model = o.Model
	}
	if o.Context > 0 {
		u.Context = o.Context
	}
	if o.CostKind != "" && (u.CostKind == "" || u.CostKind == CostUnknown) {
		u.CostKind = o.CostKind
	}
}

func f64(v float64) *float64 { return &v }

// feed reads the usage from Claude Code's stream-json: the init
// event's apiKeySource (how it is signed in) and each result event's own
// usage. A result's modelUsage and total_cost_usd are the
// session's running totals, carried across --resume (Claude Code
// 2.1.346), so a resumed run would report everything earlier in its
// session. The run's own usage is model_usage_since_last_result (per
// model, subagents included, with Claude Code's cost at list prices),
// summed over the run's results: a run given several prompts prints one per
// turn. Without it (an older Claude Code), tokens come from the result's
// usage and the cost from the change in total_cost_usd since the run's
// previous result; for the run's first result the running total is the
// run's own only when it matches that result's usage, else the cost is
// unknown. The cost is billed with an API key, API-equivalent on a
// subscription login (apiKeySource "none").
func (c *claudeRun) feed(m map[string]json.RawMessage) {
	u := &c.u
	switch str(m, "type") {
	case "system":
		if str(m, "subtype") == "init" {
			c.apiKeySource = str(m, "apiKeySource")
			if u.Model == "" {
				u.Model = str(m, "model")
			}
		}
	case "assistant":
		var msg struct {
			Content []struct {
				Type string `json:"type"`
			} `json:"content"`
		}
		if json.Unmarshal(m["message"], &msg) == nil {
			for _, c := range msg.Content {
				if c.Type == "tool_use" {
					u.ToolCalls++
				}
			}
		}
	case "result":
		type modelUsage struct {
			Input      int64    `json:"inputTokens"`
			Output     int64    `json:"outputTokens"`
			CacheRead  int64    `json:"cacheReadInputTokens"`
			CacheWrite int64    `json:"cacheCreationInputTokens"`
			Thinking   int64    `json:"thinkingTokens"`
			Cost       *float64 `json:"costUSD"`
		}
		var r struct {
			Cost  *float64 `json:"total_cost_usd"`
			Turns int      `json:"num_turns"`
			Usage struct {
				Input      int64 `json:"input_tokens"`
				Output     int64 `json:"output_tokens"`
				CacheRead  int64 `json:"cache_read_input_tokens"`
				CacheWrite int64 `json:"cache_creation_input_tokens"`
				Details    struct {
					Thinking int64 `json:"thinking_tokens"`
				} `json:"output_tokens_details"`
			} `json:"usage"`
			Since      map[string]modelUsage `json:"model_usage_since_last_result"`
			ModelUsage map[string]modelUsage `json:"modelUsage"`
		}
		if json.Unmarshal(mustJSON(m), &r) != nil {
			return
		}
		first := c.results == 0
		c.results++
		u.Turns += r.Turns
		if r.Since != nil {
			for name, mu := range r.Since {
				u.InputTokens += mu.Input
				u.OutputTokens += mu.Output
				u.CacheReadTokens += mu.CacheRead
				u.CacheWriteTokens += mu.CacheWrite
				u.ReasoningTokens += mu.Thinking
				if mu.Cost != nil {
					c.addCost(name, *mu.Cost)
				} else if mu.Input+mu.Output+mu.CacheRead+mu.CacheWrite > 0 {
					c.costGap = true
				}
			}
			c.prevTotal = r.Cost
			break
		}
		// An older Claude Code: no per-result model usage.
		own := r.Usage.Input + r.Usage.Output + r.Usage.CacheRead + r.Usage.CacheWrite
		var total int64
		for _, mu := range r.ModelUsage {
			total += mu.Input + mu.Output + mu.CacheRead + mu.CacheWrite
		}
		if own > 0 {
			u.InputTokens += r.Usage.Input
			u.OutputTokens += r.Usage.Output
			u.CacheReadTokens += r.Usage.CacheRead
			u.CacheWriteTokens += r.Usage.CacheWrite
			u.ReasoningTokens += r.Usage.Details.Thinking
		} else {
			// Not even usage: the change in the running totals since the
			// run's previous result (the first result: all of them).
			for name, mu := range r.ModelUsage {
				p := c.prevModels[name]
				u.InputTokens += max(mu.Input-p.Input, 0)
				u.OutputTokens += max(mu.Output-p.Output, 0)
				u.CacheReadTokens += max(mu.CacheRead-p.CacheRead, 0)
				u.CacheWriteTokens += max(mu.CacheWrite-p.CacheWrite, 0)
				u.ReasoningTokens += max(mu.Thinking-p.Thinking, 0)
			}
		}
		c.prevModels = map[string]claudeTokens{}
		for name, mu := range r.ModelUsage {
			c.prevModels[name] = claudeTokens{mu.Input, mu.Output, mu.CacheRead, mu.CacheWrite, mu.Thinking}
		}
		switch {
		case r.Cost == nil:
			if own > 0 {
				c.costGap = true
			}
		case !first && c.prevTotal != nil:
			c.addCost("", max(*r.Cost-*c.prevTotal, 0))
		case first && (own == 0 || own == total):
			// The session so far is this result: the total is its own.
			c.addCost("", *r.Cost)
		default:
			c.costGap = true
		}
		c.prevTotal = r.Cost
		// The model named is the one that cost most in the session.
		best := -1.0
		for name, mu := range r.ModelUsage {
			if mu.Cost != nil && *mu.Cost > best {
				best, c.oldModel = *mu.Cost, name
			}
		}
	}
}

// claudeTokens are one model's tokens in a result.
type claudeTokens struct{ Input, Output, CacheRead, CacheWrite, Thinking int64 }

// claudeRun reads one claude run's events.
type claudeRun struct {
	u            Usage
	apiKeySource string // from the init event; "" when there was none
	results      int
	prevTotal    *float64
	prevModels   map[string]claudeTokens
	cost         float64
	priced       bool
	costGap      bool // a result's cost could not be told apart
	modelCost    map[string]float64
	oldModel     string
}

func (c *claudeRun) addCost(model string, v float64) {
	c.cost += v
	c.priced = true
	if model != "" {
		if c.modelCost == nil {
			c.modelCost = map[string]float64{}
		}
		c.modelCost[model] += v
	}
}

// finish sets the run's cost and model from its results: no cost
// when one of them could not be told apart from the session's earlier
// usage; the model named is the one that cost most.
func (c *claudeRun) finish() {
	u := &c.u
	defer func() { u.CostKind = ClaudeCostKind(u, c.apiKeySource) }()
	if c.results == 0 {
		return
	}
	u.CostUSD = nil
	if c.priced && !c.costGap {
		u.CostUSD = f64(c.cost)
	}
	best, bestName := -1.0, ""
	for name, v := range c.modelCost {
		if v > best || (v == best && name < bestName) {
			best, bestName = v, name
		}
	}
	if bestName != "" {
		u.Model = bestName
	} else if c.oldModel != "" {
		u.Model = c.oldModel
	}
}

// ClaudeLive tracks per-turn usage from Claude Code's stream-json lines as they
// arrive, so a run stopped before its final result event still reports its
// partial usage (without a cost). The zero value is ready. It is not safe for
// concurrent use.
type ClaudeLive struct {
	apiKeySource string
	model        string
	toolCalls    int
	msgs         map[string]claudeMsgUsage
	order        []string
}

type claudeMsgUsage struct {
	model      string
	input      int64
	output     int64
	reasoning  int64
	cacheRead  int64
	cacheWrite int64
}

// Feed reads one line of the stream; a line that isn't JSON is skipped.
func (c *ClaudeLive) Feed(line []byte) {
	if len(line) == 0 || line[0] != '{' {
		return
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(line, &m) != nil {
		return
	}
	switch str(m, "type") {
	case "system":
		if str(m, "subtype") == "init" {
			c.apiKeySource = str(m, "apiKeySource")
			if c.model == "" {
				c.model = str(m, "model")
			}
		}
	case "assistant":
		var msg struct {
			ID      string `json:"id"`
			Model   string `json:"model"`
			Content []struct {
				Type string `json:"type"`
			} `json:"content"`
			Usage struct {
				Input      int64 `json:"input_tokens"`
				Output     int64 `json:"output_tokens"`
				CacheRead  int64 `json:"cache_read_input_tokens"`
				CacheWrite int64 `json:"cache_creation_input_tokens"`
				Details    struct {
					Thinking int64 `json:"thinking_tokens"`
				} `json:"output_tokens_details"`
			} `json:"usage"`
		}
		if json.Unmarshal(m["message"], &msg) != nil {
			return
		}
		for _, b := range msg.Content {
			if b.Type == "tool_use" {
				c.toolCalls++
			}
		}
		key := msg.ID
		if key == "" {
			key = "#" + strconv.Itoa(len(c.order))
		}
		if c.msgs == nil {
			c.msgs = map[string]claudeMsgUsage{}
		}
		if _, ok := c.msgs[key]; !ok {
			c.order = append(c.order, key)
		}
		c.msgs[key] = claudeMsgUsage{
			model:      msg.Model,
			input:      msg.Usage.Input,
			output:     msg.Usage.Output,
			reasoning:  msg.Usage.Details.Thinking,
			cacheRead:  msg.Usage.CacheRead,
			cacheWrite: msg.Usage.CacheWrite,
		}
		if msg.Model != "" {
			c.model = msg.Model
		}
	}
}

// Usage is the usage so far, or nil when there is none. Its Context is the last
// model call's, which FromClaude can't tell.
func (c *ClaudeLive) Usage() *Usage {
	if c == nil || (len(c.order) == 0 && c.toolCalls == 0) {
		return nil
	}
	u := &Usage{
		Runtime:   cli.Claude,
		Model:     c.model,
		Turns:     len(c.order),
		ToolCalls: c.toolCalls,
	}
	for _, k := range c.order {
		mu := c.msgs[k]
		u.InputTokens += mu.input
		u.OutputTokens += mu.output
		u.ReasoningTokens += mu.reasoning
		u.CacheReadTokens += mu.cacheRead
		u.CacheWriteTokens += mu.cacheWrite
	}
	if n := len(c.order); n > 0 {
		last := c.msgs[c.order[n-1]]
		u.Context = last.input + last.cacheRead + last.cacheWrite + last.output
	}
	u.CostKind = ClaudeCostKind(u, c.apiKeySource)
	if u.Empty() && u.ToolCalls == 0 {
		return nil
	}
	return u
}

// ClaudeCostKind is the cost kind of a Claude Code run from its init event's
// apiKeySource: "none" is a claude.ai login (a subscription); any other source
// (ANTHROPIC_API_KEY, apiKeyHelper, a console login's key) pays per token. It is
// CostUnknown without a cost or a source.
func ClaudeCostKind(u *Usage, apiKeySource string) string {
	switch {
	case u.CostUSD == nil:
		return CostUnknown
	case apiKeySource == "":
		return CostUnknown
	case apiKeySource == "none":
		return CostAPIEquivalent
	}
	return CostBilled
}

// codexUsage reads Codex's exec --json: turn.completed carries the
// thread's running token totals (input_tokens includes the cached part;
// output_tokens includes reasoning), carried across exec resume (codex-cli
// 0.177.1). The last one is kept; a resumed run's earlier usage is
// taken off by CodexRunUsage. Codex reports no cost and no model.
func codexUsage(u *Usage, m map[string]json.RawMessage) {
	switch str(m, "type") {
	case "turn.completed":
		var t codexTokens
		if json.Unmarshal(m["usage"], &t) != nil {
			return
		}
		u.InputTokens, u.CacheReadTokens, u.CacheWriteTokens, u.OutputTokens, u.ReasoningTokens = t.normalized()
		u.Turns++
	case "item.completed":
		var it struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(m["item"], &it) == nil {
			switch it.Type {
			case "command_execution", "mcp_tool_call", "file_change", "web_search":
				u.ToolCalls++
			}
		}
	}
}

// codexTokens is Codex's token usage, as exec --json and the rollout's
// token_count events print it.
type codexTokens struct {
	Input      int64 `json:"input_tokens"`
	Cached     int64 `json:"cached_input_tokens"`
	CacheWrite int64 `json:"cache_write_input_tokens"`
	Output     int64 `json:"output_tokens"`
	Reasoning  int64 `json:"reasoning_output_tokens"`
}

// normalized is fresh input, cache read, cache write, output and reasoning.
func (t codexTokens) normalized() (in, read, write, out, reasoning int64) {
	return max(t.Input-t.Cached-t.CacheWrite, 0), t.Cached, t.CacheWrite, t.Output, t.Reasoning
}

// CodexRunUsage takes a resumed thread's earlier usage off u, which holds
// the thread's running totals after the run, as FromCodex read them. The earlier usage is
// the total in the thread's rollout file (codexHome/sessions) at the last
// token_count before the run's first turn: the run had u.Turns turns, the
// last ones in the file. It reports whether the rollout was found; without it u
// stays the thread's total. Call it only for a run that resumed a thread.
func CodexRunUsage(u *Usage, codexHome, threadID string) bool {
	f := codexRollout(codexHome, threadID)
	if f == "" {
		return false
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return false
	}
	// The total before each task_started, in order.
	var before []codexTokens
	var total codexTokens
	for _, l := range bytes.Split(b, []byte("\n")) {
		if !bytes.Contains(l, []byte(`"task_started"`)) && !bytes.Contains(l, []byte(`"token_count"`)) {
			continue
		}
		var e struct {
			Type    string `json:"type"`
			Payload struct {
				Type string `json:"type"`
				Info *struct {
					Total codexTokens `json:"total_token_usage"`
				} `json:"info"`
			} `json:"payload"`
		}
		if json.Unmarshal(l, &e) != nil || e.Type != "event_msg" {
			continue
		}
		switch e.Payload.Type {
		case "task_started":
			before = append(before, total)
		case "token_count":
			if e.Payload.Info != nil {
				total = e.Payload.Info.Total
			}
		}
	}
	n := max(u.Turns, 1)
	if len(before) < n {
		return true // every turn in the file is this run's
	}
	in, read, write, out, reasoning := before[len(before)-n].normalized()
	u.InputTokens = max(u.InputTokens-in, 0)
	u.CacheReadTokens = max(u.CacheReadTokens-read, 0)
	u.CacheWriteTokens = max(u.CacheWriteTokens-write, 0)
	u.OutputTokens = max(u.OutputTokens-out, 0)
	u.ReasoningTokens = max(u.ReasoningTokens-reasoning, 0)
	return true
}

// openCodeUsage reads OpenCode's run --format json: a step_finish event per
// model step, its part carrying the step's tokens (input without cache,
// output without reasoning) and cost (OpenCode's, from models.dev prices).
// A part can be sent more than once; seen keeps the last copy by id.
func openCodeUsage(steps map[string]openCodeStep, order *[]string, tools *int, m map[string]json.RawMessage) {
	switch str(m, "type") {
	case "step_finish":
		var p openCodeStep
		var id struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(m["part"], &p) != nil {
			return
		}
		_ = json.Unmarshal(m["part"], &id)
		key := id.ID
		if key == "" {
			key = "#" + strconv.Itoa(len(*order))
		}
		if _, ok := steps[key]; !ok {
			*order = append(*order, key)
		}
		steps[key] = p
	case "tool_use":
		*tools++
	}
}

type openCodeStep struct {
	Tokens struct {
		Input     int64 `json:"input"`
		Output    int64 `json:"output"`
		Reasoning int64 `json:"reasoning"`
		Cache     struct {
			Read  int64 `json:"read"`
			Write int64 `json:"write"`
		} `json:"cache"`
	} `json:"tokens"`
	Cost *float64 `json:"cost"`
}

func openCodeTotal(u *Usage, steps map[string]openCodeStep, order []string, tools int) {
	var cost float64
	priced := false
	for _, k := range order {
		s := steps[k]
		u.InputTokens += s.Tokens.Input
		u.OutputTokens += s.Tokens.Output + s.Tokens.Reasoning
		u.ReasoningTokens += s.Tokens.Reasoning
		u.CacheReadTokens += s.Tokens.Cache.Read
		u.CacheWriteTokens += s.Tokens.Cache.Write
		if s.Cost != nil {
			cost += *s.Cost
			priced = true
		}
	}
	u.Turns = len(order)
	u.ToolCalls = tools
	if priced {
		u.CostUSD = f64(cost)
	}
}

// OpenCodeCostKind is the cost kind of an OpenCode run from u.Model's provider,
// so set Model (provider/model) first. OpenRouter and OpenCode Zen charge per token (billed);
// a provider login (Anthropic, OpenAI, Copilot…) may be a subscription, so
// its cost is API-equivalent. A cost of 0 with tokens used is a free model
// or a provider without prices: no cost is claimed, and CostUSD becomes nil.
func OpenCodeCostKind(u *Usage) string {
	if u.CostUSD != nil && *u.CostUSD == 0 && u.Tokens() > 0 {
		u.CostUSD = nil
	}
	if u.CostUSD == nil {
		return CostUnknown
	}
	provider, _, _ := strings.Cut(u.Model, "/")
	switch provider {
	case "openrouter", "opencode":
		return CostBilled
	}
	return CostAPIEquivalent
}

// Prices for Codex (OpenAI models) in US dollars per million tokens: input, cached
// input, output. Codex reports tokens but no cost, so CodexPriced prices them.
// Source: OpenAI's API list prices as OpenRouter's public catalogue
// (https://openrouter.ai/api/v1/models, the openai/* models) listed them
// on 2026-11-22. A model not here gets tokens only, never a guessed cost.
//
// CodexPricesDate is the day the prices were taken.
const CodexPricesDate = "2026-11-22"

// codexPrices is the table CodexPricesDate describes.
var codexPrices = map[string]struct{ In, Cached, Out float64 }{
	"gpt-6.2-astra":      {8, 0.4, 40},
	"gpt-6.2-sol":        {2, 0.1, 10},
	"gpt-6.1-sol":        {2, 0.1, 10},
	"gpt-6.1-terra":      {1, 0.05, 5},
	"gpt-6-astra":        {10, 1, 50},
	"gpt-6-sol":          {2, 0.2, 10},
	"gpt-6-luna":         {0.1, 0.01, 0.5},
	"gpt-5.6-sol":        {4, 0.4, 20},
	"gpt-5.6-terra":      {2, 0.2, 12},
	"gpt-5.6-luna":       {0.2, 0.02, 1.2},
	"gpt-5.5":            {5, 0.5, 30},
	"gpt-5.4":            {2.5, 0.25, 15},
	"gpt-5.4-mini":       {0.75, 0.075, 4.5},
	"gpt-5.3-codex":      {1.75, 0.175, 14},
	"gpt-5.2-codex":      {1.75, 0.175, 14},
	"gpt-5.2":            {1.75, 0.175, 14},
	"gpt-5.1-codex-max":  {1.25, 0.125, 10},
	"gpt-5.1-codex":      {1.25, 0.125, 10},
	"gpt-5.1-codex-mini": {0.25, 0.025, 2},
	"gpt-5.1":            {1.25, 0.125, 10},
	"gpt-5-codex":        {1.25, 0.125, 10},
	"gpt-5":              {1.25, 0.125, 10},
	"gpt-5-mini":         {0.25, 0.025, 2},
}

// CodexCost prices u at the table's prices (nil for an unknown model).
// Cache writes are priced as fresh input.
func CodexCost(u *Usage) *float64 {
	p, ok := codexPrices[strings.ToLower(strings.TrimPrefix(u.Model, "openai/"))]
	if !ok {
		return nil
	}
	c := (float64(u.InputTokens+u.CacheWriteTokens)*p.In + float64(u.CacheReadTokens)*p.Cached + float64(u.OutputTokens)*p.Out) / 1e6
	return &c
}

// CodexAuthMode is how Codex is signed in: "apikey" or "chatgpt" (from
// auth.json's auth_mode; only that field is read), or "" when unknown.
// A CODEX_API_KEY in env, the run's environment, is an API key.
func CodexAuthMode(codexHome string, env []string) string {
	for _, e := range env {
		if strings.HasPrefix(e, "CODEX_API_KEY=") && len(e) > len("CODEX_API_KEY=") {
			return "apikey"
		}
	}
	if codexHome == "" {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(codexHome, "auth.json"))
	if err != nil {
		return ""
	}
	var a struct {
		Mode string `json:"auth_mode"`
	}
	if json.Unmarshal(b, &a) != nil {
		return ""
	}
	return strings.ToLower(a.Mode)
}

// codexRollout is the thread's rollout file under codexHome/sessions, or "".
func codexRollout(codexHome, threadID string) string {
	if codexHome == "" || threadID == "" || strings.ContainsAny(threadID, "/\\*?[") {
		return ""
	}
	files, _ := filepath.Glob(filepath.Join(codexHome, "sessions", "*", "*", "*", "rollout-*"+threadID+".jsonl"))
	if len(files) == 0 {
		return ""
	}
	return files[len(files)-1]
}

var codexModelRE = regexp.MustCompile(`"model":"([^"]+)"`)

// CodexSessionModel finds the model a Codex session used, from its rollout
// file under codexHome/sessions (the turn_context lines name it): exec
// --json does not say, and an agent without a model uses Codex's default.
func CodexSessionModel(codexHome, threadID string) string {
	path := codexRollout(codexHome, threadID)
	if path == "" {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 16<<20)
	model := ""
	for sc.Scan() {
		l := sc.Bytes()
		if !bytes.Contains(l, []byte(`"type":"turn_context"`)) {
			continue
		}
		if m := codexModelRE.FindSubmatch(l); m != nil {
			model = string(m[1])
		}
	}
	return model
}

func mustJSON(m map[string]json.RawMessage) []byte {
	b, _ := json.Marshal(m)
	return b
}

// CodexPriced fills in what Codex's output leaves out: the model (the
// agent's, else the session's from its rollout file), the cost at the
// price table's prices, and the cost kind: an API key pays per token
// (billed); a ChatGPT login is a subscription (API-equivalent).
func CodexPriced(u *Usage, model, codexHome string, env []string, threadID string) {
	u.Model = strings.TrimSpace(model)
	if u.Model == "" {
		u.Model = CodexSessionModel(codexHome, threadID)
	}
	u.CostUSD = CodexCost(u)
	switch {
	case u.CostUSD == nil:
		u.CostKind = CostUnknown
	case CodexAuthMode(codexHome, env) == "apikey":
		u.CostKind = CostBilled
	default:
		u.CostKind = CostAPIEquivalent
	}
}
