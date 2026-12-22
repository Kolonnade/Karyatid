// Package authretry handles a coding CLI's sign-in failures that pass by
// themselves.
//
// Claude Code sometimes exits at once with "Not logged in · Please run /login"
// though its owner is signed in: a sign-in refresh racing another claude
// process, or a passing fault at Anthropic. Such a failure costs no tokens and
// says nothing about the agent's work. So don't fail the run or drop its
// session: recognise it ([Failure]), hold every run of that CLI ([Gate]), and try
// again after each of [DefaultWaits]. Only when those run out, fail with what a
// [Prober] can tell of Anthropic.
package authretry

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Kolonnade/Karyatid/cli"
)

// DefaultWaits are pauses before each new try after a sign-in failure: about 15
// minutes in all.
func DefaultWaits() []time.Duration {
	return []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute}
}

// Where NewProber looks.
const (
	// ClaudeStatusURL is Anthropic's public status page (Statuspage JSON). It
	// often lags or misses an outage, so probe the API itself too.
	ClaudeStatusURL = "https://status.claude.com/api/v2/status.json"
	// AnthropicProbeURL is an API address to ask without a key: an answer (401
	// is the expected one) means the API is up; a server error or no answer
	// means it is down or unreachable from here.
	AnthropicProbeURL = "https://api.anthropic.com/v1/models"
)

// Gate pauses every run of a CLI while its sign-in is failing: the first run to
// fail holds it, the others wait instead of failing the same way, and the first
// try that works clears it. The zero value is open. It is safe for concurrent
// use.
type Gate struct {
	mu    sync.Mutex
	until time.Time
}

// Hold closes the gate until a time; it never shortens an earlier hold.
func (g *Gate) Hold(until time.Time) {
	g.mu.Lock()
	if until.After(g.until) {
		g.until = until
	}
	g.mu.Unlock()
}

// ClosedFor is how long the gate stays closed from now (0 when open).
func (g *Gate) ClosedFor() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	if d := time.Until(g.until); d > 0 {
		return d
	}
	return 0
}

// Clear opens the gate. A run already in Wait still waits out the hold it saw.
func (g *Gate) Clear() {
	g.mu.Lock()
	g.until = time.Time{}
	g.mu.Unlock()
}

// Wait blocks until the gate is open or ctx ends; it reports how long it
// waited.
func (g *Gate) Wait(ctx context.Context) time.Duration {
	start := time.Now()
	for {
		g.mu.Lock()
		d := time.Until(g.until)
		g.mu.Unlock()
		if d <= 0 {
			return time.Since(start)
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return time.Since(start)
		case <-t.C:
		}
	}
}

// Failure reports whether a CLI's error text is a sign-in failure. Only Claude
// Code's are known to pass by themselves; for another runtime it is false.
func Failure(rt, text string) bool {
	if rt != cli.Claude {
		return false
	}
	t := strings.ToLower(text)
	for _, s := range []string{"not logged in", "please run /login", "oauth token has expired", "invalid api key", "authentication_error", "oauth token revoked"} {
		if strings.Contains(t, s) {
			return true
		}
	}
	return false
}

// Prober asks whether Anthropic is up, for the message of a run that couldn't
// sign in. It sends no key. An empty URL is not asked.
type Prober struct {
	// StatusURL is a Statuspage status.json, ProbeURL an API address that
	// answers 401 without a key.
	StatusURL, ProbeURL string
	// Client makes the requests; nil means http.DefaultClient.
	Client *http.Client
}

// NewProber returns a Prober for ClaudeStatusURL and AnthropicProbeURL.
func NewProber() *Prober {
	return &Prober{StatusURL: ClaudeStatusURL, ProbeURL: AnthropicProbeURL}
}

func (p *Prober) client() *http.Client {
	if p.Client != nil {
		return p.Client
	}
	return http.DefaultClient
}

// Health is what can be told of Anthropic right now, in one line: API and
// Status. It takes up to 20 seconds.
func (p *Prober) Health(ctx context.Context) string {
	return "API " + p.API(ctx) + "; status page: " + p.Status(ctx)
}

// API asks the API for its models without a key: "up" when it
// answers (401 is the expected answer), else what went wrong.
func (p *Prober) API(ctx context.Context) string {
	if p.ProbeURL == "" {
		return "not checked"
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.ProbeURL, nil)
	if err != nil {
		return "probe: " + err.Error()
	}
	req.Header.Set("anthropic-version", "2023-06-01")
	resp, err := p.client().Do(req)
	if err != nil {
		return "unreachable"
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode >= 500 || resp.StatusCode == 429:
		return fmt.Sprintf("failing (%d)", resp.StatusCode)
	default:
		return "up"
	}
}

// Status is the status page's line, such as "All Systems
// Operational" or "Partial System Outage (minor)", or why it couldn't be
// read.
func (p *Prober) Status(ctx context.Context) string {
	if p.StatusURL == "" {
		return "not checked"
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.StatusURL, nil)
	if err != nil {
		return "status page: " + err.Error()
	}
	resp, err := p.client().Do(req)
	if err != nil {
		return "status page unreachable"
	}
	defer resp.Body.Close()
	var s struct {
		Status struct {
			Indicator   string `json:"indicator"`
			Description string `json:"description"`
		} `json:"status"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&s) != nil || s.Status.Description == "" {
		return fmt.Sprintf("status page answered %d", resp.StatusCode)
	}
	if s.Status.Indicator != "" && s.Status.Indicator != "none" {
		return fmt.Sprintf("%s (%s)", s.Status.Description, s.Status.Indicator)
	}
	return s.Status.Description
}

// TotalWait is the sum of ws, for telling a person how long was tried.
func TotalWait(ws []time.Duration) time.Duration {
	var t time.Duration
	for _, w := range ws {
		t += w
	}
	return t
}
