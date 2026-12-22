// Package redact finds secrets in text and replaces them, for an agent's
// replies and the files it hands over.
//
// It knows the shapes of well-known keys, and judges values assigned to
// secret-sounding or upper-case names by their entropy, so that placeholders
// and prose stay as they are. It is a last line of defense, not a guarantee.
package redact

import (
	"math"
	"regexp"
	"sort"
	"strings"
)

// Redacted is what a secret is replaced with.
const Redacted = "[redacted]"

type secretPattern struct {
	kind string
	re   *regexp.Regexp
	// group is the submatch to replace (0 = the whole match).
	group int
	// minEntropy, when set, skips values that look like placeholders.
	minEntropy float64
}

// secretPatterns are obvious, well-known secret shapes.
var secretPatterns = []secretPattern{
	{kind: "private key", re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----[\s\S]*?(-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----|\z)`)},
	{kind: "AWS access key", re: regexp.MustCompile(`\b(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`)},
	{kind: "GitHub token", re: regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b`)},
	{kind: "Anthropic key", re: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}`)},
	{kind: "OpenAI key", re: regexp.MustCompile(`\bsk-(proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}`)},
	{kind: "OpenRouter key", re: regexp.MustCompile(`\bsk-or-v1-[A-Za-z0-9]{20,}`)},
	{kind: "Slack token", re: regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`)},
	{kind: "Google API key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{kind: "Stripe key", re: regexp.MustCompile(`\b[rs]k_live_[0-9A-Za-z]{20,}\b`)},
	{kind: "JWT", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
	// .env style: NAME=value where the name says it is a secret.
	{kind: "secret assignment", group: 3, minEntropy: 3.0, re: regexp.MustCompile(
		`(?im)^(\s*(?:export\s+)?)([A-Z0-9_.-]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIALS?|AUTH)[A-Z0-9_.-]*\s*[=:]\s*["']?)([^\s"'#]{8,})`)},
	// JSON or YAML style: "api_key": "value".
	{kind: "secret field", group: 2, minEntropy: 3.0, re: regexp.MustCompile(
		`(?i)("?[A-Za-z0-9_.-]*(?:api[_-]?key|access[_-]?key|secret|token|password|passwd|credentials?)"?\s*:\s*"?)([^\s"',}]{8,})`)},
	// Any UPPER_CASE=value whose value is long and random.
	{kind: "high-entropy assignment", group: 3, minEntropy: 4.2, re: regexp.MustCompile(
		`(?m)^(\s*(?:export\s+)?)([A-Z][A-Z0-9_]{2,}\s*=\s*["']?)([A-Za-z0-9+/=_-]{24,})`)},
}

// entropy is the Shannon entropy of s in bits per character.
func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	n := 0
	for _, r := range s {
		counts[r]++
		n++
	}
	var h float64
	for _, c := range counts {
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}

// placeholder reports values that are obviously not real secrets.
func placeholder(v string) bool {
	l := strings.ToLower(v)
	if strings.HasPrefix(v, "$") || strings.HasPrefix(v, "<") || strings.HasPrefix(v, "{") || strings.Contains(l, "redacted") {
		return true
	}
	for _, w := range []string{"your", "example", "changeme", "placeholder", "xxxx", "****", "dummy", "process.env", "os.environ", "getenv"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// Pattern is a secret shape of the caller's own, such as its API keys.
type Pattern struct {
	// Kind names the secret in the list Redact returns.
	Kind string
	// RE matches the whole secret, which is replaced.
	RE *regexp.Regexp
}

// Redactor redacts the built-in secret shapes and the caller's own. The zero
// value knows only the built-in ones. It is safe for concurrent use.
type Redactor struct {
	extra []Pattern
}

// New returns a Redactor that also replaces what the extra patterns match.
// They are tried before the built-in ones.
func New(extra ...Pattern) *Redactor {
	return &Redactor{extra: append([]Pattern(nil), extra...)}
}

// Redact replaces obvious secrets in s with [redacted]. It returns the new
// text and the kinds found, sorted (for a log; never the values).
func Redact(s string) (string, []string) { return new(Redactor).Redact(s) }

// Redact is the package's Redact with the caller's patterns too.
func (r *Redactor) Redact(s string) (string, []string) {
	found := map[string]bool{}
	for _, p := range r.extra {
		s = p.RE.ReplaceAllStringFunc(s, func(string) string {
			found[p.Kind] = true
			return Redacted
		})
	}
	for _, p := range secretPatterns {
		s = p.re.ReplaceAllStringFunc(s, func(m string) string {
			if p.group == 0 {
				found[p.kind] = true
				return Redacted
			}
			sub := p.re.FindStringSubmatchIndex(m)
			if sub == nil || sub[2*p.group] < 0 {
				return m
			}
			v := m[sub[2*p.group]:sub[2*p.group+1]]
			if v == Redacted || placeholder(v) || (p.minEntropy > 0 && entropy(v) < p.minEntropy) {
				return m
			}
			found[p.kind] = true
			return m[:sub[2*p.group]] + Redacted + m[sub[2*p.group+1]:]
		})
	}
	kinds := make([]string, 0, len(found))
	for k := range found {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return s, kinds
}
