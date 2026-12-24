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
	{kind: "Slack token", re: regexp.MustCompile(`\b(?:xox[abeprs]|xapp)[-.][A-Za-z0-9.-]{10,}`)},
	{kind: "Google API key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{kind: "Stripe key", re: regexp.MustCompile(`\b(?:[rs]k_(?:live|test)|whsec)_[0-9A-Za-z+/=]{20,}`)},
	{kind: "GitLab token", re: regexp.MustCompile(`\bgl(?:pat|dt|rt|cbt|ptt|ft|soat)-[A-Za-z0-9_.-]{20,}`)},
	{kind: "npm token", re: regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{kind: "PyPI token", re: regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{40,}`)},
	{kind: "Hugging Face token", re: regexp.MustCompile(`\bhf_[A-Za-z0-9]{30,}\b`)},
	{kind: "DigitalOcean token", re: regexp.MustCompile(`\bdo[opr]_v1_[a-f0-9]{64}\b`)},
	{kind: "SendGrid key", re: regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{32,}`)},
	{kind: "Tailscale key", re: regexp.MustCompile(`\btskey-[a-z]+-[A-Za-z0-9-]{16,}`)},
	{kind: "Google OAuth secret", re: regexp.MustCompile(`\b(?:GOCSPX-[A-Za-z0-9_-]{20,}|ya29\.[A-Za-z0-9_-]{20,})`)},
	{kind: "age key", re: regexp.MustCompile(`\bAGE-SECRET-KEY-1[0-9A-Z]{50,}\b`)},
	// Authorization: Bearer value, in a header, a log or a command.
	{kind: "authorization header", group: 2, minEntropy: 3.0, re: regexp.MustCompile(
		`(?i)\b(bearer\s+|authorization\\?["']?\s*[:=]\s*\\?["']?basic\s+)([A-Za-z0-9._~+/=-]{16,})`)},
	// scheme://user:password@host.
	{kind: "password in a URL", group: 2, re: regexp.MustCompile(
		`(?i)\b([a-z][a-z0-9+.-]*://[^\s/:@"'<>]*:)([^\s/@"'<>]{3,})@`)},
	{kind: "JWT", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
	// .env style: NAME=value where the name says it is a secret.
	{kind: "secret assignment", group: 3, minEntropy: 3.0, re: regexp.MustCompile(
		`(?im)^(\s*(?:export\s+)?)([A-Z0-9_.-]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIALS?|AUTH)[A-Z0-9_.-]*\s*[=:]\s*["']?)([^\s"'#]{8,})`)},
	// The same in the middle of a line: env DB_PASSWORD=value, --api-key=value,
	// "\nDB_PASSWORD=value" in a string.
	{kind: "secret assignment", group: 2, minEntropy: 3.0, re: regexp.MustCompile(
		`((?:[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)|--[a-z0-9-]*(?:key|token|secret|password))(?:=|\s+=\s+)\\?["']?)([^\s"'#\\&;]{8,})`)},
	// DB_PASSWORD="a value with spaces".
	{kind: "secret assignment", group: 2, minEntropy: 3.0, re: regexp.MustCompile(
		`(\b[A-Z0-9_]*(?:PASSWORD|PASSWD|PASSPHRASE|SECRET)=")([^"\\\n$]{8,})"`)},
	{kind: "secret option", group: 2, minEntropy: 3.5, re: regexp.MustCompile(
		`(--[a-z0-9-]*(?:api-key|token|secret|password)\s+["']?)([^\s"'\\-][^\s"'\\]{11,})`)},
	// JSON or YAML style: "api_key": "value".
	{kind: "secret field", group: 2, minEntropy: 3.0, re: regexp.MustCompile(
		`(?i)("?[A-Za-z0-9_.-]*(?:api[_-]?key|access[_-]?key|secret|token|password|passwd|credentials?)\\?"?\s*:\s*\\?"?)([^\s"',}\\]{8,})`)},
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
