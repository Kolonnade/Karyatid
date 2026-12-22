package redact

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The fake secrets are put together at run time, so that a secret scanner
// doesn't take this file for a leak.
func fake(parts ...string) string { return strings.Join(parts, "") }

const letters = "AbCdEfGhIjKlMnOpQrStUvWxYz012345"

func TestRedact(t *testing.T) {
	pk := fake("-----BEGIN OPENSSH ", "PRIVATE KEY-----\nZmFrZQ\n-----END OPENSSH ", "PRIVATE KEY-----")
	cases := []struct{ in, kind, keep string }{
		{fake("key: AK", "IA", "FAKEFAKEFAKEFAKE ok"), "AWS access key", "key: [redacted] ok"},
		{"here\n" + pk + "\nthere", "private key", "here\n[redacted]\nthere"},
		{fake("use gh", "p_", letters), "GitHub token", "use [redacted]"},
		{fake("token github", "_pat_", letters, "_", letters), "GitHub token", "token [redacted]"},
		{fake("sk-", "ant-api03-", letters), "Anthropic key", "[redacted]"},
		{fake("OPENAI: sk-", "proj-", letters), "OpenAI key", "OPENAI: [redacted]"},
		{fake("bot xo", "xb-", "0000000000-fake"), "Slack token", "bot [redacted]"},
		{fake("maps AI", "za", letters, "678"), "Google API key", "maps [redacted]"},
		{fake("pay sk", "_live_", letters), "Stripe key", "pay [redacted]"},
		{fake("jwt ey", "J", letters, ".ey", "J", letters, ".", letters), "JWT", "jwt [redacted]"},
		{"DB_PASSWORD=" + fake("hunter2", "Xy9!q"), "secret assignment", "DB_PASSWORD=[redacted]"},
		{"export STRIPE_SECRET=\"" + fake("Zx81mQ", "2pLw0r") + "\"", "secret assignment", "export STRIPE_SECRET=\"[redacted]\""},
		{`{"api_key": "` + fake("q8Zr2LmP", "0wXk4Tn7") + `"}`, "secret field", `{"api_key": "[redacted]"}`},
		{"SESSION_BLOB=" + letters + "FGHJ", "high-entropy assignment", "SESSION_BLOB=[redacted]"},
	}
	for _, c := range cases {
		got, kinds := Redact(c.in)
		if !slices.Contains(kinds, c.kind) || got != c.keep {
			t.Errorf("Redact(%q) = %q %q, want %q (%s)", c.in, got, kinds, c.keep, c.kind)
		}
	}
	for _, clean := range []string{
		"The build failed on arm64 because the cache key changed.",
		"API_KEY=your-api-key-here",
		"TOKEN=${GITHUB_TOKEN}",
		"password: <set me>",
		"export PATH=/usr/local/bin:/usr/bin",
		"MODE=production",
		"See https://github.com/example/project/pull/12 for the fix.",
		"risk-assessment-and-mitigation-plan-v2",
		"token := os.Getenv(\"MYAPP_RUN_TOKEN\")",
	} {
		if got, kinds := Redact(clean); got != clean || len(kinds) != 0 {
			t.Errorf("Redact(%q) = %q %q: false positive", clean, got, kinds)
		}
	}
}

func TestExtraPatterns(t *testing.T) {
	in := "run with myapp_" + letters
	if got, _ := Redact(in); got != in {
		t.Errorf("the built-in patterns match %q", got)
	}
	r := New(Pattern{Kind: "MyApp key", RE: regexp.MustCompile(`\bmyapp_[A-Za-z0-9]{16,}\b`)})
	if got, kinds := r.Redact(in); got != "run with [redacted]" || !slices.Equal(kinds, []string{"MyApp key"}) {
		t.Errorf("%q %q", got, kinds)
	}
	if got, kinds := r.Redact(fake("sk-", "ant-", letters)); got != Redacted || len(kinds) != 1 {
		t.Errorf("built-in: %q %q", got, kinds)
	}
}
