package redact

import (
	"strings"
	"testing"
)

func TestRedactMoreShapes(t *testing.T) {
	const r = "q7Zk2mW9xT4vB8nL1pR6sD3fG5hJ0aYc" // made up
	for name, s := range map[string]string{
		"bearer":       "curl -H 'Authorization: Bearer " + r + "'",
		"basic":        "Authorization: Basic " + r,
		"url":          "postgres://app:" + r[:16] + "@db.internal/app",
		"mid-line":     "running env DB_PASSWORD=" + r + " ./x",
		"json in json": `{"output":"{\"api_key\": \"` + r + `\"}"}`,
		"json newline": `"line\nDB_PASSWORD=` + r + `\n"`,
		"with spaces":  `export DB_PASSWORD="` + r[:14] + ` ` + r[14:] + `"`,
		"option":       "mysql --password " + r,
		"option =":     "mysql --password=" + r,
		"gitlab":       "glpat-" + r[:20],
		"npm":          "npm_" + r + "abcd",
		"pypi":         "pypi-" + r + r,
		"hugging face": "hf_" + r,
		"digitalocean": "dop_v1_" + strings.Repeat("0a1b2c3d", 8),
		"sendgrid":     "SG." + r[:22] + "." + r + "abcdefghijk",
		"tailscale":    "tskey-auth-" + r[:12] + "-" + r,
		"google":       "GOCSPX-" + r[:28],
		"google token": "ya29." + r + r,
		"stripe hook":  "whsec_" + r,
		"stripe test":  "sk_test_" + r,
		"slack app":    "xapp-1-A0-" + r,
		"slack config": "xoxe.xoxp-1-" + r,
		"age":          "AGE-SECRET-KEY-1" + strings.ToUpper(r+r[:26]),
	} {
		if out, kinds := Redact(s); strings.Contains(strings.ToLower(out), strings.ToLower(r[8:12])) || strings.Contains(out, "0a1b") || len(kinds) == 0 {
			t.Errorf("%s: %s", name, out)
		}
	}
	for _, s := range []string{
		"Authorization: Bearer $TOKEN", "Authorization: Bearer <your-token-goes-here>", "the bearer authentication failed",
		"https://example.com:8443/a@b", "postgres://app:$PASS@db/x", "http://127.0.0.1:8080/", "git@github.com:acme/app.git",
		"--password-file /run/secrets/db", "set --token to the value in the vault", "KEY = VALUE", "cache_key=user:42", `DB_PASSWORD="$(cat /run/secrets/db file)"`,
		"a basic understanding of it", "basic configuration/setup", "ssh://git@host:22/x", "npm_config_cache=/tmp",
	} {
		if out, _ := Redact(s); out != s {
			t.Errorf("%q became %q", s, out)
		}
	}
}
