package confine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// DefaultWorkspaceDeny are globs for paths inside a workspace that agents may never
// read, write or upload. Patterns without a leading / or ~ are relative to
// each workspace; ** matches any number of directories. Matching ignores
// case (macOS file systems do). It returns a copy.
func DefaultWorkspaceDeny() []string { return slices.Clone(defaultDeny) }

var defaultDeny = []string{
	"**/.env*", "**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx", "**/*.keystore", "**/*.jks",
	"**/id_rsa*", "**/id_ed25519*", "**/id_ecdsa*", "**/id_dsa*",
	"**/.aws/**", "**/.ssh/**", "**/.gnupg/**",
	"**/credentials", "**/secrets", "**/Secrets*.md",
}

// secretDataExts are the data-file extensions for credentials* and
// secrets* files (credentials.json, secrets.yaml), so that source code
// such as credentials.rs or secrets.go stays readable.
var secretDataExts = []string{"json", "yaml", "yml", "toml", "env", "txt", "csv", "xml", "ini", "conf", "cfg", "plist", "md", "properties"}

func init() {
	for _, e := range secretDataExts {
		defaultDeny = append(defaultDeny, "**/credentials*."+e, "**/secrets*."+e)
	}
}

// WriteProtected are globs for paths inside a workspace an agent may read but never
// write: files that run code later, outside the sandbox, when the owner
// uses git, an editor, direnv or a coding CLI in that repository. It returns a
// copy. An app that itself trusts files in a repository adds them with
// Sandbox.Protect.
func WriteProtected() []string { return slices.Clone(writeProtected) }

var writeProtected = []string{
	"**/.git/hooks/**", "**/.git/config", "**/.envrc", "**/.vscode/**", "**/.idea/**",
	"**/.claude/**", "**/.mcp.json", "**/.codex/**", "**/.opencode/**", "**/opencode.json",
	"**/.husky/**", "**/.pre-commit-config.yaml", "**/.gitmodules",
}

// ExpandHome turns a leading ~ into home.
func ExpandHome(p, home string) string {
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	return p
}

// CheckWorkspace validates a workspace folder and returns its clean absolute
// path (symlinks resolved, as the sandbox sees it). It refuses the home folder
// and anything above it, which would undo the jail.
func CheckWorkspace(dir, home string) (string, error) {
	d := ExpandHome(strings.TrimSpace(dir), home)
	if d == "" {
		return "", errors.New("the workspace is empty")
	}
	abs, err := filepath.Abs(d)
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		abs = r
	}
	fi, err := os.Stat(abs)
	if err != nil || !fi.IsDir() {
		return "", fmt.Errorf("workspace %s is not a directory", abs)
	}
	h := home
	if r, err := filepath.EvalSymlinks(home); err == nil {
		h = r
	}
	if abs == "/" || abs == h || (h != "" && strings.HasPrefix(h, abs+string(filepath.Separator))) {
		return "", fmt.Errorf("workspace %s would expose your whole home folder; pick a directory inside it, such as ~/Developer", abs)
	}
	return abs, nil
}

// DenyPatterns makes globs absolute for a workspace: relative
// patterns are anchored at the workspace, ~ is expanded.
func DenyPatterns(workspace, home string, patterns []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		switch {
		case strings.HasPrefix(p, "~"):
			p = ExpandHome(p, home)
		case strings.HasPrefix(p, "/"):
		default:
			p = strings.TrimSuffix(workspace, "/") + "/" + strings.TrimPrefix(p, "./")
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// CheckWorkspaceAllow vets a glob for Allow: relative to the
// workspace (no / or ~, no ..), and narrower than everything.
func CheckWorkspaceAllow(g string) error {
	g = strings.TrimPrefix(strings.TrimSpace(g), "./")
	switch {
	case g == "":
		return errors.New("empty glob")
	case strings.HasPrefix(g, "/") || strings.HasPrefix(g, "~"):
		return fmt.Errorf("%q: allow globs are relative to the workspace", g)
	case strings.Contains("/"+g+"/", "/../"):
		return fmt.Errorf("%q: allow globs stay inside the workspace", g)
	case strings.Trim(g, "*/") == "":
		return fmt.Errorf("%q would allow everything; name the folders, e.g. **/.venv/**", g)
	}
	return nil
}

// globRegex translates an absolute glob into a POSIX extended regex that
// matches the path and everything under it, ignoring case. ** matches any
// number of directories, * anything but /, ? one character.
func globRegex(glob string) string {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(glob); i++ {
		c := glob[i]
		switch {
		case c == '*' && i+1 < len(glob) && glob[i+1] == '*':
			i++
			if i+1 < len(glob) && glob[i+1] == '/' {
				i++
				b.WriteString("(.*/)?")
			} else {
				b.WriteString(".*")
			}
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			l, u := strings.ToLower(string(c)), strings.ToUpper(string(c))
			b.WriteString("[" + l + u + "]")
		case strings.ContainsRune(`\.+()|[]{}^$`, rune(c)):
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteString("(/.*)?$")
	return b.String()
}

// globFolders are the folders inside home that the globs look into by name:
// **/.git and **/.git/hooks for **/.git/hooks/**.
func globFolders(home string, globs []string) []string {
	var out []string
	for _, g := range globs {
		segs := strings.Split(strings.TrimSuffix(g, "/"), "/")
		for i := 1; i < len(segs)-1; i++ {
			d := strings.Join(segs[:i+1], "/")
			if strings.Contains(segs[i], "**") || !within(d, home) || d == home || slices.Contains(out, d) {
				continue
			}
			out = append(out, d)
		}
	}
	return out
}

// Globs matches paths in Go against the same globs the jail denies: ** is any
// number of folders, * anything but /, ? one character. A glob also matches
// everything under what it names, and case doesn't matter.
type Globs []*regexp.Regexp

// NewGlobs compiles absolute globs (see DenyPatterns).
func NewGlobs(globs []string) Globs {
	var m Globs
	for _, g := range globs {
		if re, err := regexp.Compile(globRegex(g)); err == nil {
			m = append(m, re)
		}
	}
	return m
}

// Match reports whether any of the globs matches path.
func (m Globs) Match(path string) bool {
	for _, re := range m {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}
