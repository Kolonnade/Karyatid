// Package confine runs a coding-agent CLI in a jail: an outer sandbox around
// the whole process, a proxy that lets it reach only allowed hosts, and an
// environment scrubbed of everything it doesn't need.
//
// The jail goes on top of (or instead of) the CLI's own sandbox. The home
// folder is unreadable and unwritable except for the workspace, a scratch
// folder and the CLI's own state; secret paths inside the workspace stay
// denied; and network traffic goes through [Proxy].
//
// macOS uses Seatbelt (sandbox-exec), Linux bubblewrap (bwrap). They are not
// equally strong:
//
//   - bubblewrap can only cut the network off entirely, so on Linux there is
//     no host filtering: [Sandbox] starts no proxy there.
//   - bubblewrap masks the denied files that exist at the start; Seatbelt
//     matches patterns, also for files created later.
//
// Seatbelt can't be nested: a CLI that applies its own Seatbelt sandbox fails
// inside the outer one. Under the outer sandbox, turn the CLI's own sandbox
// off and let this package enforce writes and network.
//
// The process that applies the jail must scrub the environment itself
// ([CleanEnv]); [Sandbox.Confine] only adds the proxy's variables.
package confine

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/Kolonnade/Karyatid/cli"
)

// Command is a command line to confine.
type Command struct {
	// Bin is the executable, Args its arguments (without the executable).
	Bin  string
	Args []string
	// Env is added to the process's environment, which the caller builds
	// (CleanEnv).
	Env []string
	// Dir is the working folder.
	Dir string
	// CLIState, when set, is what the CLI keeps its state in for this
	// command, instead of the folders the owner's own sessions use
	// (CLIState), which are then closed.
	CLIState *StatePaths
	// Ports are run ports (ListenRun) this command may reach or serve on,
	// on top of Sandbox.Ports.
	Ports []int
}

// StatePaths are folders and files a CLI may read and write (RW) or only
// read (RO).
type StatePaths struct{ RW, RO []string }

// ProxyEnv are the variables that send a CLI's traffic through the proxy
// at url, keeping localhost (an MCP endpoint of the
// caller's, say) off it.
func ProxyEnv(url string) []string {
	return []string{"HTTPS_PROXY=" + url, "HTTP_PROXY=" + url, "https_proxy=" + url, "http_proxy=" + url, "ALL_PROXY=" + url, "all_proxy=" + url,
		"NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1"}
}

// newJail is the outer sandbox's file policy for a CLI: its state,
// toolchains, the working folder, scratch and state folder read and write,
// the workspace's deny and allow globs, and the write-protected globs.
func newJail(rt, home, codexHome, work, scratch, stateDir string, deny, allow, protect, environ []string) *Jail {
	rw, ro, roFiles, patterns := CLIState(rt, home, codexHome)
	tro, trw := Toolchains(home)
	j := &Jail{Home: home, RWPatterns: patterns, ROFiles: roFiles, Deny: deny, Allow: allow,
		SessionSockets: SessionSocketPaths(environ)}
	j.RO = append(append(j.RO, ro...), tro...)
	j.RW = append(append(j.RW, trw...), rw...)
	for _, d := range []string{work, scratch, stateDir} {
		if d != "" {
			j.RW = append(j.RW, d)
		}
	}
	j.NoWrite = DenyPatterns(work, home, append(WriteProtected(), protect...))
	j.ownerDirs, j.ownerFiles = OwnerConfig(rt, home, codexHome)
	j.ReadOnly = slices.Concat(j.ownerDirs, j.ownerFiles)
	return j
}

// Sandbox confines one CLI process: the outer sandbox (Seatbelt or
// bubblewrap) and, under Seatbelt, the allow-list proxy. Build it once per
// process; the paths and hosts are fixed for the process's life. The
// environment scrub (CleanEnv) is the caller's: Confine only adds the proxy's
// variables.
type Sandbox struct {
	// Mech is "seatbelt" or "bwrap" (from OuterSandbox). "" confines
	// nothing, so a caller that requires the sandbox must check it.
	Mech string
	// Runtime is the CLI (see package cli), for its state paths.
	Runtime string
	// Home is the home folder to close. It is required.
	Home string
	// CodexHome is the user's CODEX_HOME; CodexEnvHome the one the
	// process runs with (a codexhome.Mirror), when they differ.
	CodexHome, CodexEnvHome string
	// Work is the working folder, Scratch the agent's private folder (may
	// equal Work), State the process's private state folder.
	Work, Scratch, State string
	// Shared: Work is a shared workspace, so the write-protected globs
	// (WriteProtected and Protect) apply.
	Shared bool
	// Protect are more globs never writable in a shared workspace, on top of
	// WriteProtected: relative to Work, absolute, or starting with ~. Pass
	// the files the calling app trusts and runs from a repository.
	Protect []string
	// DenyHome are more home-relative paths always denied (Jail.DenyHome):
	// the calling app's own configuration folder.
	DenyHome []string
	// Deny and Allow are absolute workspace globs (DenyPatterns).
	Deny, Allow []string
	// RW and RO are more paths to read and write, or only read.
	RW, RO []string
	// Keychain lets the process read the login Keychain file (Claude Code
	// signing in without a token; git over HTTPS).
	Keychain bool
	// Checkouts are the owner's checkouts the process must not change.
	Checkouts []string
	// Hosts are the hosts it may reach; containing "*" means any (no
	// proxy). Narrow, once true, cuts them to NarrowHosts (see Proxy).
	Hosts       []string
	Narrow      func() bool `json:"-"`
	NarrowHosts []string
	// Ask, when set, decides about each new connection to a host that is
	// not in Hosts (see Proxy.Ask), and Logf then gets every refusal. It is
	// never called without the proxy: under bubblewrap, or when Hosts
	// contains "*". CloseAsked closes the connections it let through.
	Ask func(ctx context.Context, host string) bool `json:"-"`
	// Ports are the run ports (ListenRun) of the services made for this
	// process, such as its MCP server; the proxy's is added by Confine.
	Ports []int
	// Environ is the calling process's own, unscrubbed environment, for the
	// cross-session socket paths to close (SessionSocketPaths).
	Environ []string
	// Logf, when set, gets the proxy's refusals (see Proxy.Logf).
	Logf func(format string, args ...any) `json:"-"`
	// Prebuilt, when set, is the whole file policy; the path and glob fields
	// above are then not used.
	Prebuilt *Jail `json:"jail,omitempty"`

	proxies []*Proxy // for CloseAsked; proxiesMu guards it
}

// Jail is the file policy Confine applies, without the proxy's port.
func (s *Sandbox) Jail() *Jail {
	if s.Prebuilt != nil {
		j := *s.Prebuilt
		j.ProxyPort = 0
		j.Ports = append(slices.Clone(j.Ports), s.Ports...)
		return &j
	}
	j := newJail(s.Runtime, s.Home, s.CodexHome, s.Work, s.Scratch, s.State, s.Deny, s.Allow, s.Protect, s.Environ)
	j.DenyHome = s.DenyHome
	j.Ports = slices.Clone(s.Ports)
	if s.Runtime == cli.OpenCode {
		// The password of the owner's OpenCode 2 service, which would run
		// anything it is asked to outside the sandbox.
		j.Hide = append(j.Hide, filepath.Join(s.Home, ".local/state/opencode/service.json"), filepath.Join(s.Home, ".config/opencode/service.json"))
	}
	if s.CodexEnvHome != "" && s.CodexEnvHome != s.CodexHome {
		j.RW = append(j.RW, s.CodexEnvHome)
	}
	j.RW = append(j.RW, s.RW...)
	j.RO = append(j.RO, s.RO...)
	if s.Keychain {
		j.ROFiles = append(j.ROFiles, LoginKeychain(s.Home))
	}
	if !s.Shared {
		j.NoWrite = nil
	}
	j.Checkouts = s.Checkouts
	return j
}

// Confine wraps cmd in the outer sandbox and starts the proxy. The
// returned cleanup stops the proxy; call it once the process has exited.
// cmd itself is not changed.
func (s *Sandbox) Confine(cmd *Command) (*Command, func(), error) {
	if s == nil || s.Mech == "" {
		return cmd, func() {}, nil
	}
	if s.Home == "" {
		return nil, nil, errors.New("sandbox: no home folder")
	}
	j := s.Jail()
	if st := cmd.CLIState; st != nil {
		rw, ro, _, _ := CLIState(s.Runtime, s.Home, s.CodexHome)
		own := func(p string) bool { return slices.Contains(rw, p) || slices.Contains(ro, p) }
		j.RW = append(slices.DeleteFunc(slices.Clone(j.RW), own), st.RW...)
		j.RO = append(slices.DeleteFunc(slices.Clone(j.RO), own), st.RO...)
	}
	j.Ports = append(j.Ports, cmd.Ports...)
	in := *cmd
	in.Env = slices.Clone(cmd.Env)
	cleanup := func() {}
	if s.Mech == "seatbelt" && !slices.Contains(s.Hosts, "*") {
		logf := s.Logf
		if logf == nil {
			logf = func(string, ...any) {}
		}
		p := &Proxy{Allow: s.Hosts, Logf: logf, Narrow: s.Narrow, NarrowAllow: s.NarrowHosts, Ask: s.Ask, Ports: j.Ports, DenyPorts: j.DenyPorts}
		if err := p.Start(); err != nil {
			return nil, nil, fmt.Errorf("sandbox proxy: %w", err)
		}
		s.addProxy(p)
		j.ProxyPort = p.Port()
		in.Env = append(in.Env, ProxyEnv(p.URL())...)
		cleanup = p.Close
	}
	out, err := j.Wrap(s.Mech, &in)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	return out, cleanup, nil
}
