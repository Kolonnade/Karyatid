# Karyatid

Run coding agents from your own Go service, and keep them where you put them: one interface over Claude Code, Codex and OpenCode, and an operating-system sandbox, a network allow list and a clean environment around each one.

The carved figures of [Kolonnade](https://github.com/Kolonnade). A caryatid is a column in human form: it stands in one place and carries the roof. The agents here carry the work the same way, each in the spot you gave it.

Like [Portiko](https://github.com/Kolonnade/Portiko) and [Poikile](https://github.com/Kolonnade/Poikile), the name carries a **K**, and the K stands for **key**. A coding agent runs shell commands on a machine full of keys: SSH keys, cloud credentials, `.env` files, your own service's secrets. Most of this library is about keeping those out of its reach, and handing it only the one key it needs to talk to your app.

> **Status: early.** Extracted from [Agora](https://github.com/Kolonnade/Agora) (issue [0001](issues/0001.md)). Releases are tagged from v0.1.0; while the version is 0.x, a minor release may change the API.

## What it does

- **Run.** Start a long-lived agent, send it turns, follow its steps, interrupt it, compact it, resume it later. Claude Code, Codex and OpenCode behave the same behind one `Runtime` interface, and one conformance scenario holds all three to it.
- **Run once.** Build the command line for a single `claude -p`, `codex exec` or `opencode run` with the same rights, and parse what it printed.
- **Confine.** Wrap the process in Seatbelt (macOS) or bubblewrap (Linux): the home folder is closed except for what the CLI needs, and your deny list holds for shell commands too, not only for the CLI's own file tools.
- **Limit the network.** On macOS, let the agent reach only the hosts you list, through a local proxy. Set `Sandbox.Ask` to have a person decide about any other host while the connection waits.
- **Scrub.** Start the CLI with a known set of environment variables instead of everything your service has.
- **Show progress.** Turn tool calls into short lines ("Reading main.go") without file contents, command output, denied paths or recognised secrets.
- **Connect.** Give the agent your app's MCP server and no other; the bearer travels in a private file or a variable, never in the command line.
- **Watch.** Notice an agent that has gone quiet or repeats the same call, wait out a passing sign-in failure, and count tokens and cost.

## What it does not do

Karyatid has no queue, no prompts, no database and no HTTP API. Your app decides which agent runs, what it is told and what it may touch.

It doesn't install the CLIs or sign them in: it runs the ones on the machine, with the account they are signed in to.

Know the limits of the confinement before you rely on it:

- **Linux has no host filtering.** There, bubblewrap applies the file policy only. It also masks only denied files that exist when the agent starts, within scan limits. The OpenCode tests have run in it on Debian 13; Claude Code and Codex have not. Write-protected files are read-only there only if they exist when the run starts.
- **A run can't change its CLI's settings,** hooks, plugins or the CLI itself (`confine.OwnerConfig`), so updates and settings are for the owner's own sessions. On Linux the missing settings files and folders are made, empty.
- **Runs share your build caches** (`confine.Toolchains`): a run could change a cached package that your next build uses.
- **Windows has no outer sandbox.** `confine.OuterSandbox` returns an error. The code compiles there but has not been run.
- **Other processes' environments are readable on macOS.** Seatbelt can't stop a run from reading the environment of the same user's other programs, so don't give those long-lived keys that way, or run agents as a user of their own.
- **A service for one run listens on a run port** (`confine.ListenRun`, named in `Sandbox.Ports`): under Seatbelt other runs can't reach it. Any other port of this machine is open to every run. Close one with `Jail.DenyPorts`, such as a database that asks for no password (Seatbelt only). The proxy refuses the same ports.
- **The proxy decides by host name,** not by the address it resolves to or the port, and always allows localhost, except the ports that are closed to the run. Narrowing the list applies to new connections only.
- **`Sandbox.Ask` approves one connection to a host,** on any port and whatever address the name resolves to. It isn't asked about malformed hosts, addresses that aren't public, or anything outside `NarrowHosts` once the run is narrowed: those stay refused. It is called for every connection, also several at once, so your app remembers the answers. A connection it let through stays open until either side closes it: call `Sandbox.CloseAsked` when the approval ends.
- **Seatbelt can't be nested.** Under the outer sandbox the CLI's own is turned off (`Spec.Outer`). Set `Outer` only together with `Confine`; alone, it leaves the CLI unconfined.
- **Redaction is a last line of defense,** not a guarantee.

## Packages

- `runtime`: the `Runtime` interface, the three adapters, one-shot runs (`Build`, `Parse`), steps, and a fake runtime for your tests.
- `runtime/runtimetest`: the conformance scenario, for an adapter of your own.
- `confine`: the sandbox, the proxy, the environment scrub and the deny lists.
- `redact`: find and replace secrets in text; add your own key format.
- `guard`: stop a run that is stuck or looping.
- `usage`: tokens and cost from each CLI's output.
- `authretry`: tell a passing sign-in failure from a real one, and wait it out.
- `codexhome`: a private `CODEX_HOME` that shares the sign-in but not the person's global instructions.
- `detect`: which CLIs are installed, their versions and models.
- `cli`: the CLI names the others share.

## Example

Ask Claude Code one thing about a workspace, confined. `home`, `workspace` and `state` are folders; `state` is private to this process (0700) and outside the workspace.

```go
func ask(ctx context.Context, home, workspace, state, question string) (string, error) {
	mech, err := confine.OuterSandbox(ctx) // "seatbelt" or "bwrap"
	if err != nil {
		return "", err // no sandbox here: don't run an agent
	}
	deny := confine.DenyPatterns(workspace, home, confine.DefaultWorkspaceDeny())
	ownConfig := []string{".config/myapp"} // where this service keeps its own keys

	newAgent, ok := runtime.Lookup(runtime.Claude)
	if !ok {
		return "", errors.New("no such runtime")
	}
	agent := newAgent()
	err = agent.Start(ctx, runtime.Spec{
		Runtime: runtime.Claude, Home: home, WorkDir: workspace, StateDir: state,
		Access: runtime.AccessWorkspace, Deny: deny, HomeDeny: ownConfig,
		Env: confine.CleanEnv(os.Environ(), confine.EnvOptions{
			Runtime: runtime.Claude, Drop: []string{"MYAPP_KEY", runtime.DefaultTokenEnv}}),
		Outer: true,
		Confine: &confine.Sandbox{
			Mech: mech, Runtime: runtime.Claude, Home: home, Work: workspace, Scratch: workspace, State: state,
			Deny: deny, DenyHome: ownConfig, Hosts: confine.ProviderHosts(runtime.Claude),
			Keychain: true, Environ: os.Environ()},
	})
	if err != nil {
		return "", err
	}
	defer agent.Stop(context.Background())

	if _, err := agent.Send(ctx, runtime.Turn{ID: "1", Text: question}); err != nil {
		return "", err
	}
	for e := range agent.Events() {
		switch e.Kind {
		case runtime.KindStep:
			log.Print(e.Step.Text) // "Reading main.go", "Running go test ./..."
		case runtime.KindTurnEnd:
			if e.Status != runtime.StatusCompleted {
				return "", fmt.Errorf("turn %s: %s", e.Status, e.Err)
			}
			return e.Text, nil
		}
	}
	return "", runtime.ErrExited
}
```

Pass your own service's secrets in `Drop`, and the folder that holds them in `HomeDeny` and `DenyHome`: the library can't know their names.

To give the agent your own tools, serve MCP over streamable HTTP and set `MCPURL`, `MCPSecret` and `MCPName` in the `Spec`.

Install: `go get github.com/Kolonnade/Karyatid@v0.1.0`. Import path: `github.com/Kolonnade/Karyatid`.

Import these; don't copy them. If you need something that isn't exported, open an issue asking for a public API.

## Tests

```sh
go vet ./... && go test ./...
```

These run without any CLI installed: the adapters are tested against a fake CLI and recorded output. To run the conformance scenario against the real ones, name them. It uses the signed-in account and costs tokens:

```sh
KARYATID_RUNTIME_CONFORMANCE=claude go test -run TestConformance -v ./runtime
```

## Used by

Nothing yet. The code comes from [Agora](https://github.com/Kolonnade/Agora), which still has its own copy; what it has to do to switch is in issue [0001](issues/0001.md).

## License

MIT. See [LICENSE](LICENSE).
