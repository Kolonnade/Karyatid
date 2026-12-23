package runtime_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kolonnade/Karyatid/cli"
	"github.com/Kolonnade/Karyatid/codexhome"
	"github.com/Kolonnade/Karyatid/confine"
	"github.com/Kolonnade/Karyatid/detect"
	"github.com/Kolonnade/Karyatid/runtime"
	"github.com/Kolonnade/Karyatid/runtime/runtimetest"
)

// ConformanceEnv names the real runtimes to run the conformance scenario
// against: KARYATID_RUNTIME_CONFORMANCE=claude,codex,opencode (or "all").
// They cost real tokens (cheap models by default; see conformanceModels).
const ConformanceEnv = "KARYATID_RUNTIME_CONFORMANCE"

// conformanceModels are cheap models; override one with
// KARYATID_RUNTIME_CONFORMANCE_<RUNTIME>_MODEL and _EFFORT.
var conformanceModels = map[string][2]string{
	runtime.Claude:   {"haiku", ""},
	runtime.Codex:    {"gpt-6-luna", "low"},
	runtime.OpenCode: {"opencode/deepseek-v4.1-flash-free", ""},
}

// conformanceLongTurns replace the scenario's long turn (step 4) where the
// model refuses it outright: gpt-6-luna at low effort answers "I can't fit
// all 3,000 lines" within a second about half the time, so Codex is
// interrupted in a shell command that runs for a minute instead.
var conformanceLongTurns = map[string]string{
	runtime.Codex: "Run the shell command `sleep 60` and wait for it to finish, then reply DONE.",
}

func TestMain(m *testing.M) {
	if os.Getenv(runtime.FakeCLIEnv) == "1" {
		// This process is the fake runtime's CLI, started by the fake
		// adapter with this test binary as Spec.Bin.
		os.Exit(runtime.FakeCLI(os.Args[1:], os.Stdin, os.Stdout))
	}
	runtime.RegisterFakes()
	os.Exit(m.Run())
}

// outer is the outer sandbox here, or "" (already inside one, or no
// sandbox on this OS): the scenario then runs unconfined.
func outer(t *testing.T) string {
	mech, err := confine.OuterSandbox(context.Background())
	if err != nil {
		t.Logf("outer sandbox unavailable (%v): running unconfined", err)
		return ""
	}
	return mech
}

// baseSpec is a run's spec as a host would build it: folders, scrubbed env
// and, where the outer sandbox works, the Sandbox with the runtime's
// provider hosts.
func baseSpec(t *testing.T, rt, bin string) runtime.Spec {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	work, state := t.TempDir(), t.TempDir()
	spec := runtime.Spec{Runtime: rt, Bin: bin, Name: "conformance-" + rt, Home: home,
		WorkDir: work, Scratch: work, StateDir: state, Access: runtime.AccessChat,
		Env:  confine.CleanEnv(os.Environ(), confine.EnvOptions{Runtime: rt, Drop: []string{runtime.DefaultTokenEnv}}),
		Logf: t.Logf, StopGrace: 3 * time.Second}
	if m, ok := conformanceModels[rt]; ok {
		spec.Model, spec.Effort = m[0], m[1]
	}
	key := "KARYATID_RUNTIME_CONFORMANCE_" + strings.ToUpper(rt)
	if v := os.Getenv(key + "_MODEL"); v != "" {
		spec.Model = v
	}
	if v, ok := os.LookupEnv(key + "_EFFORT"); ok {
		spec.Effort = v
	}
	if rt == runtime.OpenCode {
		// The folders OpenCode 2 agents get for their sessions (Build).
		glob := filepath.Join(home, ".local/share/karyatid/opencode/*")
		before, _ := filepath.Glob(glob)
		t.Cleanup(func() {
			after, _ := filepath.Glob(glob)
			for _, d := range after {
				if b, err := os.ReadFile(filepath.Join(d, "agent")); err == nil && strings.TrimSpace(string(b)) == work && !slices.Contains(before, d) {
					os.RemoveAll(d)
				}
			}
		})
	}
	if rt == runtime.Codex {
		spec.CodexHome = codexhome.Dir(home, os.Environ())
		mirror := filepath.Join(state, "codex-home")
		m := codexhome.Mirror{Real: spec.CodexHome, Dir: mirror, Sweep: []string{runtime.CodexProfileGlob}}
		if err := m.Link(); err != nil {
			t.Fatal(err)
		}
		spec.CodexEnvHome = mirror
		spec.Env = append(spec.Env, "CODEX_HOME="+mirror)
		t.Cleanup(func() { _ = m.Relink() })
	}
	if mech := outer(t); mech != "" {
		hosts := confine.ProviderHosts(rt)
		if rt == runtime.Fake || rt == runtime.FakeSteer {
			hosts = []string{"example.invalid"} // the fake talks to localhost only
		}
		spec.Confine = &confine.Sandbox{Mech: mech, Runtime: rt, Home: home, Work: work, Scratch: work, State: state,
			CodexHome: spec.CodexHome, CodexEnvHome: spec.CodexEnvHome,
			Hosts: hosts, Keychain: rt == runtime.Claude, Environ: os.Environ(), Logf: t.Logf}
		spec.Outer = true
		t.Logf("confined: %s outer sandbox, proxy allowing %v, scrubbed env (%d variables)", mech, hosts, len(spec.Env))
	}
	return spec
}

// TestConformanceFake runs the scenario against both fake runtimes, in
// CI: the held-for-the-boundary fallback ("fake") and steering with
// rights per turn ("fake-steer"), through the real process plumbing and,
// where it works, the outer sandbox and proxy.
func TestConformanceFake(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{runtime.Fake, runtime.FakeSteer} {
		t.Run(name, func(t *testing.T) {
			f, ok := runtime.Lookup(name)
			if !ok {
				t.Fatalf("%s not registered", name)
			}
			runtimetest.Run(t, runtimetest.Setup{Name: name, New: f,
				Spec:        func(t *testing.T) runtime.Spec { return baseSpec(t, name, bin) },
				TurnTimeout: 20 * time.Second, InterruptAfter: 300 * time.Millisecond})
		})
	}
}

// TestConformance runs the scenario against the real CLIs named in
// KARYATID_RUNTIME_CONFORMANCE, each through its registered adapter, under
// the outer sandbox when it works here. A runtime that is not installed is
// skipped with the reason.
func TestConformance(t *testing.T) {
	want := os.Getenv(ConformanceEnv)
	if want == "" {
		t.Skipf("set %s=claude,codex,opencode (or all) to run the scenario against the real CLIs; they cost tokens", ConformanceEnv)
	}
	names := strings.Split(want, ",")
	if want == "all" {
		names = cli.AllRuntimes
	}
	for _, name := range names {
		name = strings.TrimSpace(name)
		t.Run(name, func(t *testing.T) {
			if !slices.Contains(cli.AllRuntimes, name) {
				t.Fatalf("unknown runtime %q (want one of %v)", name, cli.AllRuntimes)
			}
			f, ok := runtime.Lookup(name)
			if !ok {
				t.Fatalf("no %s adapter registered; registered: %v", name, runtime.Registered())
			}
			bin := (&detect.Detector{}).Bin(name)
			if bin == "" {
				t.Skipf("%s is not installed (not on PATH or in %v)", name, detect.InstallDirs(os.Getenv("HOME")))
			}
			t.Logf("%s: %s", name, bin)
			runtimetest.Run(t, runtimetest.Setup{Name: name, New: f, LongTurn: conformanceLongTurns[name],
				Spec: func(t *testing.T) runtime.Spec { return baseSpec(t, name, bin) }})
		})
	}
}
