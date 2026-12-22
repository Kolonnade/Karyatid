package runtime_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"

	"github.com/Kolonnade/Karyatid/confine"
	"github.com/Kolonnade/Karyatid/runtime"
)

// Run Claude Code in one workspace, confined, and ask it one thing.
func Example() {
	ask := func(ctx context.Context, home, workspace, state, question string) (string, error) {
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
	_ = ask
}
