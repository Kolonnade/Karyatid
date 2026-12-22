package authretry

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Kolonnade/Karyatid/cli"
)

// TestGate: while one run's sign-in is failing, other
// runs wait for it.
func TestGate(t *testing.T) {
	var g Gate
	if g.ClosedFor() != 0 {
		t.Error("a new gate is closed")
	}
	g.Hold(time.Now().Add(50 * time.Millisecond))
	if g.ClosedFor() <= 0 {
		t.Error("held gate reads open")
	}
	if d := g.Wait(t.Context()); d < 40*time.Millisecond {
		t.Errorf("didn't wait: %s", d)
	}
	g.Hold(time.Now().Add(time.Hour))
	g.Clear()
	if d := g.Wait(t.Context()); d > 10*time.Millisecond {
		t.Errorf("waited after clear: %s", d)
	}
	if !Failure(cli.Claude, "claude failed: Not logged in · Please run /login: exit status 1") || Failure(cli.Codex, "Not logged in") || Failure(cli.Claude, "exit status 143") {
		t.Error("Failure")
	}
}

// Wait ends with its context, and a shorter hold doesn't shorten a longer one.
func TestGateWaitStops(t *testing.T) {
	var g Gate
	g.Hold(time.Now().Add(time.Hour))
	g.Hold(time.Now().Add(time.Millisecond))
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if d := g.Wait(ctx); d > 5*time.Second || ctx.Err() == nil || g.ClosedFor() < 30*time.Minute {
		t.Errorf("waited %s, closed for %s", d, g.ClosedFor())
	}
}

func TestDefaultWaits(t *testing.T) {
	if d := TotalWait(DefaultWaits()); d < 15*time.Minute || d > 16*time.Minute {
		t.Errorf("total %s", d)
	}
}

func TestProber(t *testing.T) {
	code, page := http.StatusUnauthorized, `{"status":{"indicator":"none","description":"All Systems Operational"}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Api-Key") != "" {
			t.Error("a key was sent")
		}
		if r.URL.Path == "/status.json" {
			io.WriteString(w, page)
			return
		}
		w.WriteHeader(code)
	}))
	p := &Prober{StatusURL: srv.URL + "/status.json", ProbeURL: srv.URL + "/v1/models"}
	check := func(want string) {
		t.Helper()
		if got := p.Health(t.Context()); got != want {
			t.Errorf("Health = %q, want %q", got, want)
		}
	}
	check("API up; status page: All Systems Operational")
	code, page = 529, `{"status":{"indicator":"minor","description":"Partial System Outage"}}`
	check("API failing (529); status page: Partial System Outage (minor)")
	page = "<html>"
	check("API failing (529); status page: status page answered 200")
	srv.Close()
	check("API unreachable; status page: status page unreachable")
	p = &Prober{}
	check("API not checked; status page: not checked")
}
