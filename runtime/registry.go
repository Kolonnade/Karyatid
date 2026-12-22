package runtime

import (
	"fmt"
	"slices"
	"sync"
)

// Adapters register themselves from an init function in their own file:
//
//	func init() { Register(Claude, func() Runtime { return &claude{} }) }
//
// so an adapter is one new file in this package, and the conformance test
// finds it by name (KARYATID_RUNTIME_CONFORMANCE=claude).

var (
	regMu    sync.RWMutex
	registry = map[string]Factory{}
)

// Register makes an adapter available by name. Registering a name twice
// panics (two adapters for one tool is a programming error).
func Register(name string, f Factory) {
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := registry[name]; dup {
		panic(fmt.Sprintf("runtime: adapter %q registered twice", name))
	}
	registry[name] = f
}

// Lookup returns the adapter registered under name.
func Lookup(name string) (Factory, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	f, ok := registry[name]
	return f, ok
}

// Registered lists the registered adapters' names, sorted.
func Registered() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	var out []string
	for n := range registry {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}
