//go:build !darwin && !linux

package runtime

// processStopped can't tell here; the watch never fires.
func processStopped(int) (bool, error) { return false, nil }
