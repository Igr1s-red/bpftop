package util

import "sync"

// Diff mode lets users freeze a histogram baseline and watch the delta from
// that point onward. Pressing `d` in the TUI toggles the global flag; any
// module that wraps its histogram with MaybeDiff(key, hist) participates
// automatically. Keys should be globally-unique strings like
// "disk.biolat.read" so multiple histograms in one module don't collide.

var (
	diffMu    sync.Mutex
	diffMode  bool
	snapshots = map[string][]uint64{}
)

// ToggleDiff flips diff mode. When turning off, all snapshots are cleared
// so the next enable starts fresh.
func ToggleDiff() bool {
	diffMu.Lock()
	defer diffMu.Unlock()
	diffMode = !diffMode
	if !diffMode {
		snapshots = map[string][]uint64{}
	}
	return diffMode
}

// DiffMode reports whether diff mode is currently active.
func DiffMode() bool {
	diffMu.Lock()
	defer diffMu.Unlock()
	return diffMode
}

// MaybeDiff returns hist unchanged when diff mode is off. When on, it
// captures the first hist passed for `key` as the baseline and from then
// on returns `hist - baseline` (clamped to ≥0). Safe to call from the
// rebuild path on every tick.
func MaybeDiff(key string, hist []uint64) []uint64 {
	diffMu.Lock()
	defer diffMu.Unlock()
	if !diffMode {
		return hist
	}
	snap, ok := snapshots[key]
	if !ok {
		cp := make([]uint64, len(hist))
		copy(cp, hist)
		snapshots[key] = cp
		return make([]uint64, len(hist))
	}
	out := make([]uint64, len(hist))
	for i := range hist {
		if i < len(snap) && hist[i] >= snap[i] {
			out[i] = hist[i] - snap[i]
		}
	}
	return out
}
