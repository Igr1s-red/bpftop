package modules

import tea "github.com/charmbracelet/bubbletea"

// TickMsg is dispatched every 100ms to all active modules.
type TickMsg struct{}

// KeyBinding describes a module-local shortcut shown in the footer.
type KeyBinding struct {
	Key  string
	Help string
}

// SubTabInfo describes one view within a module tab.
type SubTabInfo struct {
	Label string
	Live  bool // true = real eBPF, false = mock/pending
	Count int  // live event count; -1 = hide
}

// Module is the interface every observability module implements.
type Module interface {
	Name() string
	TabLabel() string
	Attach() error
	Detach() error
	Update(tea.Msg) (Module, tea.Cmd)
	View(width, height int) string
	Keys() []KeyBinding
	// Subtab navigation — modules with one view return trivial impls.
	SubTabs() []SubTabInfo
	ActiveSubTab() int
	SelectSubTab(int) error
	// Filter — substring filter applied to visible table rows.
	SetFilter(string)
	Filter() string
	// EventRate returns events/second for the active streaming view.
	EventRate() float64
	// Sparkline returns a rendered Unicode rate history (last ~30s).
	Sparkline() string
	// ExportRows returns headers+rows for CSV export of the active view.
	// Returns nil if the active view has no tabular data.
	ExportRows() (headers []string, rows [][]string)
	// SelectedPID returns the PID string of the row currently under the
	// cursor in the active subtab, or "" if there's no meaningful PID
	// (histogram views, top-of-process stats, etc.).
	SelectedPID() string
	// PinPID toggles the bookmark/pin state of a PID for this module.
	// Pinned rows are highlighted (★) and float to the top.
	PinPID(pid string)
	// IsPinned reports whether pid is currently bookmarked.
	IsPinned(pid string) bool
	// PinnedPIDs returns a snapshot of all pinned PIDs.
	PinnedPIDs() []string
}

// Resettable is an optional interface for modules with accumulating histograms.
type Resettable interface {
	ResetHistograms()
}

// TimeWindower is an optional interface for modules whose histograms should
// auto-reset on a cycle when time-window mode is on. Implementations need
// only embed util.ModuleBase — its ToggleTimeWindow/TimeWindowExpired methods
// satisfy this interface automatically.
type TimeWindower interface {
	ToggleTimeWindow()
	TimeWindowMode() bool
	TimeWindowExpired() bool
}
