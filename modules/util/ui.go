package util

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/table"
	"github.com/charmbracelet/lipgloss"
)

// rebuildInterval is the minimum time between row rebuilds for any module.
// Configurable via SetRebuildInterval; defaults to 200ms to prevent flooding
// the terminal when high-frequency BPF probes arrive every tick.
var rebuildInterval = 200 * time.Millisecond

// maxEvents is the cap on in-memory rows per streaming tool. Configurable
// via SetMaxEvents.
var maxEvents = 500

// SetRebuildInterval lets main inject a config-supplied value at startup.
func SetRebuildInterval(d time.Duration) {
	if d > 0 {
		rebuildInterval = d
	}
}

// SetMaxEvents lets main inject a config-supplied value at startup.
func SetMaxEvents(n int) {
	if n >= 50 {
		maxEvents = n
	}
}

// MaxEvents returns the current row history cap (call site for module drains).
func MaxEvents() int { return maxEvents }

// Dracula palette shared across all modules.
var (
	ColorGreen   = lipgloss.Color("#50fa7b") // Dracula Green
	ColorYellow  = lipgloss.Color("#f1fa8c") // Dracula Yellow
	ColorOrange  = lipgloss.Color("#ffb86c") // Dracula Orange
	ColorRed     = lipgloss.Color("#ff5555") // Dracula Red
	ColorPurple  = lipgloss.Color("#bd93f9") // Dracula Purple
	ColorPink    = lipgloss.Color("#ff79c6") // Dracula Pink
	ColorFg      = lipgloss.Color("#f8f8f2") // Dracula Foreground
	ColorComment = lipgloss.Color("#6272a4") // Dracula Comment
	ColorCurLine = lipgloss.Color("#44475a") // Dracula Current Line

	// Backward-compat aliases.
	ColorWhite = ColorFg
	ColorDim   = ColorCurLine
)

// NewTable returns a styled table with the Dracula theme.
// Selected row uses a subtle current-line highlight instead of a filled block.
func NewTable(cols []table.Column) table.Model {
	t := table.New(table.WithColumns(cols), table.WithFocused(true), table.WithHeight(20))
	s := table.DefaultStyles()
	s.Header = s.Header.
		BorderStyle(lipgloss.NormalBorder()).
		BorderForeground(ColorCurLine).
		BorderBottom(true).
		Bold(true).
		Foreground(ColorPurple)
	s.Selected = s.Selected.
		Foreground(ColorPurple).
		Background(ColorCurLine).
		Bold(false)
	t.SetStyles(s)
	return t
}

// SectionHeader renders a coloured bold heading line.
func SectionHeader(s string) string {
	return lipgloss.NewStyle().
		Foreground(ColorPurple).
		Bold(true).
		Padding(0, 1).
		Render(s)
}

// ErrView renders an eBPF error message.
func ErrView(s string) string {
	return lipgloss.NewStyle().
		Foreground(ColorRed).
		Bold(true).
		Padding(1, 2).
		Render("eBPF error: " + s)
}

// MockView renders a placeholder for an unimplemented subtab.
func MockView(label string) string {
	return lipgloss.NewStyle().
		Foreground(ColorComment).
		Padding(1, 2).
		Render(fmt.Sprintf("%s — not yet implemented", label))
}

// RowMatches returns true if any cell in the row contains substr (case-insensitive).
func RowMatches(cells []string, substr string) bool {
	if substr == "" {
		return true
	}
	lo := strings.ToLower(substr)
	for _, c := range cells {
		if strings.Contains(strings.ToLower(c), lo) {
			return true
		}
	}
	return false
}

// ColRow applies a lipgloss style to every cell in a table row.
func ColRow(row []string, s lipgloss.Style) []string {
	out := make([]string, len(row))
	for i, c := range row {
		out[i] = s.Render(c)
	}
	return out
}

// RowStyleError is used for latency/error severity highlighting.
var (
	RowStyleError  = lipgloss.NewStyle().Foreground(ColorRed).Bold(true)
	RowStyleWarn   = lipgloss.NewStyle().Foreground(ColorOrange)
	RowStyleOrange = lipgloss.NewStyle().Foreground(ColorOrange)
)

// sparkSlots is the depth of the rolling per-second rate history used by
// Sparkline(). 30 ≈ half a minute of context, fits in a 30-character cell.
const sparkSlots = 30

// ModuleBase embeds into every Module struct to provide default implementations
// for SetFilter/Filter, EventRate, ExportRows, and dirty-flag rebuild throttling.
type ModuleBase struct {
	filter      string
	dirty       bool      // true when visible rows need rebuilding
	lastRebuild time.Time // enforces rebuildInterval between consecutive rebuilds
	rate        float64
	rateEvts    uint64
	rateMark    uint64
	rateTicks   int
	rateHist    [sparkSlots]float64 // last N seconds of rates
	rateHead    int                 // write index into rateHist (mod sparkSlots)
	pinnedPIDs  map[string]struct{} // bookmarks: PIDs flagged for visual emphasis
	timeWindow  bool                // time-window mode: auto-reset histograms every TimeWindowSec
	tWindowLast time.Time           // last reset moment in time-window mode
}

// TimeWindowSec defines how often histograms auto-reset when time-window
// mode is on. 10s gives a recent-activity view without flickering.
const TimeWindowSec = 10

// ToggleTimeWindow flips time-window mode on/off and resets the cycle
// clock so the next TimeWindowExpired() returns true.
func (b *ModuleBase) ToggleTimeWindow() {
	b.timeWindow = !b.timeWindow
	b.tWindowLast = time.Now()
	b.dirty = true
}

// TimeWindowMode reports whether time-window auto-reset is on.
func (b *ModuleBase) TimeWindowMode() bool { return b.timeWindow }

// TimeWindowExpired reports whether the histogram should reset now. Returns
// true at most once per TimeWindowSec; updates the clock as a side effect so
// callers don't have to. Returns false if time-window mode is off.
func (b *ModuleBase) TimeWindowExpired() bool {
	if !b.timeWindow {
		return false
	}
	if time.Since(b.tWindowLast) < TimeWindowSec*time.Second {
		return false
	}
	b.tWindowLast = time.Now()
	return true
}

// PinPID marks a PID as bookmarked: all rows from that PID render with a
// pin marker via ApplyTableHighlights+HLPin. Toggling re-marks dirty so
// the change shows on the next rebuild.
func (b *ModuleBase) PinPID(pid string) {
	if pid == "" {
		return
	}
	if b.pinnedPIDs == nil {
		b.pinnedPIDs = make(map[string]struct{})
	}
	if _, ok := b.pinnedPIDs[pid]; ok {
		delete(b.pinnedPIDs, pid)
	} else {
		b.pinnedPIDs[pid] = struct{}{}
	}
	b.dirty = true
	b.lastRebuild = time.Time{}
}

// IsPinned reports whether the given PID is bookmarked.
func (b *ModuleBase) IsPinned(pid string) bool {
	_, ok := b.pinnedPIDs[pid]
	return ok
}

// PinnedPIDs returns the list of currently-bookmarked PIDs (for display).
func (b *ModuleBase) PinnedPIDs() []string {
	out := make([]string, 0, len(b.pinnedPIDs))
	for p := range b.pinnedPIDs {
		out = append(out, p)
	}
	return out
}

// SetFilter updates the filter, marks dirty, and resets the rate-limit clock
// so the next NeedsRebuild call reflects the filter change immediately.
func (b *ModuleBase) SetFilter(s string) {
	if s != b.filter {
		b.filter = s
		b.dirty = true
		b.lastRebuild = time.Time{} // bypass interval for filter changes
	}
}

func (b *ModuleBase) Filter() string                     { return b.filter }
func (b *ModuleBase) EventRate() float64                 { return b.rate }
func (b *ModuleBase) ExportRows() ([]string, [][]string) { return nil, nil }
func (b *ModuleBase) SelectedPID() string                { return "" }

// AddEvents records n new events toward the rate counter and marks dirty.
func (b *ModuleBase) AddEvents(n uint64) {
	if n > 0 {
		b.rateEvts += n
		b.dirty = true
	}
}

// ForceRebuildNow bypasses the rate-limit for the next NeedsRebuild call.
// Use when an external trigger (filter change) must apply immediately.
func (b *ModuleBase) ForceRebuildNow() { b.lastRebuild = time.Time{} }

// NeedsRebuild returns true only when:
//   (a) new events arrived OR filter changed  AND
//   (b) at least rebuildInterval has elapsed since the last rebuild.
//
// This prevents any module from rebuilding rows faster than 5/s, which caps
// terminal output and eliminates the partial-frame sidebar rendering artifact
// that appears when ANSI-highlighted rows flood the escape-sequence buffer.
func (b *ModuleBase) NeedsRebuild() bool {
	if !b.dirty {
		return false
	}
	if time.Since(b.lastRebuild) < rebuildInterval {
		return false
	}
	b.dirty = false
	b.lastRebuild = time.Now()
	return true
}

// TickRate should be called on every TickMsg; updates rate once per second
// and pushes the latest per-second sample onto the sparkline history.
func (b *ModuleBase) TickRate() {
	b.rateTicks++
	if b.rateTicks >= 10 {
		b.rate = float64(b.rateEvts - b.rateMark)
		b.rateMark = b.rateEvts
		b.rateTicks = 0
		b.rateHist[b.rateHead] = b.rate
		b.rateHead = (b.rateHead + 1) % sparkSlots
	}
}

// sparkRunes is the 8-step block ramp used to render rate sparklines.
var sparkRunes = []rune{' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'}

// Sparkline returns a compact Unicode rendering of the last 30 seconds of
// per-second event rates. Empty when no data has been recorded.
func (b *ModuleBase) Sparkline() string {
	max := 0.0
	for _, v := range b.rateHist {
		if v > max {
			max = v
		}
	}
	if max == 0 {
		return ""
	}
	out := make([]rune, sparkSlots)
	// Read in chronological order: oldest sample first.
	for i := 0; i < sparkSlots; i++ {
		v := b.rateHist[(b.rateHead+i)%sparkSlots]
		idx := int(v / max * float64(len(sparkRunes)-1))
		if idx < 0 {
			idx = 0
		}
		if idx >= len(sparkRunes) {
			idx = len(sparkRunes) - 1
		}
		out[i] = sparkRunes[idx]
	}
	return string(out)
}

// FillColumn returns a copy of cols where the column at `idx` is expanded
// so the rendered table fills `inner` characters. All other columns keep
// their original widths. `minWidth` is a floor on the expanded column so
// it never collapses below readability.
//
// bubbles/table renders each cell with 2 chars of internal padding plus a
// 1-char separator gap between adjacent columns — the overhead constant
// accounts for that exactly.
// cellOverhead is the per-row pixel cost of bubbles/table's default styling:
// the Cell style has Padding(0, 1) which adds 1 char on each side = 2 chars
// per column. No inter-cell gap (table uses JoinHorizontal directly).
const cellOverhead = 2

func FillColumn(cols []table.Column, idx, inner, minWidth int) []table.Column {
	if len(cols) == 0 || inner <= 0 || idx < 0 || idx >= len(cols) {
		return cols
	}
	overhead := len(cols) * cellOverhead

	fixed := 0
	for i, c := range cols {
		if i == idx {
			continue
		}
		fixed += c.Width
	}
	w := inner - overhead - fixed
	if w < minWidth {
		w = minWidth
	}
	out := make([]table.Column, len(cols))
	copy(out, cols)
	out[idx].Width = w
	return out
}

// FillLastColumn is shorthand for FillColumn at the last index.
func FillLastColumn(cols []table.Column, inner, minLast int) []table.Column {
	return FillColumn(cols, len(cols)-1, inner, minLast)
}

// FillFlex distributes available width across the columns at `flexIdx`
// proportionally to their existing widths (treating each as a weight).
// Non-flex columns keep their fixed widths; if there's no slack to give,
// flex columns fall back to their declared widths.
//
// Use this when more than one column benefits from extra space — e.g. the
// network conn/drop tables where COMM, SRC, and DST all carry variable-
// length data and should share the slack rather than dumping it all into
// the last column.
func FillFlex(cols []table.Column, flexIdx []int, inner int) []table.Column {
	if len(cols) == 0 || inner <= 0 || len(flexIdx) == 0 {
		return cols
	}
	overhead := len(cols) * cellOverhead

	out := make([]table.Column, len(cols))
	copy(out, cols)

	flexSet := make(map[int]bool, len(flexIdx))
	weightSum := 0
	for _, i := range flexIdx {
		if i >= 0 && i < len(out) {
			flexSet[i] = true
			weightSum += out[i].Width
		}
	}
	if weightSum == 0 {
		return out
	}

	fixed := 0
	for i, c := range out {
		if !flexSet[i] {
			fixed += c.Width
		}
	}
	available := inner - overhead - fixed
	if available <= weightSum {
		return out // not enough slack — leave flex cols at their declared widths
	}

	// Distribute available width proportionally to each flex column's weight.
	assigned := 0
	lastIdx := flexIdx[len(flexIdx)-1]
	for _, i := range flexIdx {
		if !flexSet[i] {
			continue
		}
		if i == lastIdx {
			out[i].Width = available - assigned // absorb rounding remainder
		} else {
			w := available * out[i].Width / weightSum
			out[i].Width = w
			assigned += w
		}
	}
	return out
}

// RetryView renders an error panel with a [r] retry hint.
func RetryView(errStr string) string {
	msg := lipgloss.NewStyle().Foreground(ColorRed).Bold(true).Padding(1, 2).
		Render("eBPF error: " + errStr)
	hint := lipgloss.NewStyle().Foreground(ColorComment).Padding(0, 2).
		Render("[r] retry  []/[ change view")
	return msg + "\n" + hint
}
