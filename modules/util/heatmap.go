package util

import (
	"fmt"
	"math"
	"strings"
	"sync"

	"github.com/charmbracelet/lipgloss"
)

// Heatmap mode renders histograms as a single-line color strip instead of
// per-bucket bars. Each bucket becomes one cell whose color encodes its
// log-scaled density: cold → blue, hot → red. Toggled globally by `H` in
// the TUI; modules don't need to know about it, they just call
// RenderHistogramAdaptive (which picks the renderer based on the flag).

var (
	heatmapMu   sync.Mutex
	heatmapMode bool
)

// ToggleHeatmap flips heatmap rendering on/off. Returns the new state.
func ToggleHeatmap() bool {
	heatmapMu.Lock()
	defer heatmapMu.Unlock()
	heatmapMode = !heatmapMode
	return heatmapMode
}

// HeatmapMode reports the current setting.
func HeatmapMode() bool {
	heatmapMu.Lock()
	defer heatmapMu.Unlock()
	return heatmapMode
}

// RenderHistogramAdaptive picks bar or heatmap rendering based on the flag.
// Modules should prefer this over calling RenderHistogram directly.
func RenderHistogramAdaptive(hist []uint64, w int) string {
	if HeatmapMode() {
		return RenderHistogramHeat(hist, HistLabels[:], w)
	}
	return RenderHistogram(hist, w)
}

// RenderHistogramAdaptiveLabeled is the labels-supplied variant.
func RenderHistogramAdaptiveLabeled(hist []uint64, labels []string, w int) string {
	if HeatmapMode() {
		return RenderHistogramHeat(hist, labels, w)
	}
	return RenderHistogramLabeled(hist, labels, w)
}

// heatColors is a 7-step blue→cyan→green→yellow→orange→red→bright-red ramp.
var heatColors = []string{
	"#282a36", // base — no events
	"#44475a", // very low
	"#6272a4", // low
	"#8be9fd", // medium-low (cyan)
	"#50fa7b", // medium (green)
	"#f1fa8c", // high (yellow)
	"#ffb86c", // very high (orange)
	"#ff5555", // peak (red)
}

// RenderHistogramHeat compresses a histogram to a single-line color strip.
// Layout: "  HEAT  <strip>  Σcount"
// One cell per non-empty range slot; colors are log-scaled.
func RenderHistogramHeat(hist []uint64, labels []string, w int) string {
	nSlots := min(len(hist), len(labels), HistSlots)
	first, last := activeRange(hist[:nSlots])
	if first > last {
		return histDimStyle.Render("  HEAT  (no events)") + "\n"
	}

	var total uint64
	var maxV uint64
	for i := first; i <= last; i++ {
		total += hist[i]
		if hist[i] > maxV {
			maxV = hist[i]
		}
	}
	logMax := math.Log1p(float64(maxV))

	var sb strings.Builder
	sb.WriteString("  ")
	sb.WriteString(histDimStyle.Render("HEAT"))
	sb.WriteString("  ")
	// Strip: 2 cells per slot for legibility.
	for i := first; i <= last; i++ {
		cell := heatCell(hist[i], logMax)
		sb.WriteString(cell + cell)
	}
	// Right pad to width, then count.
	cellChars := (last - first + 1) * 2
	used := 8 + cellChars
	if used < w-12 {
		sb.WriteString(strings.Repeat(" ", w-12-used))
	}
	sb.WriteString(histCntStyle.Render(fmt.Sprintf(" Σ%6d", total)))
	sb.WriteString("\n")

	// Add a tiny axis hint: first-and-last bucket label.
	sb.WriteString("  ")
	sb.WriteString(histDimStyle.Render(strings.TrimSpace(labels[first]) + " ··· " + strings.TrimSpace(labels[last])))
	sb.WriteString("\n")
	return sb.String()
}

func heatCell(v uint64, logMax float64) string {
	if v == 0 {
		return lipgloss.NewStyle().Background(lipgloss.Color(heatColors[0])).Render(" ")
	}
	if logMax == 0 {
		return lipgloss.NewStyle().Background(lipgloss.Color(heatColors[len(heatColors)-1])).Render(" ")
	}
	r := math.Log1p(float64(v)) / logMax // 0..1
	idx := int(r * float64(len(heatColors)-1))
	if idx < 0 {
		idx = 0
	}
	if idx >= len(heatColors) {
		idx = len(heatColors) - 1
	}
	return lipgloss.NewStyle().Background(lipgloss.Color(heatColors[idx])).Render(" ")
}

func activeRange(hist []uint64) (int, int) {
	first, last := 0, len(hist)-1
	for first < len(hist) && hist[first] == 0 {
		first++
	}
	for last >= 0 && hist[last] == 0 {
		last--
	}
	return first, last
}
