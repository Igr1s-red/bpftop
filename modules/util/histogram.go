// Package util provides shared rendering helpers for observability modules.
package util

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// HistSlots is the number of power-of-2 buckets used in all eBPF histograms.
const HistSlots = 26

// HistLabels — all entries padded to exactly 13 display columns.
var HistLabels = [HistSlots]string{
	"          0μs", "          1μs", "        2-3μs", "        4-7μs",
	"       8-15μs", "      16-31μs", "      32-63μs", "     64-127μs",
	"    128-255μs", "    256-511μs", "   512-1023μs", "        1-2ms",
	"        2-4ms", "        4-8ms", "       8-16ms", "      16-32ms",
	"      32-64ms", "     64-128ms", "    128-256ms", "    256-512ms",
	"     512ms-1s", "         1-2s", "         2-4s", "         4-8s",
	"        8-16s", "       16-32s",
}

// SizeLabels — all entries padded to exactly 13 display columns.
var SizeLabels = [HistSlots]string{
	"          1 B", "          1 B", "        2-3 B", "        4-7 B",
	"       8-15 B", "      16-31 B", "      32-63 B", "     64-127 B",
	"    128-255 B", "    256-511 B", "   512-1023 B", "       1-2 KB",
	"       2-4 KB", "       4-8 KB", "      8-16 KB", "     16-32 KB",
	"     32-64 KB", "    64-128 KB", "   128-256 KB", "   256-512 KB",
	"    512KB-1MB", "       1-2 MB", "       2-4 MB", "       4-8 MB",
	"      8-16 MB", "     16-32 MB",
}

var (
	histBarStyle = lipgloss.NewStyle().Foreground(ColorGreen)
	histDimStyle = lipgloss.NewStyle().Foreground(ColorComment)
	histCntStyle = lipgloss.NewStyle().Foreground(ColorFg)
)

// RenderHistogram renders a power-of-2 latency histogram with bars filling width w.
func RenderHistogram(hist []uint64, w int) string {
	return RenderHistogramLabeled(hist, HistLabels[:], w)
}

// RenderHistogramLabeled renders a histogram using the provided slot labels.
// Only the active range (first…last non-zero slot ± 1 context slot) is shown
// to avoid tall empty histograms overflowing the panel.
// Line format: "  <13-char label>  <bar>  <6-char count>\n" = w columns total.
func RenderHistogramLabeled(hist []uint64, labels []string, w int) string {
	// Total overhead: 2(lead) + 13(label) + 2(gap) + 2(gap) + 6(count) = 25
	barW := w - 25
	if barW < 4 {
		barW = 4
	}

	nSlots := min(len(hist), len(labels), HistSlots)

	var maxV uint64 = 1
	for i := range nSlots {
		if hist[i] > maxV {
			maxV = hist[i]
		}
	}

	// Trim to active range: show first..last non-zero slot ± 1 context.
	first, last := 0, nSlots-1
	for first < nSlots && hist[first] == 0 {
		first++
	}
	for last >= 0 && hist[last] == 0 {
		last--
	}
	if first > last {
		// All zero — show first 5 slots as empty placeholder.
		first, last = 0, min(4, nSlots-1)
	} else {
		if first > 0 {
			first--
		}
		if last < nSlots-1 {
			last++
		}
	}

	var sb strings.Builder
	for i := first; i <= last; i++ {
		v := hist[i]
		filled := int(uint64(barW) * v / maxV)

		var barStyle lipgloss.Style
		switch {
		case filled*3 > barW*2:
			barStyle = lipgloss.NewStyle().Foreground(ColorRed)
		case filled*3 > barW:
			barStyle = lipgloss.NewStyle().Foreground(ColorYellow)
		default:
			barStyle = histBarStyle
		}

		bar := barStyle.Render(strings.Repeat("█", filled)) +
			histDimStyle.Render(strings.Repeat("░", barW-filled))
		sb.WriteString(fmt.Sprintf("  %s  %s  %s\n",
			histDimStyle.Render(labels[i]),
			bar,
			histCntStyle.Render(fmt.Sprintf("%6d", v)),
		))
	}
	return sb.String()
}
