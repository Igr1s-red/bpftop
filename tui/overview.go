package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/bpftop/bpftop/modules"
)

// buildOverview produces a single-page cross-module dashboard. Each
// module gets one line summarising its active subtab: name, event rate,
// sparkline, and total captured rows. Triggered by the `O` key.
//
// This is the closest we get to a per-module dashboard without rewriting
// every module's SubTabs() to add an "Overview" entry. Instead we surface
// the same information at the top level — useful when you want a glance
// across all observability surfaces without tab-cycling.
func buildOverview(mods []modules.Module, active int) string {
	var sb strings.Builder
	hdr := lipgloss.NewStyle().Foreground(colorPurple).Bold(true)
	dim := lipgloss.NewStyle().Foreground(colorComment)
	active_ := lipgloss.NewStyle().Foreground(colorOrange).Bold(true)
	rate := lipgloss.NewStyle().Foreground(colorCyan).Bold(true)

	sb.WriteString(hdr.Render(" Cross-Module Overview ") + "\n\n")
	sb.WriteString(dim.Render(fmt.Sprintf("  %-10s  %-16s  %8s  %-32s  %10s\n",
		"MODULE", "ACTIVE SUBTAB", "RATE/s", "SPARKLINE (last 30s)", "ROWS")))
	sb.WriteString(dim.Render("  "+strings.Repeat("─", 80)) + "\n")

	for i, m := range mods {
		subs := m.SubTabs()
		idx := m.ActiveSubTab()
		label := ""
		count := 0
		if idx >= 0 && idx < len(subs) {
			label = subs[idx].Label
			if subs[idx].Count >= 0 {
				count = subs[idx].Count
			}
		}
		name := m.Name()
		if i == active {
			name = active_.Render("*" + name)
		} else {
			name = "  " + name
		}
		sb.WriteString(fmt.Sprintf("  %-12s  %-16s  %s  %-32s  %10d\n",
			name,
			label,
			rate.Render(fmt.Sprintf("%8.1f", m.EventRate())),
			m.Sparkline(),
			count,
		))
	}
	sb.WriteString("\n")

	// Active module's filter, pin count, bookmarks.
	cur := mods[active]
	sb.WriteString(hdr.Render(" Active Module Detail ") + "\n\n")
	sb.WriteString(fmt.Sprintf("  filter:    %q\n", cur.Filter()))
	if pinned := cur.PinnedPIDs(); len(pinned) > 0 {
		sb.WriteString(fmt.Sprintf("  bookmarks: %s\n", strings.Join(pinned, ", ")))
	} else {
		sb.WriteString("  bookmarks: " + dim.Render("(none)") + "\n")
	}
	sb.WriteString("\n" + dim.Render("  esc / O to close") + "\n")
	return sb.String()
}
