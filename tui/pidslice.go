package tui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/bpftop/bpftop/modules"
)

// pidSliceState holds the cycle state for the S-key overlay. The overlay
// lists the top contributors to the active view and applies each as a
// filter as the user pages through them — giving the "per-PID histogram"
// UX without needing per-PID BPF maps.
type pidSliceState struct {
	keyHdr      string   // "COMM" or "PID" — what we're slicing by
	values      []string // sorted top contributors
	counts      []int    // parallel counts
	idx         int      // currently selected slice
	prevFilter  string   // local filter to restore on close
}

// buildPidSliceState scans the active module's exported rows, picks the
// most useful key column (same precedence as Top-N), and returns the
// top-N distinct values sorted by frequency. Returns nil if there's
// nothing to slice on.
func buildPidSliceState(m modules.Module, limit int) *pidSliceState {
	headers, rows := m.ExportRows()
	if len(headers) == 0 || len(rows) == 0 {
		return nil
	}
	keyCol := pickKeyColumn(headers)

	counts := map[string]int{}
	for _, row := range rows {
		if keyCol >= len(row) {
			continue
		}
		counts[row[keyCol]]++
	}
	if len(counts) == 0 {
		return nil
	}

	type kv struct {
		k string
		v int
	}
	pairs := make([]kv, 0, len(counts))
	for k, v := range counts {
		pairs = append(pairs, kv{k, v})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].v != pairs[j].v {
			return pairs[i].v > pairs[j].v
		}
		return pairs[i].k < pairs[j].k
	})
	if limit > 0 && limit < len(pairs) {
		pairs = pairs[:limit]
	}

	st := &pidSliceState{
		keyHdr:     headers[keyCol],
		values:     make([]string, len(pairs)),
		counts:     make([]int, len(pairs)),
		prevFilter: m.Filter(),
	}
	for i, p := range pairs {
		st.values[i] = p.k
		st.counts[i] = p.v
	}
	return st
}

// render produces the overlay body. The currently-selected slice is
// highlighted and prefixed with `▶`. Below the list, a footer reminds the
// user that the local filter is live-mirroring the selection.
func (s *pidSliceState) render() string {
	var sb strings.Builder
	hdr := lipgloss.NewStyle().Foreground(colorPurple).Bold(true)
	dim := lipgloss.NewStyle().Foreground(colorComment)
	sel := lipgloss.NewStyle().Foreground(colorOrange).Bold(true)
	num := lipgloss.NewStyle().Foreground(colorCyan)

	sb.WriteString(hdr.Render(fmt.Sprintf(" PID Slice — by %s ", s.keyHdr)) + "\n\n")
	sb.WriteString(dim.Render("  ↑/↓ cycle, esc / S close. Filter mirrors selection.\n\n"))

	maxKey := len(s.keyHdr)
	maxCnt := len("COUNT")
	for i, v := range s.values {
		if len(v) > maxKey {
			maxKey = len(v)
		}
		c := fmt.Sprintf("%d", s.counts[i])
		if len(c) > maxCnt {
			maxCnt = len(c)
		}
	}

	sb.WriteString(dim.Render(fmt.Sprintf("    %-*s  %*s\n", maxKey, s.keyHdr, maxCnt, "COUNT")))
	sb.WriteString(dim.Render("    "+strings.Repeat("─", maxKey+maxCnt+2)) + "\n")
	for i, v := range s.values {
		marker := "  "
		row := fmt.Sprintf("%-*s  %s", maxKey, v, num.Render(fmt.Sprintf("%*d", maxCnt, s.counts[i])))
		if i == s.idx {
			marker = sel.Render("▶ ")
			row = sel.Render(fmt.Sprintf("%-*s  %*d", maxKey, v, maxCnt, s.counts[i]))
		}
		sb.WriteString("  " + marker + row + "\n")
	}
	if len(s.values) == 0 {
		sb.WriteString(dim.Render("    (no contributors yet)\n"))
	}
	return sb.String()
}

// current returns the slice value currently selected. Empty if the state
// was built from no contributors.
func (s *pidSliceState) current() string {
	if s == nil || len(s.values) == 0 {
		return ""
	}
	return s.values[s.idx]
}

func (s *pidSliceState) next() {
	if len(s.values) == 0 {
		return
	}
	s.idx = (s.idx + 1) % len(s.values)
}

func (s *pidSliceState) prev() {
	if len(s.values) == 0 {
		return
	}
	s.idx = (s.idx - 1 + len(s.values)) % len(s.values)
}
