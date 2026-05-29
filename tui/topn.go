package tui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/bpftop/bpftop/modules"
)

// buildTopN aggregates the active module's exported rows by the most useful
// key column (COMM if present, else PID, else first column) and produces a
// sorted-desc table for the T-key overlay. This is read-only — it does NOT
// reshape the underlying module's table, which keeps every per-module
// rebuild path untouched.
func buildTopN(m modules.Module, limit int) string {
	headers, rows := m.ExportRows()
	if len(headers) == 0 || len(rows) == 0 {
		return "no aggregatable rows"
	}
	keyCol := pickKeyColumn(headers)
	keyHdr := headers[keyCol]

	counts := map[string]int{}
	for _, row := range rows {
		if keyCol >= len(row) {
			continue
		}
		counts[row[keyCol]]++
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

	var sb strings.Builder
	hdrStyle := lipgloss.NewStyle().Foreground(colorPurple).Bold(true)
	dim := lipgloss.NewStyle().Foreground(colorComment)
	num := lipgloss.NewStyle().Foreground(colorOrange).Bold(true)

	sb.WriteString(hdrStyle.Render(fmt.Sprintf(" Top-N by %s (active view) ", keyHdr)) + "\n\n")

	// Find the longest key for column alignment.
	maxKey := len(keyHdr)
	maxCnt := len("COUNT")
	for _, p := range pairs {
		if len(p.k) > maxKey {
			maxKey = len(p.k)
		}
		s := fmt.Sprintf("%d", p.v)
		if len(s) > maxCnt {
			maxCnt = len(s)
		}
	}

	sb.WriteString(dim.Render(fmt.Sprintf("  %-*s  %*s\n", maxKey, keyHdr, maxCnt, "COUNT")))
	sb.WriteString(dim.Render("  "+strings.Repeat("─", maxKey+maxCnt+2)) + "\n")
	for _, p := range pairs {
		sb.WriteString(fmt.Sprintf("  %-*s  %s\n", maxKey, p.k, num.Render(fmt.Sprintf("%*d", maxCnt, p.v))))
	}
	if len(pairs) == 0 {
		sb.WriteString(dim.Render("  (no rows)") + "\n")
	}
	sb.WriteString("\n" + dim.Render("  esc / T to close") + "\n")
	return sb.String()
}

func pickKeyColumn(headers []string) int {
	// Prefer COMM (process name) — it gives the most useful aggregation.
	for i, h := range headers {
		if strings.EqualFold(h, "COMM") {
			return i
		}
	}
	// Otherwise group by PID.
	for i, h := range headers {
		if strings.EqualFold(h, "PID") {
			return i
		}
	}
	return 0
}
