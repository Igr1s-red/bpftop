package tui

import (
	"strconv"
	"strings"

	"github.com/bpftop/bpftop/config"
	"github.com/bpftop/bpftop/modules"
)

// evalAlerts walks all visible rows of every module's active subtab and
// fires any alert whose threshold is crossed. Returns the first matching
// alert message, or "" if none triggered.
//
// Alerts use ExportRows() which returns headers + plain-text rows — that
// avoids re-parsing the styled bubbles/table cells.
func evalAlerts(rules []config.AlertRule, mods []modules.Module) string {
	if len(rules) == 0 {
		return ""
	}
	for _, m := range mods {
		toolKey := buildToolKey(m)
		// Filter to rules that target this tool to keep the per-row hot loop tiny.
		var relevant []config.AlertRule
		for _, r := range rules {
			if r.Tool == toolKey {
				relevant = append(relevant, r)
			}
		}
		if len(relevant) == 0 {
			continue
		}
		headers, rows := m.ExportRows()
		if len(headers) == 0 {
			continue
		}
		for _, row := range rows {
			for _, r := range relevant {
				col := findColumn(headers, r.Column)
				if col < 0 || col >= len(row) {
					continue
				}
				val, err := strconv.ParseFloat(strings.TrimSpace(row[col]), 64)
				if err != nil {
					continue
				}
				if cmpOp(val, r.Op, r.Value) {
					return "⚠ " + r.Tool + ": " + r.Column + " " + r.Op + " " + strconv.FormatFloat(r.Value, 'f', -1, 64) + " (got " + row[col] + ")"
				}
			}
		}
	}
	return ""
}

func buildToolKey(m modules.Module) string {
	subs := m.SubTabs()
	idx := m.ActiveSubTab()
	if idx < 0 || idx >= len(subs) {
		return m.Name()
	}
	return m.Name() + "." + strings.ToLower(subs[idx].Label)
}

func findColumn(headers []string, want string) int {
	want = strings.ToLower(want)
	for i, h := range headers {
		if strings.Contains(strings.ToLower(h), want) {
			return i
		}
	}
	return -1
}

func cmpOp(a float64, op string, b float64) bool {
	switch op {
	case ">":  return a > b
	case "<":  return a < b
	case ">=": return a >= b
	case "<=": return a <= b
	case "==": return a == b
	case "!=": return a != b
	}
	return false
}
