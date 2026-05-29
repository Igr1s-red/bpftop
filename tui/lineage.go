package tui

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// buildLineageTree renders an ancestry + descendant tree for a PID using
// /proc. Ancestors are walked up to init (PID 1); descendants are walked
// down. Tree branches use box-drawing glyphs and processes show
// "pid  comm  [cmdline]".
//
// /proc is a snapshot — a short-lived child may already be gone by the
// time we read it. We tolerate missing files silently.
func buildLineageTree(pid string) string {
	if pid == "" || pid == "0" {
		return "no PID"
	}
	if _, err := os.Stat("/proc/" + pid); err != nil {
		return fmt.Sprintf("process %s not found", pid)
	}

	var sb strings.Builder
	hdr := lipgloss.NewStyle().Foreground(colorPurple).Bold(true)
	dim := lipgloss.NewStyle().Foreground(colorComment)
	mark := lipgloss.NewStyle().Foreground(colorOrange).Bold(true)

	// Build ancestor chain by repeatedly reading PPid.
	sb.WriteString(hdr.Render(" Process Lineage ") + "\n\n")

	sb.WriteString(hdr.Render("ANCESTORS (oldest first)") + "\n")
	chain := walkAncestors(pid)
	for i, p := range chain {
		indent := strings.Repeat("  ", i)
		line := fmt.Sprintf("%s%s %s  %s", indent, branchGlyph(i, len(chain)), p.pid, p.comm)
		if p.pid == pid {
			line = mark.Render(line + "  ← selected")
		}
		sb.WriteString(line + "\n")
	}
	sb.WriteString("\n")

	// Descendants of selected PID.
	sb.WriteString(hdr.Render("DESCENDANTS") + "\n")
	idx := buildChildIndex()
	var writeDesc func(parent string, depth int)
	writeDesc = func(parent string, depth int) {
		kids := idx[parent]
		sort.Strings(kids)
		for _, k := range kids {
			cmd, _ := os.ReadFile("/proc/" + k + "/comm")
			line := fmt.Sprintf("%s%s %s  %s", strings.Repeat("  ", depth), "├─", k, strings.TrimSpace(string(cmd)))
			sb.WriteString(line + "\n")
			writeDesc(k, depth+1)
		}
	}
	writeDesc(pid, 0)
	if len(idx[pid]) == 0 {
		sb.WriteString(dim.Render("  (no children)") + "\n")
	}

	return sb.String()
}

type procRef struct {
	pid  string
	comm string
}

// walkAncestors returns [init, ..., self]. Stops on PPid 0 or read failure.
func walkAncestors(pid string) []procRef {
	var chain []procRef
	cur := pid
	for i := 0; i < 64; i++ { // guard against cycles
		ppid, comm := readPPidComm(cur)
		chain = append([]procRef{{cur, comm}}, chain...)
		if ppid == "" || ppid == "0" {
			break
		}
		cur = ppid
	}
	return chain
}

func readPPidComm(pid string) (ppid, comm string) {
	f, err := os.Open("/proc/" + pid + "/status")
	if err != nil {
		return "", ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "Name:\t"):
			comm = strings.TrimPrefix(line, "Name:\t")
		case strings.HasPrefix(line, "PPid:\t"):
			ppid = strings.TrimPrefix(line, "PPid:\t")
		}
	}
	return
}

// buildChildIndex scans /proc once and returns ppid → []pid. Reused for the
// descendant walk so we don't walk /proc per node.
func buildChildIndex() map[string][]string {
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	idx := map[string][]string{}
	for _, d := range dirs {
		name := d.Name()
		if !d.IsDir() || !isNumeric(name) {
			continue
		}
		ppid, _ := readPPidComm(name)
		if ppid != "" {
			idx[ppid] = append(idx[ppid], name)
		}
	}
	return idx
}

func branchGlyph(i, total int) string {
	if i == 0 {
		return "┌"
	}
	if i == total-1 {
		return "└"
	}
	return "├"
}
