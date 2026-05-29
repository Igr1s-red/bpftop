// flamegraph.go — process-tree flamegraph SVG generator.
//
// This intentionally side-steps the usual "flamegraph" approach (sampled
// stack traces + symbolization). We don't have a portable userspace
// symbolizer in pure Go, and resolving kernel addresses at probe time
// isn't viable from BPF. Instead we render a *process-tree* flamegraph
// weighted by recent CPU consumption — depth is the parent chain from
// /proc, width is proportional to (utime+stime) delta sampled over a
// short window. The output is a real SVG that flamegraph.pl viewers
// (or any browser) can open directly; no external deps.
package util

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

type procSample struct {
	pid   int
	ppid  int
	comm  string
	ticks uint64 // utime + stime
}

func readAllProcs() []procSample {
	dir, err := os.Open("/proc")
	if err != nil {
		return nil
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil
	}
	out := make([]procSample, 0, 512)
	for _, n := range names {
		pid, err := strconv.Atoi(n)
		if err != nil {
			continue
		}
		s, ok := readProcStat(pid)
		if !ok {
			continue
		}
		out = append(out, s)
	}
	return out
}

// readProcStat parses /proc/<pid>/stat. The `comm` field can contain
// spaces and parentheses, so we locate it by the trailing ')' rather
// than splitting on whitespace.
func readProcStat(pid int) (procSample, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return procSample{}, false
	}
	s := string(data)
	close := strings.LastIndexByte(s, ')')
	if close < 0 || close+2 >= len(s) {
		return procSample{}, false
	}
	open := strings.IndexByte(s, '(')
	if open < 0 || open >= close {
		return procSample{}, false
	}
	comm := s[open+1 : close]
	fields := strings.Fields(s[close+2:])
	if len(fields) < 22 {
		return procSample{}, false
	}
	ppid, _ := strconv.Atoi(fields[1])
	utime, _ := strconv.ParseUint(fields[11], 10, 64)
	stime, _ := strconv.ParseUint(fields[12], 10, 64)
	return procSample{pid: pid, ppid: ppid, comm: comm, ticks: utime + stime}, true
}

// FlamegraphSVG samples CPU consumption over `window`, then writes an
// SVG process-tree flamegraph to `path`. Returns the number of processes
// rendered (depth-1 — root excluded) and any IO error.
//
// The rendered tree is rooted at PID 1; each rectangle's width is
// proportional to that subtree's CPU-tick delta over the sampling
// window. Rectangles narrower than 1 pixel are omitted to keep the SVG
// readable.
func FlamegraphSVG(path string, window time.Duration) (int, error) {
	first := readAllProcs()
	time.Sleep(window)
	second := readAllProcs()

	if len(first) == 0 || len(second) == 0 {
		return 0, fmt.Errorf("flamegraph: no /proc samples")
	}

	prev := make(map[int]uint64, len(first))
	for _, p := range first {
		prev[p.pid] = p.ticks
	}

	type node struct {
		comm     string
		ppid     int
		self     uint64
		total    uint64
		children []int
	}
	nodes := make(map[int]*node, len(second))
	for _, p := range second {
		nodes[p.pid] = &node{
			comm: p.comm,
			ppid: p.ppid,
			self: p.ticks - prev[p.pid], // 0 if process is new
		}
	}
	for pid, n := range nodes {
		if parent, ok := nodes[n.ppid]; ok && pid != n.ppid {
			parent.children = append(parent.children, pid)
		}
	}

	// Stable child order so the SVG is reproducible across runs.
	for _, n := range nodes {
		sort.Slice(n.children, func(i, j int) bool {
			return n.children[i] < n.children[j]
		})
	}

	// Post-order rollup of CPU ticks.
	var roll func(pid int) uint64
	roll = func(pid int) uint64 {
		n, ok := nodes[pid]
		if !ok {
			return 0
		}
		total := n.self
		for _, c := range n.children {
			total += roll(c)
		}
		n.total = total
		return total
	}
	root := 1
	if _, ok := nodes[root]; !ok {
		// PID 1 not visible — pick the lowest pid we do see.
		min := -1
		for pid := range nodes {
			if min < 0 || pid < min {
				min = pid
			}
		}
		root = min
	}
	rootTotal := roll(root)
	if rootTotal == 0 {
		// No CPU activity in the window — give every node weight 1 so
		// the tree still renders structurally (depth + names) instead of
		// being a blank page.
		for _, n := range nodes {
			n.self = 1
		}
		rootTotal = roll(root)
	}

	const (
		width    = 1200
		rowH     = 18
		padX     = 6
		titleH   = 30
	)

	// Discover max depth so we can size the SVG before drawing.
	var maxDepth int
	var depthScan func(pid, d int)
	depthScan = func(pid, d int) {
		if d > maxDepth {
			maxDepth = d
		}
		n := nodes[pid]
		for _, c := range n.children {
			depthScan(c, d+1)
		}
	}
	depthScan(root, 0)
	totalH := titleH + (maxDepth+1)*rowH + 12

	var sb strings.Builder
	fmt.Fprintf(&sb, `<?xml version="1.0" encoding="UTF-8"?>`)
	fmt.Fprintf(&sb,
		`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" font-family="Verdana, monospace" font-size="11">`,
		width, totalH, width, totalH)
	fmt.Fprintf(&sb, `<rect width="100%%" height="100%%" fill="#1a1b26"/>`)
	fmt.Fprintf(&sb,
		`<text x="%d" y="20" fill="#c0caf5" font-size="14" font-weight="bold">bpftop process-tree flamegraph — %s</text>`,
		padX, time.Now().Format("2006-01-02 15:04:05"))

	count := 0
	var draw func(pid, depth int, xOff, xWidth float64)
	draw = func(pid, depth int, xOff, xWidth float64) {
		n := nodes[pid]
		if n == nil || xWidth < 1 {
			return
		}
		y := titleH + depth*rowH
		// Color: simple hash on comm for visual diversity; flamegraph-y warm palette.
		h := 0
		for i := 0; i < len(n.comm); i++ {
			h = h*131 + int(n.comm[i])
		}
		r := 200 + (h>>0)&0x3f
		g := 90 + (h>>6)&0x4f
		b := 60 + (h>>12)&0x3f
		fmt.Fprintf(&sb,
			`<rect x="%.1f" y="%d" width="%.1f" height="%d" fill="rgb(%d,%d,%d)" stroke="#1a1b26" stroke-width="0.5"><title>%s (pid %d) %.1f%% cpu</title></rect>`,
			xOff, y, xWidth, rowH-1, r, g, b, escapeXML(n.comm), pid,
			float64(n.total)*100/float64(rootTotal))
		// Label inside rect if there's room.
		if xWidth >= 50 {
			label := fmt.Sprintf("%s (%d)", n.comm, pid)
			if len(label) > int(xWidth/6) {
				label = label[:int(xWidth/6)]
			}
			fmt.Fprintf(&sb,
				`<text x="%.1f" y="%d" fill="#1a1b26" pointer-events="none">%s</text>`,
				xOff+3, y+12, escapeXML(label))
		}
		count++

		// Lay out children proportionally inside (xOff, xOff+xWidth).
		if n.total == 0 {
			return
		}
		cursor := xOff
		for _, c := range n.children {
			cn := nodes[c]
			if cn == nil {
				continue
			}
			cw := xWidth * float64(cn.total) / float64(n.total)
			draw(c, depth+1, cursor, cw)
			cursor += cw
		}
	}
	draw(root, 0, padX, float64(width-2*padX))

	fmt.Fprintf(&sb, `</svg>`)

	return count, os.WriteFile(path, []byte(sb.String()), 0o644)
}

func escapeXML(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
	)
	return r.Replace(s)
}

