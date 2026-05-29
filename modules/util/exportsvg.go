// exportsvg.go — render any module's text View() to an SVG file.
//
// Why this shape and not a "histogram-only" exporter: histograms aren't
// exposed as raw arrays on the Module interface, and threading a new
// method through every module would be a wider change than the value
// justifies. Snapshotting the rendered text instead works for any view
// (histograms, tables, dashboards) at the cost of losing per-cell color
// — which we accept; the structure is the readable part.
package util

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// ansiRE strips terminal escape sequences (`\x1b[ ... m`) so the View()
// output renders as plain text in the SVG.
var ansiRE = regexp.MustCompile("\x1b\\[[0-9;]*[a-zA-Z]")

// ViewSVG writes the rendered text to `path` as an SVG, sized to fit
// the widest line and total line count. The font is monospace so column
// alignment in histograms / tables survives. Returns the number of
// lines written.
func ViewSVG(text, path string) (int, error) {
	plain  := ansiRE.ReplaceAllString(text, "")
	lines  := strings.Split(plain, "\n")
	maxLen := 0
	for _, l := range lines {
		if n := visualWidth(l); n > maxLen {
			maxLen = n
		}
	}
	if maxLen == 0 {
		maxLen = 40
	}

	const (
		charW = 7   // px per glyph in our chosen font size
		rowH  = 14
		padX  = 8
		padY  = 12
	)
	width  := maxLen*charW + 2*padX
	height := len(lines)*rowH + 2*padY

	var sb strings.Builder
	fmt.Fprintf(&sb, `<?xml version="1.0" encoding="UTF-8"?>`)
	fmt.Fprintf(&sb,
		`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" font-family="Menlo, Consolas, monospace" font-size="11">`,
		width, height, width, height)
	fmt.Fprintf(&sb, `<rect width="100%%" height="100%%" fill="#282a36"/>`)
	for i, ln := range lines {
		y := padY + (i+1)*rowH - 4
		fmt.Fprintf(&sb,
			`<text x="%d" y="%d" fill="#f8f8f2" xml:space="preserve">%s</text>`,
			padX, y, escapeSVG(ln))
	}
	fmt.Fprintf(&sb, `</svg>`)

	if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
		return 0, err
	}
	return len(lines), nil
}

// visualWidth approximates rune count; sufficient for ASCII / Unicode
// block characters that the histograms use (each is 1 cell wide in a
// monospace font).
func visualWidth(s string) int {
	n := 0
	for range s {
		n++
	}
	return n
}

func escapeSVG(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
	)
	return r.Replace(s)
}
