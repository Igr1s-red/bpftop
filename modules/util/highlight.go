package util

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
)

// ── Post-process highlighter (tailspin pattern) ───────────────────────
//
// Apply these to the RENDERED table string AFTER the table widget has
// done its layout. This avoids the runewidth.Truncate bug: that function
// counts ASCII chars inside ANSI escape codes as visible width, which
// collapses narrow columns (TIME=9, PID=7, UID=5) to zero visible content
// while leaving wide columns (FILENAME=48) intact.
//
// Calling ApplyTableHighlights on the table's .View() output means the
// ANSI codes are injected into the FINAL string, where lipgloss (which IS
// ANSI-aware) handles them correctly for panel Width() calculations.

var (
	reIPv4InText = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::(\d+))?\b`)
	reTS         = regexp.MustCompile(`\b(\d{2}:\d{2}:\d{2})\b`)
	rePath       = regexp.MustCompile(`(/[^\s"'<>|,;]+)`)
	reCap        = regexp.MustCompile(`\bCAP_([A-Z_]+)\b`)
	reSigName    = regexp.MustCompile(`\bSIG([A-Z]+)\b`)
	reFlash      = regexp.MustCompile(FlashMark + `(\d{2}:\d{2}:\d{2})`)
	rePin        = regexp.MustCompile(PinMark + `(\d{2}:\d{2}:\d{2})`)
	hlFlash      = lipgloss.NewStyle().Foreground(lipgloss.Color("#f1fa8c")).Bold(true)
	hlPin        = lipgloss.NewStyle().Foreground(lipgloss.Color("#ffb86c")).Bold(true)
)

// ApplyTableHighlights post-processes a rendered table string and
// colorises semantic patterns: IPs, ports, timestamps, paths, caps,
// signals. Safe to call on ANSI-free text; output is ANSI-enriched.
func ApplyTableHighlights(s string, kinds ...HLKind) string {
	active := map[HLKind]bool{}
	for _, k := range kinds {
		active[k] = true
	}
	all := len(kinds) == 0

	// Pin must run BEFORE HLTimestamp / HLFlash so dim/yellow doesn't override
	// the orange pin marker. The PinMark glyph (★) is replaced with the styled
	// timestamp.
	if all || active[HLPin] {
		s = rePin.ReplaceAllStringFunc(s, func(m string) string {
			return hlPin.Render("★" + m[len(PinMark):])
		})
	}
	// Flash must run BEFORE HLTimestamp so the dim style doesn't override the
	// yellow flash on fresh rows. We also strip the FlashMark glyph here.
	if all || active[HLFlash] {
		s = reFlash.ReplaceAllStringFunc(s, func(m string) string {
			return hlFlash.Render(m[len(FlashMark):])
		})
	}
	if all || active[HLTimestamp] {
		s = reTS.ReplaceAllStringFunc(s, func(m string) string {
			return hlDim.Render(m)
		})
	}
	if all || active[HLIP] {
		s = reIPv4InText.ReplaceAllStringFunc(s, func(m string) string {
			return HighlightIPPort(m)
		})
	}
	if all || active[HLPath] {
		s = rePath.ReplaceAllStringFunc(s, func(m string) string {
			return HighlightPath(m)
		})
	}
	if all || active[HLCap] {
		s = reCap.ReplaceAllStringFunc(s, func(m string) string {
			return HighlightCap(m)
		})
	}
	if all || active[HLSignal] {
		s = reSigName.ReplaceAllStringFunc(s, func(m string) string {
			parts := reSigName.FindStringSubmatch(m)
			if parts == nil { return m }
			return HighlightSignal(sigNumFromName(parts[1]))
		})
	}
	return s
}

// HLKind selects which pattern groups ApplyTableHighlights applies.
type HLKind int

const (
	HLIP        HLKind = iota
	HLTimestamp HLKind = iota
	HLPath      HLKind = iota
	HLCap       HLKind = iota
	HLSignal    HLKind = iota
	HLFlash     HLKind = iota
	HLPin       HLKind = iota
)

var sigByName = map[string]string{
	"HUP": "1", "INT": "2", "QUIT": "3", "ILL": "4", "TRAP": "5",
	"ABRT": "6", "BUS": "7", "FPE": "8", "KILL": "9", "USR1": "10",
	"SEGV": "11", "USR2": "12", "PIPE": "13", "ALRM": "14", "TERM": "15",
	"STKFLT": "16", "CHLD": "17", "CONT": "18", "STOP": "19", "TSTP": "20",
	"TTIN": "21", "TTOU": "22", "URG": "23", "XCPU": "24", "XFSZ": "25",
	"VTALRM": "26", "PROF": "27", "WINCH": "28", "IO": "29", "PWR": "30",
	"SYS": "31",
}

func sigNumFromName(name string) string {
	if n, ok := sigByName[name]; ok { return n }
	return "0"
}

// ── Palette (Dracula) ──────────────────────────────────────────────────

var (
	hlCyan    = lipgloss.NewStyle().Foreground(lipgloss.Color("#8be9fd"))
	hlPurple  = lipgloss.NewStyle().Foreground(lipgloss.Color("#bd93f9"))
	hlGreen   = lipgloss.NewStyle().Foreground(lipgloss.Color("#50fa7b"))
	hlYellow  = lipgloss.NewStyle().Foreground(lipgloss.Color("#f1fa8c"))
	hlOrange  = lipgloss.NewStyle().Foreground(lipgloss.Color("#ffb86c"))
	hlRed     = lipgloss.NewStyle().Foreground(lipgloss.Color("#ff5555")).Bold(true)
	hlFg      = lipgloss.NewStyle().Foreground(lipgloss.Color("#f8f8f2"))
	hlDim     = lipgloss.NewStyle().Foreground(lipgloss.Color("#6272a4"))
	hlPink    = lipgloss.NewStyle().Foreground(lipgloss.Color("#ff79c6"))
)

// ── IP addresses ──────────────────────────────────────────────────────

var reIPv4 = regexp.MustCompile(`^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$`)

// HighlightIP colors an IPv4 address: private ranges dimmer, routable brighter.
func HighlightIP(ip string) string {
	if ip == "" || ip == "0.0.0.0" || ip == "::" || ip == "::1" {
		return hlDim.Render(ip)
	}
	if !reIPv4.MatchString(ip) {
		// IPv6 — color whole address
		return hlCyan.Render(ip)
	}
	parts := strings.SplitN(ip, ".", 4)
	if len(parts) != 4 {
		return ip
	}
	dot := hlDim.Render(".")
	return hlCyan.Render(parts[0]) + dot +
		hlCyan.Render(parts[1]) + dot +
		hlCyan.Render(parts[2]) + dot +
		hlPurple.Render(parts[3])
}

// HighlightIPPort colors "ip:port" pairs — IP in cyan, port in purple.
func HighlightIPPort(s string) string {
	if s == "" {
		return s
	}
	// IPv6 form: [::1]:port
	if strings.HasPrefix(s, "[") {
		end := strings.LastIndex(s, "]")
		if end > 0 && end+1 < len(s) && s[end+1] == ':' {
			ip := s[1:end]
			port := s[end+2:]
			return hlDim.Render("[") + hlCyan.Render(ip) + hlDim.Render("]:") + hlPurple.Render(port)
		}
		return hlCyan.Render(s)
	}
	// IPv4 form: ip:port
	last := strings.LastIndex(s, ":")
	if last > 0 {
		return HighlightIP(s[:last]) + hlDim.Render(":") + hlPurple.Render(s[last+1:])
	}
	return HighlightIP(s)
}

// ── File paths ────────────────────────────────────────────────────────

// HighlightPath splits a Unix path into directory (dim), filename (fg), extension (yellow).
func HighlightPath(s string) string {
	if s == "" {
		return s
	}
	// Truncated paths (leading "…") — highlight what's there.
	prefix := ""
	if strings.HasPrefix(s, "…") {
		prefix = hlDim.Render("…")
		s = s[len("…"):]
	}

	dir := filepath.Dir(s)
	base := filepath.Base(s)

	// Highlight the directory portion dimly.
	dirPart := ""
	if dir != "." && dir != "/" {
		dirPart = hlDim.Render(dir + "/")
	} else if dir == "/" {
		dirPart = hlDim.Render("/")
		base = s[1:] // strip leading slash already included in dir
	}

	// Highlight base: extension in yellow, rest in foreground.
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	basePart := hlFg.Render(stem)
	if ext != "" {
		basePart += hlYellow.Render(ext)
	}

	return prefix + dirPart + basePart
}

// ── Process names ─────────────────────────────────────────────────────

// HighlightComm styles a process name.
//   - Kernel threads (wrapped in square brackets like [kworker/0:0]) → dim
//   - Short system daemons (single word, no path) → cyan
//   - Everything else → fg
func HighlightComm(comm string) string {
	if comm == "" {
		return comm
	}
	if strings.HasPrefix(comm, "[") && strings.HasSuffix(comm, "]") {
		return hlDim.Render(comm)
	}
	return hlCyan.Render(comm)
}

// ── Latency / duration ────────────────────────────────────────────────

// HighlightLatencyUs returns a human-readable colored latency string from μs.
//   < 1 ms   → green  (fast)
//   1–10 ms  → yellow (noticeable)
//   10–100ms → orange (slow)
//   > 100 ms → red    (very slow)
func HighlightLatencyUs(us uint64) string {
	switch {
	case us < 1_000:
		return hlGreen.Render(fmt.Sprintf("%dμs", us))
	case us < 10_000:
		return hlYellow.Render(fmt.Sprintf("%.2fms", float64(us)/1000))
	case us < 100_000:
		return hlOrange.Render(fmt.Sprintf("%.1fms", float64(us)/1000))
	default:
		return hlRed.Render(fmt.Sprintf("%.0fms", float64(us)/1000))
	}
}

// HighlightLatencyMs colors a pre-formatted ms string by magnitude.
func HighlightLatencyMs(ms float64) string {
	switch {
	case ms < 1:
		return hlGreen.Render(fmt.Sprintf("%.3fms", ms))
	case ms < 10:
		return hlYellow.Render(fmt.Sprintf("%.2fms", ms))
	case ms < 100:
		return hlOrange.Render(fmt.Sprintf("%.1fms", ms))
	default:
		return hlRed.Render(fmt.Sprintf("%.0fms", ms))
	}
}

// ── Byte sizes ────────────────────────────────────────────────────────

// HighlightBytes returns a colored human-readable byte count.
func HighlightBytes(b uint64) string {
	switch {
	case b >= 1<<20:
		return hlPurple.Render(fmt.Sprintf("%.1fMB", float64(b)/(1<<20)))
	case b >= 1<<10:
		return hlCyan.Render(fmt.Sprintf("%.1fKB", float64(b)/(1<<10)))
	default:
		return hlFg.Render(fmt.Sprintf("%dB", b))
	}
}

// ── Capability names ──────────────────────────────────────────────────

// HighlightCap colors a Linux capability name by category.
func HighlightCap(cap string) string {
	switch {
	case strings.HasPrefix(cap, "CAP_NET_"):
		return hlCyan.Render(cap)
	case strings.HasPrefix(cap, "CAP_SYS_"):
		return hlOrange.Render(cap)
	case strings.HasPrefix(cap, "CAP_DAC_"), strings.HasPrefix(cap, "CAP_FOWNER"),
		strings.HasPrefix(cap, "CAP_SETUID"), strings.HasPrefix(cap, "CAP_SETGID"):
		return hlRed.Render(cap)
	case strings.HasPrefix(cap, "CAP_AUDIT_"):
		return hlYellow.Render(cap)
	case cap == "CAP_BPF":
		return hlPink.Render(cap)
	default:
		return hlFg.Render(cap)
	}
}

// ── Timestamps ────────────────────────────────────────────────────────

// HighlightTime dims a "HH:MM:SS" timestamp to keep focus on data.
func HighlightTime(t string) string {
	return hlDim.Render(t)
}

// FlashMark is the single-column glyph prepended to a row's TIME cell when
// the event arrived within the last second. Post-processing with HLFlash
// catches it and renders the timestamp in yellow bold.
const FlashMark = "▏"

// PinMark is the single-column glyph prepended to a row's TIME cell when
// the row's PID is bookmarked. HLPin renders it as a styled ★.
const PinMark = "❯"

// FlashTime returns "▏HH:MM:SS" if the event arrived recently, otherwise
// the plain timestamp. Hands the styling decision off to ApplyTableHighlights
// (HLFlash) so the bubbles/table column-width math stays deterministic.
func FlashTime(ts string, age time.Duration) string {
	if age >= 0 && age < time.Second {
		return FlashMark + ts
	}
	return ts
}

// PinTime prepends PinMark to ts if pinned. ApplyTableHighlights (HLPin)
// catches the marker and styles the timestamp orange/bold with a ★.
// Pin takes precedence visually over flash; if both apply, call PinTime
// on the result of FlashTime (the flash regex won't match a pinned cell
// because the leading glyph differs).
func PinTime(ts string, pinned bool) string {
	if pinned {
		return PinMark + ts
	}
	return ts
}

// ── Numbers ───────────────────────────────────────────────────────────

// HighlightNumber colors a plain numeric string in orange (tailspin convention).
func HighlightNumber(s string) string {
	if _, err := strconv.ParseFloat(s, 64); err != nil {
		return s
	}
	return hlOrange.Render(s)
}

// HighlightPID colors a PID — kernel threads (PID 0–9) dimmer.
func HighlightPID(pid string) string {
	n, err := strconv.Atoi(pid)
	if err != nil {
		return pid
	}
	if n <= 9 {
		return hlDim.Render(pid)
	}
	return hlPurple.Render(pid)
}

// ── UID ───────────────────────────────────────────────────────────────

// HighlightUID colors UID 0 (root) in red, others in fg.
func HighlightUID(uid string) string {
	if uid == "0" {
		return hlRed.Render(uid)
	}
	return hlFg.Render(uid)
}

// ── Signal names ──────────────────────────────────────────────────────

var sigNames = map[int]string{
	1: "HUP", 2: "INT", 3: "QUIT", 4: "ILL", 5: "TRAP",
	6: "ABRT", 7: "BUS", 8: "FPE", 9: "KILL", 10: "USR1",
	11: "SEGV", 12: "USR2", 13: "PIPE", 14: "ALRM", 15: "TERM",
	16: "STKFLT", 17: "CHLD", 18: "CONT", 19: "STOP", 20: "TSTP",
	21: "TTIN", 22: "TTOU", 23: "URG", 24: "XCPU", 25: "XFSZ",
	26: "VTALRM", 27: "PROF", 28: "WINCH", 29: "IO", 30: "PWR",
	31: "SYS", 34: "RT1", 64: "RT30",
}

// HighlightSignal converts a signal number string to a colored "SIG<NAME>" label.
func HighlightSignal(s string) string {
	n, err := strconv.Atoi(s)
	if err != nil {
		return s
	}
	if name, ok := sigNames[n]; ok {
		switch n {
		case 9, 11: // KILL, SEGV — serious
			return hlRed.Render("SIG" + name)
		case 15, 1, 2, 3: // TERM, HUP, INT, QUIT — normal termination
			return hlOrange.Render("SIG" + name)
		case 17, 18, 19, 20: // CHLD, CONT, STOP, TSTP — job control
			return hlDim.Render("SIG" + name)
		default:
			return hlYellow.Render("SIG" + name)
		}
	}
	return hlFg.Render(fmt.Sprintf("SIG(%s)", s))
}
