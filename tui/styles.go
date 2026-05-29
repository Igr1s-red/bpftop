package tui

import "github.com/charmbracelet/lipgloss"

// Dracula palette — https://draculatheme.com/contribute
var (
	colorBg      = lipgloss.Color("#282a36") // Background
	colorCurLine = lipgloss.Color("#44475a") // Current Line
	colorFg      = lipgloss.Color("#f8f8f2") // Foreground
	colorComment = lipgloss.Color("#6272a4") // Comment
	colorCyan    = lipgloss.Color("#8be9fd") // Cyan
	colorGreen   = lipgloss.Color("#50fa7b") // Green
	colorOrange  = lipgloss.Color("#ffb86c") // Orange
	colorPink    = lipgloss.Color("#ff79c6") // Pink
	colorPurple  = lipgloss.Color("#bd93f9") // Purple
	colorRed     = lipgloss.Color("#ff5555") // Red
	colorYellow  = lipgloss.Color("#f1fa8c") // Yellow

	// Aliases used by TUI chrome
	colorBorder  = colorCurLine  // subtle border
	colorDim     = colorCurLine  // very dim element
	colorDimText = colorComment  // dim label text
	colorText    = colorFg
)

var (
	// "bpftop" brand pill — keeps solid background as visual anchor.
	styleTitle = lipgloss.NewStyle().
			Foreground(colorBg).
			Background(colorPurple).
			Bold(true).
			Padding(0, 1)

	// Active tab: no background fill — purple text, * prefix added in renderTabBar.
	// Left padding is 3 (vs 2 for inactive) to compensate for the 2 leading spaces
	// stripped from the label when the * is prepended, keeping total tab width identical.
	styleTabActive = lipgloss.NewStyle().
			Foreground(colorPurple).
			Bold(true).
			Padding(0, 2, 0, 3)

	styleTabInactive = lipgloss.NewStyle().
				Foreground(colorComment).
				Padding(0, 2)

	styleTabRow = lipgloss.NewStyle().
			BorderStyle(lipgloss.NormalBorder()).
			BorderBottom(true).
			BorderForeground(colorBorder)

	// Active subtab: no background fill — purple text, * prefix added in renderSubBar.
	styleSubTabActive = lipgloss.NewStyle().
				Foreground(colorPurple).
				Bold(true).
				Padding(0, 1)

	styleSubTabInactive = lipgloss.NewStyle().
				Foreground(colorComment).
				Padding(0, 1)

	styleSubTabHint = lipgloss.NewStyle().Foreground(colorCurLine)

	styleSubRow = lipgloss.NewStyle().
			BorderStyle(lipgloss.NormalBorder()).
			BorderBottom(true).
			BorderForeground(colorBorder)

	// Main content panel — purple border.
	stylePanelMain = lipgloss.NewStyle().
			BorderStyle(lipgloss.RoundedBorder()).
			BorderForeground(colorPurple)

	// Bottom bar: stats + key hints.
	styleBottomBar = lipgloss.NewStyle().
			Foreground(colorComment).
			BorderStyle(lipgloss.NormalBorder()).
			BorderTop(true).
			BorderForeground(colorBorder).
			Padding(0, 1)

	styleStatKey = lipgloss.NewStyle().Foreground(colorComment)
	styleStatVal = lipgloss.NewStyle().Foreground(colorGreen).Bold(true)
	stylePaused  = lipgloss.NewStyle().Foreground(colorOrange).Bold(true)

	styleError = lipgloss.NewStyle().
			Foreground(colorRed).
			Bold(true).
			Padding(1, 2)
)
