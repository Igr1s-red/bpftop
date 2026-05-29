package tui

import (
	"encoding/csv"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/cilium/ebpf/rlimit"

	"github.com/bpftop/bpftop/config"
	"github.com/bpftop/bpftop/modules"
	"github.com/bpftop/bpftop/modules/util"
	bpfmod    "github.com/bpftop/bpftop/modules/bpfstats"
	cpumod   "github.com/bpftop/bpftop/modules/cpu"
	diskmod  "github.com/bpftop/bpftop/modules/disk"
	execmod  "github.com/bpftop/bpftop/modules/exec"
	filesmod "github.com/bpftop/bpftop/modules/files"
	memmod   "github.com/bpftop/bpftop/modules/memory"
	netmod   "github.com/bpftop/bpftop/modules/network"
	pluginmod "github.com/bpftop/bpftop/modules/plugin"
	secmod   "github.com/bpftop/bpftop/modules/security"
)

type App struct {
	mods      []modules.Module
	active    int
	width     int
	height    int
	statusBar StatusBar
	paused    bool

	// Filter bar — uses textinput for proper cursor/edit handling.
	// filterGlobal=true means the filter persists across module switches
	// (entered via Ctrl+F). filterGlobal=false is a per-module filter (`/`).
	filterActive bool
	filterGlobal bool
	filterInput  textinput.Model
	globalFilter string

	// Help overlay — viewport makes it scrollable.
	showHelp     bool
	helpViewport viewport.Model
	helpReady    bool

	// Detail panel — viewport for scrollable row detail.
	showDetail      bool
	detailViewport  viewport.Model
	detailReady     bool

	// Process explorer — `/proc/<pid>` dump overlay (X key).
	showProcExp     bool
	procExpViewport viewport.Model
	procExpReady    bool

	// PID-pivot overlay: shown by pressing `g` on a row with a PID column.
	// Listing destination modules to jump to with the PID pre-applied as filter.
	showPivot bool
	pivotPID  string

	// PID-slice overlay (S key): cycles the local filter through the top
	// contributors to the active view so each press shows a single slice.
	showPidSlice bool
	pidSlice     *pidSliceState

	// Transient status message (e.g. CSV export confirmation).
	statusMsg     string
	statusMsgTime time.Time

	// Alert rules loaded from config; evaluated on each tick.
	alertRules []config.AlertRule
}

func newFilterInput() textinput.Model {
	ti := textinput.New()
	ti.Placeholder = "type to filter…"
	ti.PromptStyle = lipgloss.NewStyle().Foreground(colorCyan).Bold(true)
	ti.TextStyle = lipgloss.NewStyle().Foreground(colorFg)
	ti.Cursor.Style = lipgloss.NewStyle().Foreground(colorPurple)
	ti.CharLimit = 120
	ti.Width = 60
	return ti
}

// NewApp returns an App with built-in defaults (kept for backward compatibility).
func NewApp() App {
	return NewAppWithConfig(config.Defaults())
}

// NewAppWithConfig honours startup_module / startup_subtab / paused_on_start
// from the loaded configuration.
func NewAppWithConfig(cfg config.Config) App {
	mods := []modules.Module{
		execmod.New(),
		netmod.New(),
		filesmod.New(),
		diskmod.New(),
		cpumod.New(),
		memmod.New(),
		secmod.New(),
		bpfmod.New(),
	}
	// Append any user-configured plugin tabs. These are extra modules
	// driven by external JSONL-emitting commands — see config/config.go.
	for _, p := range cfg.Plugins {
		mods = append(mods, pluginmod.New(pluginmod.Spec{
			Name: p.Name, Command: p.Command, Cols: p.Cols,
		}))
	}
	// Honour startup_module.
	active := 0
	for i, m := range mods {
		if m.Name() == cfg.StartupModule {
			active = i
			break
		}
	}
	// Honour startup_subtab on the selected module.
	if cfg.StartupSubtab != "" {
		for i, st := range mods[active].SubTabs() {
			if st.Label == cfg.StartupSubtab {
				_ = mods[active].SelectSubTab(i)
				break
			}
		}
	}
	return App{
		mods:        mods,
		active:      active,
		statusBar:   NewStatusBar(),
		filterInput: newFilterInput(),
		paused:      cfg.PausedOnStart,
		alertRules:  cfg.Alerts,
	}
}

func tick() tea.Cmd {
	return tea.Tick(100*time.Millisecond, func(time.Time) tea.Msg {
		return modules.TickMsg{}
	})
}

func (a App) Init() tea.Cmd {
	_ = rlimit.RemoveMemlock()
	_ = a.mods[a.active].Attach()
	return tick()
}

func (a App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		a.width = msg.Width
		a.height = msg.Height
		a.mods[a.active], _ = a.mods[a.active].Update(msg)
		// Resize help/detail viewports.
		vpW, vpH := a.overlayDims()
		if a.helpReady {
			a.helpViewport.Width = vpW
			a.helpViewport.Height = vpH
		}
		if a.detailReady {
			a.detailViewport.Width = vpW
			a.detailViewport.Height = vpH
		}
		return a, nil

	case tea.MouseMsg:
		// Wheel scroll: forward as up/down key to the active module's table.
		// Press on the top tab row cycles tabs (left=forward, right=back);
		// press on the subtab row cycles subtabs similarly.
		switch msg.Button {
		case tea.MouseButtonWheelUp:
			a.mods[a.active], _ = a.mods[a.active].Update(tea.KeyMsg{Type: tea.KeyUp})
			return a, nil
		case tea.MouseButtonWheelDown:
			a.mods[a.active], _ = a.mods[a.active].Update(tea.KeyMsg{Type: tea.KeyDown})
			return a, nil
		case tea.MouseButtonLeft:
			if msg.Action != tea.MouseActionPress {
				return a, nil
			}
			switch msg.Y {
			case 0:
				if idx := a.hitTab(msg.X); idx >= 0 {
					a.switchModule(idx)
				}
				return a, nil
			case 2:
				if idx := a.hitSubTab(msg.X); idx >= 0 {
					_ = a.mods[a.active].SelectSubTab(idx)
				}
				return a, nil
			}
		}
		return a, nil

	case tea.KeyMsg:
		// Help overlay captures all keys (viewport scroll + dismiss).
		if a.showHelp {
			switch msg.String() {
			case "q", "esc", "?":
				a.showHelp = false
			default:
				var cmd tea.Cmd
				a.helpViewport, cmd = a.helpViewport.Update(msg)
				cmds = append(cmds, cmd)
			}
			return a, tea.Batch(cmds...)
		}

		// PID-pivot overlay: 1/2/3 select destination, anything else cancels.
		if a.showPivot {
			switch msg.String() {
			case "1":
				a.openPivotTarget("files", a.pivotPID)
			case "2":
				a.openPivotTarget("network", a.pivotPID)
			case "3":
				a.openPivotTarget("security", a.pivotPID)
			case "4":
				a.openPivotTarget("exec", a.pivotPID)
			}
			a.showPivot = false
			return a, nil
		}

		// PID-slice overlay (S): arrow keys cycle the local filter through
		// the top contributors so each press shows exactly one slice.
		if a.showPidSlice {
			switch msg.String() {
			case "q", "esc", "S":
				// Restore the filter that was active before we opened.
				a.mods[a.active].SetFilter(a.pidSlice.prevFilter)
				a.showPidSlice = false
				a.pidSlice = nil
				return a, nil
			case "down", "j", "tab":
				a.pidSlice.next()
				a.mods[a.active].SetFilter(a.pidSlice.current())
				a.procExpViewport.SetContent(a.pidSlice.render())
				return a, nil
			case "up", "k", "shift+tab":
				a.pidSlice.prev()
				a.mods[a.active].SetFilter(a.pidSlice.current())
				a.procExpViewport.SetContent(a.pidSlice.render())
				return a, nil
			default:
				var cmd tea.Cmd
				a.procExpViewport, cmd = a.procExpViewport.Update(msg)
				cmds = append(cmds, cmd)
				return a, tea.Batch(cmds...)
			}
		}

		// Process-explorer overlay (X). Also reused for L (lineage) and T (top-N).
		if a.showProcExp {
			switch msg.String() {
			case "q", "esc", "X", "x", "L", "T", "O":
				a.showProcExp = false
			default:
				var cmd tea.Cmd
				a.procExpViewport, cmd = a.procExpViewport.Update(msg)
				cmds = append(cmds, cmd)
			}
			return a, tea.Batch(cmds...)
		}

		// Detail overlay.
		if a.showDetail {
			switch msg.String() {
			case "q", "esc", "enter":
				a.showDetail = false
			default:
				var cmd tea.Cmd
				a.detailViewport, cmd = a.detailViewport.Update(msg)
				cmds = append(cmds, cmd)
			}
			return a, tea.Batch(cmds...)
		}

		// Filter-bar input mode: route to textinput, intercept commit/cancel.
		// Global vs local scope is determined by which key opened the bar.
		if a.filterActive {
			switch msg.String() {
			case "enter", "esc":
				a.filterActive = false
				a.filterInput.Blur()
				if msg.String() == "esc" {
					a.filterInput.SetValue("")
					if a.filterGlobal {
						a.globalFilter = ""
						for _, m := range a.mods {
							m.SetFilter("")
						}
					} else {
						a.mods[a.active].SetFilter("")
					}
				}
				return a, nil
			default:
				var cmd tea.Cmd
				a.filterInput, cmd = a.filterInput.Update(msg)
				v := a.filterInput.Value()
				if a.filterGlobal {
					a.globalFilter = v
					for _, m := range a.mods {
						m.SetFilter(v)
					}
				} else {
					a.mods[a.active].SetFilter(v)
				}
				return a, cmd
			}
		}

		switch msg.String() {
		case "q", "ctrl+c":
			_ = a.mods[a.active].Detach()
			return a, tea.Quit

		case "?":
			a.showHelp = !a.showHelp
			if a.showHelp {
				vpW, vpH := a.overlayDims()
				a.helpViewport = viewport.New(vpW, vpH)
				a.helpViewport.SetContent(buildHelpContent())
				a.helpReady = true
			}
			return a, nil

		case "enter":
			if sd, ok := a.mods[a.active].(interface{ SelectedDetail() string }); ok {
				if d := sd.SelectedDetail(); d != "" {
					// Append container/cgroup info if the selected row has a PID.
					if pid := a.mods[a.active].SelectedPID(); pid != "" && pid != "0" {
						if cid := util.ContainerForPID(pid); cid != "" {
							d = d + "\n\nCONTAINER: " + cid
						}
					}
					vpW, vpH := a.overlayDims()
					a.detailViewport = viewport.New(vpW, vpH)
					a.detailViewport.SetContent(d)
					a.detailReady = true
					a.showDetail = true
					return a, nil
				}
			}

		case "g":
			// Cross-tool PID pivot: open a small menu listing destination
			// modules with the row's PID auto-applied as a filter.
			pid := a.mods[a.active].SelectedPID()
			if pid != "" && pid != "0" {
				a.pivotPID = pid
				a.showPivot = true
			}
			return a, nil

		case "b":
			// Bookmark/unbookmark the PID under the cursor. Pinned rows
			// render with an orange ★ on their timestamp.
			if pid := a.mods[a.active].SelectedPID(); pid != "" && pid != "0" {
				a.mods[a.active].PinPID(pid)
				a.statusMsg = fmt.Sprintf("toggled bookmark for PID %s", pid)
				a.statusMsgTime = time.Now()
			}
			return a, nil

		case "X", "x":
			// Process explorer: open a `/proc/<pid>` summary overlay for the
			// PID under the cursor. Reads status/cmdline/links/cgroup/fd/children.
			pid := a.mods[a.active].SelectedPID()
			if pid == "" || pid == "0" {
				a.statusMsg = "no PID under cursor"
				a.statusMsgTime = time.Now()
				return a, nil
			}
			content := buildProcExplorer(pid)
			vpW, vpH := a.overlayDims()
			a.procExpViewport = viewport.New(vpW, vpH)
			a.procExpViewport.SetContent(content)
			a.procExpReady = true
			a.showProcExp = true
			return a, nil

		case "L":
			// Lineage tree: ancestor chain + descendant tree for selected PID.
			// Renders into the same overlay slot as process explorer (X key)
			// since both are PID-scoped /proc dumps.
			pid := a.mods[a.active].SelectedPID()
			if pid == "" || pid == "0" {
				a.statusMsg = "no PID under cursor"
				a.statusMsgTime = time.Now()
				return a, nil
			}
			content := buildLineageTree(pid)
			vpW, vpH := a.overlayDims()
			a.procExpViewport = viewport.New(vpW, vpH)
			a.procExpViewport.SetContent(content)
			a.procExpReady = true
			a.showProcExp = true
			return a, nil

		case "/":
			a.filterActive = true
			a.filterGlobal = false
			// Seed the input with the current local filter, if any.
			a.filterInput.SetValue(a.mods[a.active].Filter())
			return a, a.filterInput.Focus()

		case "ctrl+f":
			a.filterActive = true
			a.filterGlobal = true
			a.filterInput.SetValue(a.globalFilter)
			return a, a.filterInput.Focus()

		case "esc":
			if a.filterInput.Value() != "" {
				a.filterInput.SetValue("")
				a.mods[a.active].SetFilter("")
			}
			if a.globalFilter != "" {
				a.globalFilter = ""
				for _, m := range a.mods {
					m.SetFilter("")
				}
			}
			return a, nil

		case "c":
			if r, ok := a.mods[a.active].(modules.Resettable); ok {
				r.ResetHistograms()
			}
			return a, nil

		case "d":
			// Diff mode: snapshot current histograms as baseline; subsequent
			// renders show (current − baseline). Press again to disable.
			on := util.ToggleDiff()
			state := "off"
			if on { state = "on (snapshot baselined)" }
			a.statusMsg = "diff mode " + state
			a.statusMsgTime = time.Now()
			return a, nil

		case "H":
			// Heatmap mode: compact one-line color strip in place of bar
			// histograms. Applies to every module that renders histograms.
			on := util.ToggleHeatmap()
			state := "bar"
			if on { state = "heatmap" }
			a.statusMsg = "histogram mode: " + state
			a.statusMsgTime = time.Now()
			return a, nil

		case "T":
			// Top-N aggregation: overlay sorted counts grouped by COMM/PID.
			content := buildTopN(a.mods[a.active], 25)
			vpW, vpH := a.overlayDims()
			a.procExpViewport = viewport.New(vpW, vpH)
			a.procExpViewport.SetContent(content)
			a.procExpReady = true
			a.showProcExp = true
			return a, nil

		case "O":
			// Cross-module overview: one-page dashboard of every module's
			// active subtab — rate, sparkline, captured count.
			content := buildOverview(a.mods, a.active)
			vpW, vpH := a.overlayDims()
			a.procExpViewport = viewport.New(vpW, vpH)
			a.procExpViewport.SetContent(content)
			a.procExpReady = true
			a.showProcExp = true
			return a, nil

		case "P":
			// Snapshot the active module's current view to an SVG. Loses
			// per-cell color, keeps the layout — useful for sharing or
			// archiving a histogram / dashboard moment.
			path := fmt.Sprintf("bpftop-view-%s.svg", time.Now().Format("20060102-150405"))
			text := a.mods[a.active].View(a.width-2, a.height-8)
			n, err := util.ViewSVG(text, path)
			if err != nil {
				a.statusMsg = "svg: " + err.Error()
			} else {
				a.statusMsg = fmt.Sprintf("wrote %s (%d lines)", path, n)
			}
			a.statusMsgTime = time.Now()
			return a, nil

		case "F":
			// Process-tree flamegraph: sample /proc twice over a short
			// window, write an SVG to ./bpftop-flame-<ts>.svg.
			path := fmt.Sprintf("bpftop-flame-%s.svg", time.Now().Format("20060102-150405"))
			n, err := util.FlamegraphSVG(path, 250*time.Millisecond)
			if err != nil {
				a.statusMsg = "flamegraph: " + err.Error()
			} else {
				a.statusMsg = fmt.Sprintf("wrote %s (%d procs)", path, n)
			}
			a.statusMsgTime = time.Now()
			return a, nil

		case "S":
			// PID slice: cycle the local filter through top contributors.
			// Honest substitute for true per-PID histograms — works with
			// any module's ExportRows without BPF map redesign.
			st := buildPidSliceState(a.mods[a.active], 50)
			if st == nil {
				a.statusMsg = "no rows to slice"
				a.statusMsgTime = time.Now()
				return a, nil
			}
			a.pidSlice = st
			a.mods[a.active].SetFilter(st.current())
			vpW, vpH := a.overlayDims()
			a.procExpViewport = viewport.New(vpW, vpH)
			a.procExpViewport.SetContent(st.render())
			a.procExpReady = true
			a.showPidSlice = true
			return a, nil

		case "t":
			// Time-window mode: histograms auto-reset every ~10s so the view
			// reflects recent activity instead of forever-accumulating totals.
			if tw, ok := a.mods[a.active].(modules.TimeWindower); ok {
				tw.ToggleTimeWindow()
				state := "off"
				if tw.TimeWindowMode() { state = "on" }
				a.statusMsg = fmt.Sprintf("time-window %s", state)
				a.statusMsgTime = time.Now()
			} else {
				a.statusMsg = "no histograms in this view"
				a.statusMsgTime = time.Now()
			}
			return a, nil

		case "w":
			if s := a.exportCSV(); s != "" {
				a.statusMsg = s
				a.statusMsgTime = time.Now()
			}
			return a, nil

		case "r":
			_ = a.mods[a.active].Detach()
			_ = a.mods[a.active].Attach()
			return a, nil

		case "tab", "l":
			a.switchModule((a.active + 1) % len(a.mods))
			return a, nil

		case "shift+tab", "h":
			a.switchModule((a.active - 1 + len(a.mods)) % len(a.mods))
			return a, nil

		case "]":
			a.clearFilter()
			mod := a.mods[a.active]
			_ = mod.SelectSubTab((mod.ActiveSubTab() + 1) % len(mod.SubTabs()))
			return a, nil

		case "[":
			a.clearFilter()
			mod := a.mods[a.active]
			n := len(mod.SubTabs())
			_ = mod.SelectSubTab((mod.ActiveSubTab() - 1 + n) % n)
			return a, nil

		case "p":
			a.paused = !a.paused
			return a, nil
		}

	case modules.TickMsg:
		a.statusBar.Update(msg)
		if !a.paused {
			cmds = append(cmds, tick())
		}
		// Time-window auto-reset: when the cycle expires on a module that
		// supports it, drop accumulated histograms so the view refreshes.
		if tw, ok := a.mods[a.active].(modules.TimeWindower); ok && tw.TimeWindowExpired() {
			if r, ok := a.mods[a.active].(modules.Resettable); ok {
				r.ResetHistograms()
			}
		}
		var cmd tea.Cmd
		a.mods[a.active], cmd = a.mods[a.active].Update(msg)
		cmds = append(cmds, cmd)
		// Alert evaluation: only when no other transient status is active.
		if a.statusMsg == "" && len(a.alertRules) > 0 {
			if alert := evalAlerts(a.alertRules, a.mods); alert != "" {
				a.statusMsg = alert
				a.statusMsgTime = time.Now()
			}
		}
		if !a.statusMsgTime.IsZero() && time.Since(a.statusMsgTime) > 3*time.Second {
			a.statusMsg = ""
			a.statusMsgTime = time.Time{}
		}
		return a, tea.Batch(cmds...)
	}

	var cmd tea.Cmd
	a.mods[a.active], cmd = a.mods[a.active].Update(msg)
	cmds = append(cmds, cmd)
	return a, tea.Batch(cmds...)
}

// switchModule cleans up the current module and activates the next one,
// forwarding the current window size so the new module's tables resize correctly.
// openPivotTarget switches to the named module and applies the PID as a filter.
func (a *App) openPivotTarget(modName, pid string) {
	for i, m := range a.mods {
		if m.Name() == modName {
			a.switchModule(i)
			a.mods[i].SetFilter(pid)
			// Re-render the filter bar showing the pivot-applied value.
			a.filterInput.SetValue(pid)
			return
		}
	}
}

func (a *App) switchModule(idx int) {
	a.clearLocalFilter()
	_ = a.mods[a.active].Detach()
	a.active = idx
	_ = a.mods[a.active].Attach()
	// Re-apply the global filter to the newly-active module.
	if a.globalFilter != "" {
		a.mods[a.active].SetFilter(a.globalFilter)
	}
	// Forward current window size so tables/column widths are correct immediately.
	if a.width > 0 {
		a.mods[a.active], _ = a.mods[a.active].Update(tea.WindowSizeMsg{
			Width:  a.width,
			Height: a.height,
		})
	}
}

// clearLocalFilter clears any per-module filter but leaves a global filter intact.
func (a *App) clearLocalFilter() {
	if !a.filterGlobal {
		a.filterInput.SetValue("")
	}
	if a.globalFilter == "" {
		a.mods[a.active].SetFilter("")
	}
	a.filterActive = false
}

// clearFilter is kept for callers that want everything cleared (e.g. subtab cycle).
func (a *App) clearFilter() {
	a.filterInput.SetValue("")
	if a.globalFilter != "" {
		// Reapply the global filter even when local was just cleared.
		a.mods[a.active].SetFilter(a.globalFilter)
	} else {
		a.mods[a.active].SetFilter("")
	}
	a.filterActive = false
}

// overlayDims returns the inner width/height for help and detail viewports.
func (a App) overlayDims() (w, h int) {
	w = a.width - 8
	if w > 80 { w = 80 }
	if w < 40 { w = 40 }
	h = a.height - 6
	if h < 10 { h = 10 }
	return
}

// ── View ──────────────────────────────────────────────────────────────

func (a App) View() string {
	if a.width == 0 {
		return "initialising…"
	}

	topBar   := a.renderTabBar()
	subBar   := a.renderSubBar()
	filterBar := a.renderFilterBar()
	bottom   := a.renderBottomBar()

	topH    := lipgloss.Height(topBar)
	subH    := lipgloss.Height(subBar)
	filterH := lipgloss.Height(filterBar)
	bottomH := lipgloss.Height(bottom)
	contentH := max(3, a.height-topH-subH-filterH-bottomH)

	// Main panel uses the full terminal width; system stats live in the footer.
	iw := a.width - 2
	ih := contentH - 2
	if iw < 1 { iw = 1 }
	if ih < 1 { ih = 1 }
	mainContent := a.mods[a.active].View(iw, ih)
	body := stylePanelMain.Width(iw).Height(ih).Render(mainContent)

	base := lipgloss.JoinVertical(lipgloss.Left, topBar, subBar, filterBar, body, bottom)

	if a.showHelp && a.helpReady {
		return a.renderOverlay(base, a.renderHelpPanel())
	}
	if a.showDetail && a.detailReady {
		return a.renderOverlay(base, a.renderDetailPanel())
	}
	if a.showPivot {
		return a.renderOverlay(base, a.renderPivotPanel())
	}
	if a.showProcExp && a.procExpReady {
		return a.renderOverlay(base, a.renderProcExpPanel())
	}
	if a.showPidSlice && a.procExpReady {
		return a.renderOverlay(base, a.renderPidSlicePanel())
	}
	return base
}

func (a App) renderPidSlicePanel() string {
	title  := lipgloss.NewStyle().Foreground(colorPurple).Bold(true).Padding(0, 1).Render(" PID Slice (esc to close) ")
	border := lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colorBorder)
	return border.Render(lipgloss.JoinVertical(lipgloss.Left, title, a.procExpViewport.View()))
}

func (a App) renderProcExpPanel() string {
	title := lipgloss.NewStyle().Foreground(colorPurple).Bold(true).Padding(0, 1).Render(" Process Explorer (esc to close) ")
	border := lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colorBorder)
	return border.Render(lipgloss.JoinVertical(lipgloss.Left, title, a.procExpViewport.View()))
}

func (a App) renderPivotPanel() string {
	title := lipgloss.NewStyle().Foreground(colorPurple).Bold(true).Padding(0, 1).
		Render(fmt.Sprintf(" Pivot on PID %s ", a.pivotPID))
	sep := lipgloss.NewStyle().Foreground(colorBorder).Render(strings.Repeat("─", 36))
	kd := func(k, d string) string {
		key := lipgloss.NewStyle().Foreground(colorCyan).Bold(true).Width(4).Render("[" + k + "]")
		return "  " + key + " " + d
	}
	lines := []string{
		title, sep, "",
		kd("1", "Files (opensnoop)"),
		kd("2", "Network (tcpconnect)"),
		kd("3", "Security (capable)"),
		kd("4", "Exec (execsnoop)"),
		"",
		lipgloss.NewStyle().Foreground(colorComment).Render("  any other key cancels"),
	}
	return styleOverlayBox.Width(40).Render(strings.Join(lines, "\n"))
}

// ── overlay rendering ─────────────────────────────────────────────────

func (a App) renderOverlay(base, overlay string) string {
	_ = base
	return lipgloss.Place(a.width, a.height, lipgloss.Center, lipgloss.Center, overlay)
}

var styleOverlayBox = lipgloss.NewStyle().
	BorderStyle(lipgloss.RoundedBorder()).
	BorderForeground(colorPurple).
	Padding(0, 1)

func (a App) renderHelpPanel() string {
	title := lipgloss.NewStyle().Foreground(colorPurple).Bold(true).Padding(0, 1).Render(" bpftop — Keybindings ")
	sep   := lipgloss.NewStyle().Foreground(colorBorder).Render(strings.Repeat("─", a.helpViewport.Width))
	scroll := lipgloss.NewStyle().Foreground(colorComment).Render(
		fmt.Sprintf("  %d%%  ↑↓/jk scroll  any key close", int(a.helpViewport.ScrollPercent()*100)))
	content := lipgloss.JoinVertical(lipgloss.Left,
		title, sep, a.helpViewport.View(), sep, scroll)
	return styleOverlayBox.Render(content)
}

func (a App) renderDetailPanel() string {
	title := lipgloss.NewStyle().Foreground(colorPurple).Bold(true).Padding(0, 1).Render(" Row Detail ")
	sep   := lipgloss.NewStyle().Foreground(colorBorder).Render(strings.Repeat("─", a.detailViewport.Width))
	scroll := lipgloss.NewStyle().Foreground(colorComment).Render(
		fmt.Sprintf("  %d%%  ↑↓/jk scroll  Esc close", int(a.detailViewport.ScrollPercent()*100)))
	content := lipgloss.JoinVertical(lipgloss.Left,
		title, sep, a.detailViewport.View(), sep, scroll)
	return styleOverlayBox.Render(content)
}

// buildHelpContent builds the full scrollable help text.
func buildHelpContent() string {
	kd := func(k, d string) string {
		key  := lipgloss.NewStyle().Foreground(colorCyan).Bold(true).Width(16).Render(k)
		desc := lipgloss.NewStyle().Foreground(colorFg).Render(d)
		return "  " + key + desc
	}
	lines := []string{
		"",
		kd("tab / h/l",   "Switch module tab"),
		kd("[ / ]",       "Cycle subtab / view"),
		kd("↑↓ / j/k",    "Scroll table rows"),
		kd("Enter",       "Detail panel for selected row"),
		kd("/",           "Open filter bar"),
		kd("Ctrl+F",      "Open global filter (applies to all modules)"),
		kd("Enter / Esc", "Commit / cancel filter"),
		kd("Esc",         "Clear active filter"),
		kd("g",            "Pivot PID under cursor to another module"),
		kd("b",            "Bookmark / unbookmark PID under cursor (★)"),
		kd("c",           "Reset histogram (accumulating views)"),
		kd("t",            "Toggle 10s time-window mode (auto-reset histograms)"),
		kd("d",            "Toggle diff mode (histogram delta from snapshot)"),
		kd("H",            "Toggle heatmap view (compact one-line histogram)"),
		kd("X",            "Process explorer overlay (/proc/<pid> dump)"),
		kd("L",            "Lineage tree overlay (ancestors + descendants)"),
		kd("T",            "Top-N overlay (sorted counts by COMM/PID)"),
		kd("O",            "Cross-module overview overlay"),
		kd("S",            "PID slice overlay (↑↓ cycle top contributors as filter)"),
		kd("F",            "Export process-tree flamegraph SVG"),
		kd("P",            "Export current view as SVG snapshot"),
		kd("w",           "Export current table to CSV"),
		kd("r",           "Retry failed BPF attach"),
		kd("p",           "Pause / resume data"),
		kd("?",           "Toggle this help"),
		kd("q / Ctrl+C",  "Quit"),
		"",
	}
	return strings.Join(lines, "\n")
}

// ── filter bar ────────────────────────────────────────────────────────

var styleFilterBar = lipgloss.NewStyle().
	Background(colorCurLine).
	Padding(0, 1)

func (a App) renderFilterBar() string {
	if !a.filterActive && a.filterInput.Value() == "" && a.globalFilter == "" {
		return ""
	}
	label := "filter"
	color := colorCyan
	if a.filterGlobal || (a.globalFilter != "" && !a.filterActive) {
		label = "filter [global]"
		color = colorOrange
	}
	prefix := lipgloss.NewStyle().Foreground(color).Bold(true).Render(label + " ")
	view := a.filterInput.View()
	if !a.filterActive && a.globalFilter != "" {
		view = a.globalFilter // show inactive state of global filter
	}
	bar := styleFilterBar.Width(a.width).Render(prefix + view)
	return bar
}

// ── tab / subtab bars ─────────────────────────────────────────────────

func (a App) renderTabBar() string {
	title := styleTitle.Render(" bpftop ")
	tabs  := []string{title}
	for i, m := range a.mods {
		label := m.TabLabel()
		if i == a.active {
			label = "*" + strings.TrimLeft(label, " ")
			tabs = append(tabs, styleTabActive.Render(label))
		} else {
			tabs = append(tabs, styleTabInactive.Render(label))
		}
	}
	row := lipgloss.JoinHorizontal(lipgloss.Top, tabs...)
	return styleTabRow.Width(a.width).Render(row)
}

// hitTab maps an x column on the tab row to a module index, or -1 if the
// click landed outside any tab (title or trailing whitespace). Width math
// mirrors renderTabBar so the two stay aligned.
func (a App) hitTab(x int) int {
	cursor := lipgloss.Width(styleTitle.Render(" bpftop "))
	for i, m := range a.mods {
		label := m.TabLabel()
		var rendered string
		if i == a.active {
			label = "*" + strings.TrimLeft(label, " ")
			rendered = styleTabActive.Render(label)
		} else {
			rendered = styleTabInactive.Render(label)
		}
		w := lipgloss.Width(rendered)
		if x >= cursor && x < cursor+w {
			return i
		}
		cursor += w
	}
	return -1
}

func (a App) renderSubBar() string {
	mod     := a.mods[a.active]
	subtabs := mod.SubTabs()
	if len(subtabs) <= 1 {
		return ""
	}
	active := mod.ActiveSubTab()
	var parts []string
	for i, st := range subtabs {
		label := st.Label
		if !st.Live {
			label += "~"
		}
		if st.Count >= 0 {
			label = fmt.Sprintf("%s(%d)", label, st.Count)
		}
		if i == active {
			parts = append(parts, styleSubTabActive.Render("*"+label+" "))
		} else {
			parts = append(parts, styleSubTabInactive.Render(" "+label+" "))
		}
	}

	hint := styleSubTabHint.Render("  [/] cycle")
	row  := lipgloss.JoinHorizontal(lipgloss.Top, parts...) + hint
	return styleSubRow.Width(a.width).Render(row)
}

// hitSubTab maps an x column on the subtab row to a subtab index, or -1
// if the click missed every subtab (e.g. the trailing hint area). Width
// math mirrors renderSubBar.
func (a App) hitSubTab(x int) int {
	mod     := a.mods[a.active]
	subtabs := mod.SubTabs()
	if len(subtabs) <= 1 {
		return -1
	}
	active := mod.ActiveSubTab()
	cursor := 0
	for i, st := range subtabs {
		label := st.Label
		if !st.Live {
			label += "~"
		}
		if st.Count >= 0 {
			label = fmt.Sprintf("%s(%d)", label, st.Count)
		}
		var rendered string
		if i == active {
			rendered = styleSubTabActive.Render("*" + label + " ")
		} else {
			rendered = styleSubTabInactive.Render(" " + label + " ")
		}
		w := lipgloss.Width(rendered)
		if x >= cursor && x < cursor+w {
			return i
		}
		cursor += w
	}
	return -1
}

func (a App) renderBottomBar() string {
	if a.statusMsg != "" {
		return styleBottomBar.Width(a.width).Render(
			lipgloss.NewStyle().Foreground(colorGreen).Bold(true).Render("  ✓ " + a.statusMsg))
	}

	// Keep keys terse — `?` opens the full help. Module-specific keys come first.
	var keyParts []string
	for _, kb := range a.mods[a.active].Keys() {
		keyParts = append(keyParts, fmt.Sprintf("[%s] %s", kb.Key, kb.Help))
	}
	keyParts = append(keyParts, "/ filter", "? help", "q quit")
	keys := strings.Join(keyParts, "  ")
	sep  := lipgloss.NewStyle().Foreground(colorBorder).Render("  │  ")

	prefix := ""
	if a.paused {
		prefix = stylePaused.Render("⏸ PAUSED") + "  "
	}

	// Group events + sparkline as a single visual unit — same color, no
	// separator between them, so the eye reads "rate + 30s history of that
	// rate." Both suppressed when idle (rate ≤ 0) to avoid chatter.
	mod := a.mods[a.active]
	rateGroup := ""
	if rate := mod.EventRate(); rate > 0 {
		gs := lipgloss.NewStyle().Foreground(colorGreen)
		rateGroup = gs.Render(fmt.Sprintf("events:%.0f/s", rate))
		if s := mod.Sparkline(); s != "" {
			rateGroup += " " + gs.Render(s)
		}
	}

	// Width-adaptive stats: reserve right side (sep + keys) and the rate
	// group, then add stat chunks from highest to lowest priority while
	// they still fit. Falls off gracefully on narrow terminals instead of
	// wrapping.
	rightW := lipgloss.Width(sep) + lipgloss.Width(keys)
	rateW  := lipgloss.Width(rateGroup)
	if rateGroup != "" {
		rateW += lipgloss.Width(sep)
	}
	budget := a.width - lipgloss.Width(prefix) - rightW - rateW

	var stats strings.Builder
	for i, p := range a.statusBar.StatsParts() {
		chunk := p
		if i > 0 {
			chunk = "  " + chunk
		}
		if lipgloss.Width(stats.String())+lipgloss.Width(chunk) > budget {
			break
		}
		stats.WriteString(chunk)
	}

	middle := ""
	if rateGroup != "" {
		middle = sep + rateGroup
	}

	return styleBottomBar.Width(a.width).Render(prefix + stats.String() + middle + sep + keys)
}

// ── CSV export ────────────────────────────────────────────────────────

func (a App) exportCSV() string {
	mod := a.mods[a.active]
	headers, rows := mod.ExportRows()
	if headers == nil || len(rows) == 0 {
		return "nothing to export"
	}
	fname := fmt.Sprintf("/tmp/bpftop-%s-%s.csv",
		mod.Name(), time.Now().Format("20060102-150405"))
	f, err := os.Create(fname)
	if err != nil {
		return "export error: " + err.Error()
	}
	defer f.Close()
	w := csv.NewWriter(f)
	_ = w.Write(headers)
	for _, r := range rows {
		_ = w.Write(r)
	}
	w.Flush()
	return "exported → " + fname
}
