// Package plugin implements an external-command observability module.
//
// Plugins let users surface third-party BPF tools (or any line-oriented
// JSON producer) as native bpftop tabs without compiling a new module.
// The config schema is intentionally tiny — one TOML line per plugin:
//
//	plugin = "name|command args|col1,col2,col3"
//
// At Attach() the configured command is spawned under /bin/sh -c, and
// each stdout line is parsed as a JSON object. The keys named in `cols`
// become table columns; missing keys render as empty cells. There is
// deliberately no Wasm/Lua ABI here: a subprocess pipe gives the same
// capability with no sandbox surface to defend.
package plugin

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/bubbles/table"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/bpftop/bpftop/modules"
	"github.com/bpftop/bpftop/modules/util"
)

// Spec describes one plugin loaded from the config file.
type Spec struct {
	Name    string
	Command string
	Cols    []string
}

// Module wraps a single Spec as a bpftop tab.
type Module struct {
	spec Spec

	mu       sync.Mutex
	rows     []map[string]string
	tbl      table.Model

	ctx      context.Context
	cancel   context.CancelFunc
	cmd      *exec.Cmd
	errStr   string
	attached bool

	util.ModuleBase
}

func New(s Spec) *Module {
	cols := make([]table.Column, len(s.Cols))
	for i, c := range s.Cols {
		w := len(c)
		if w < 8 { w = 8 }
		if w > 32 { w = 32 }
		cols[i] = table.Column{Title: c, Width: w}
	}
	m := &Module{spec: s, tbl: util.NewTable(cols)}
	return m
}

func (m *Module) Name() string     { return "plugin:" + m.spec.Name }
func (m *Module) TabLabel() string { return " " + m.spec.Name + " " }

func (m *Module) Attach() error {
	if m.attached {
		return nil
	}
	m.ctx, m.cancel = context.WithCancel(context.Background())
	m.cmd = exec.CommandContext(m.ctx, "/bin/sh", "-c", m.spec.Command)
	stdout, err := m.cmd.StdoutPipe()
	if err != nil {
		m.errStr = err.Error()
		return err
	}
	if err := m.cmd.Start(); err != nil {
		m.errStr = err.Error()
		return err
	}
	m.attached = true
	go m.drain(stdout)
	return nil
}

func (m *Module) Detach() error {
	if !m.attached {
		return nil
	}
	if m.cancel != nil {
		m.cancel()
	}
	if m.cmd != nil && m.cmd.Process != nil {
		_ = m.cmd.Process.Kill()
		_ = m.cmd.Wait()
	}
	m.attached = false
	return nil
}

// drain reads stdout line-by-line. Each JSON line becomes a row; rows
// are capped to util.MaxEvents() to keep memory bounded. A line that
// doesn't parse as JSON is recorded under the first column verbatim, so
// non-JSON tools (e.g. plain text trace) still produce something useful.
func (m *Module) drain(r io.ReadCloser) {
	defer r.Close()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		row := map[string]string{}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			if len(m.spec.Cols) > 0 {
				row[m.spec.Cols[0]] = line
			}
		}
		m.mu.Lock()
		m.rows = append(m.rows, row)
		if cap := util.MaxEvents(); len(m.rows) > cap {
			m.rows = m.rows[len(m.rows)-cap:]
		}
		m.mu.Unlock()
		m.AddEvents(1)
	}
}

func (m *Module) Update(msg tea.Msg) (modules.Module, tea.Cmd) {
	switch v := msg.(type) {
	case modules.TickMsg:
		m.TickRate()
		if m.NeedsRebuild() {
			m.rebuild()
		}
	case tea.KeyMsg:
		m.tbl, _ = m.tbl.Update(v)
	}
	return m, nil
}

func (m *Module) rebuild() {
	m.mu.Lock()
	src := make([]map[string]string, len(m.rows))
	copy(src, m.rows)
	m.mu.Unlock()

	filter := strings.ToLower(m.Filter())
	tblRows := make([]table.Row, 0, len(src))
	for _, r := range src {
		row := make(table.Row, len(m.spec.Cols))
		match := filter == ""
		for i, c := range m.spec.Cols {
			row[i] = r[c]
			if !match && strings.Contains(strings.ToLower(row[i]), filter) {
				match = true
			}
		}
		if match {
			tblRows = append(tblRows, row)
		}
	}
	m.tbl.SetRows(tblRows)
}

func (m *Module) View(width, height int) string {
	if m.errStr != "" {
		return util.ErrView(m.errStr)
	}
	if !m.attached {
		return lipgloss.NewStyle().Foreground(util.ColorComment).Padding(1, 2).
			Render(fmt.Sprintf("plugin %q not attached — press r to retry", m.spec.Name))
	}
	cols := m.tbl.Columns()
	if len(cols) > 0 {
		cols = util.FillColumn(cols, len(cols)-1, width, 12)
		m.tbl.SetColumns(cols)
	}
	m.tbl.SetHeight(height - 1)
	return m.tbl.View()
}

func (m *Module) Keys() []modules.KeyBinding {
	return []modules.KeyBinding{
		{Key: "r", Help: "restart"},
	}
}

func (m *Module) SubTabs() []modules.SubTabInfo {
	live := m.attached && m.errStr == ""
	return []modules.SubTabInfo{{Label: m.spec.Name, Live: live, Count: -1}}
}
func (m *Module) ActiveSubTab() int        { return 0 }
func (m *Module) SelectSubTab(i int) error { return nil }

func (m *Module) ExportRows() ([]string, [][]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rows := make([][]string, 0, len(m.rows))
	for _, r := range m.rows {
		row := make([]string, len(m.spec.Cols))
		for i, c := range m.spec.Cols {
			row[i] = r[c]
		}
		rows = append(rows, row)
	}
	return m.spec.Cols, rows
}

func (m *Module) SelectedPID() string {
	cur := m.tbl.SelectedRow()
	for i, c := range m.spec.Cols {
		if strings.EqualFold(c, "pid") && i < len(cur) {
			return cur[i]
		}
	}
	return ""
}

// Honour the optional time-window contract from the rest of bpftop —
// plugins don't carry histograms, so the toggle is a no-op except for
// status reporting via the wrapper key.
func (m *Module) ToggleTimeWindow()  {}
func (m *Module) TimeWindowMode() bool   { return false }
func (m *Module) TimeWindowExpired() bool { return false }

// Date guard: makes the package import time when only Spec is used.
var _ = time.Now

// ParseSpec converts the single-line config value into a Spec.
//
//	"name|command args|col1,col2,col3"
//
// Returns an error if any segment is missing.
func ParseSpec(s string) (Spec, error) {
	parts := strings.SplitN(s, "|", 3)
	if len(parts) != 3 {
		return Spec{}, fmt.Errorf("plugin: want 'name|command|cols', got %q", s)
	}
	name := strings.TrimSpace(parts[0])
	cmd  := strings.TrimSpace(parts[1])
	colsRaw := strings.Split(parts[2], ",")
	cols := make([]string, 0, len(colsRaw))
	for _, c := range colsRaw {
		c = strings.TrimSpace(c)
		if c != "" {
			cols = append(cols, c)
		}
	}
	if name == "" || cmd == "" || len(cols) == 0 {
		return Spec{}, fmt.Errorf("plugin: name/command/cols all required: %q", s)
	}
	return Spec{Name: name, Command: cmd, Cols: cols}, nil
}
