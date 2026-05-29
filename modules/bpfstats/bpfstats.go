// Package bpfstats provides a self-introspection module: it walks every
// loaded eBPF program (including those from other processes) and reports
// run counts, runtime, and verifier metadata. Powered by cilium/ebpf's
// program enumeration API — no shell-outs to bpftool.
package bpfstats

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"time"

	"github.com/charmbracelet/bubbles/table"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/cilium/ebpf"

	"github.com/bpftop/bpftop/modules"
	"github.com/bpftop/bpftop/modules/util"
)

type Module struct {
	util.ModuleBase
	tbl    table.Model
	errStr string
}

type progInfo struct {
	ID       ebpf.ProgramID
	Name     string
	Type     string
	RunCount uint64
	Runtime  time.Duration
}

func New() *Module {
	tbl := util.NewTable([]table.Column{
		{Title: "ID", Width: 6},
		{Title: "TYPE", Width: 16},
		{Title: "NAME", Width: 28},
		{Title: "RUN_CNT", Width: 12},
		{Title: "RUNTIME", Width: 14},
	})
	return &Module{tbl: tbl}
}

func (m *Module) Name() string     { return "bpf" }
func (m *Module) TabLabel() string { return "BPF" }
func (m *Module) Attach() error    { m.errStr = ""; return nil }
func (m *Module) Detach() error    { return nil }
func (m *Module) Keys() []modules.KeyBinding {
	return []modules.KeyBinding{{Key: "r", Help: "refresh"}}
}
func (m *Module) SubTabs() []modules.SubTabInfo {
	return []modules.SubTabInfo{{Label: "programs", Live: true, Count: len(m.tbl.Rows())}}
}
func (m *Module) ActiveSubTab() int           { return 0 }
func (m *Module) SelectSubTab(int) error      { return nil }
func (m *Module) SelectedPID() string         { return "" }

func (m *Module) Update(msg tea.Msg) (modules.Module, tea.Cmd) {
	switch msg.(type) {
	case modules.TickMsg:
		if m.NeedsRebuild() {
			m.rebuild()
		}
	}
	var cmd tea.Cmd
	m.tbl, cmd = m.tbl.Update(msg)
	return m, cmd
}

func (m *Module) rebuild() {
	infos, err := enumeratePrograms()
	if err != nil {
		m.errStr = err.Error()
		return
	}
	m.errStr = ""
	sort.Slice(infos, func(i, j int) bool { return infos[i].RunCount > infos[j].RunCount })
	rows := make([]table.Row, 0, len(infos))
	f := m.Filter()
	for _, p := range infos {
		row := []string{
			strconv.FormatUint(uint64(p.ID), 10),
			p.Type,
			p.Name,
			strconv.FormatUint(p.RunCount, 10),
			fmtDuration(p.Runtime),
		}
		if !util.RowMatches(row, f) {
			continue
		}
		rows = append(rows, table.Row(row))
	}
	m.tbl.SetRows(rows)
	m.AddEvents(uint64(len(rows)))
}

func enumeratePrograms() ([]progInfo, error) {
	var out []progInfo
	var id ebpf.ProgramID
	for {
		next, err := ebpf.ProgramGetNextID(id)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return out, nil
			}
			return out, fmt.Errorf("get-next-id: %w", err)
		}
		id = next
		prog, err := ebpf.NewProgramFromID(id)
		if err != nil {
			continue
		}
		info, infoErr := prog.Info()
		stats, _ := prog.Stats()
		prog.Close()
		if infoErr != nil {
			continue
		}
		pi := progInfo{
			ID:   id,
			Name: info.Name,
			Type: info.Type.String(),
		}
		if stats != nil {
			pi.RunCount = stats.RunCount
			pi.Runtime = stats.Runtime
		}
		out = append(out, pi)
	}
}

func fmtDuration(d time.Duration) string {
	switch {
	case d == 0:
		return "—"
	case d < time.Microsecond:
		return strconv.FormatInt(int64(d.Nanoseconds()), 10) + "ns"
	case d < time.Millisecond:
		return strconv.FormatFloat(float64(d.Nanoseconds())/1e3, 'f', 1, 64) + "μs"
	case d < time.Second:
		return strconv.FormatFloat(d.Seconds()*1000, 'f', 2, 64) + "ms"
	default:
		return d.Truncate(time.Millisecond).String()
	}
}

func (m *Module) View(_ int, height int) string {
	if m.errStr != "" {
		return util.ErrView(m.errStr)
	}
	hdr := util.SectionHeader(fmt.Sprintf("Loaded eBPF Programs  (%d)", len(m.tbl.Rows())))
	m.tbl.SetHeight(height - 4)
	body := util.ApplyTableHighlights(m.tbl.View(), util.HLPin, util.HLTimestamp)
	return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
}

func (m *Module) ExportRows() ([]string, [][]string) {
	infos, err := enumeratePrograms()
	if err != nil {
		return nil, nil
	}
	hdr := []string{"ID", "TYPE", "NAME", "RUN_CNT", "RUNTIME_NS"}
	var rows [][]string
	for _, p := range infos {
		rows = append(rows, []string{
			strconv.FormatUint(uint64(p.ID), 10),
			p.Type, p.Name,
			strconv.FormatUint(p.RunCount, 10),
			strconv.FormatInt(p.Runtime.Nanoseconds(), 10),
		})
	}
	return hdr, rows
}
