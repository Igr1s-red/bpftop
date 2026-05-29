package cpu

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/table"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/bpftop/bpftop/modules"
	"github.com/bpftop/bpftop/modules/util"
)

type profileRow struct {
	PID     uint32
	Comm    string
	Samples uint64
}

var profCols = []table.Column{
	{Title: "PID", Width: 7},
	{Title: "COMM", Width: 16},
	{Title: "SAMPLES", Width: 9},
	{Title: "CPU%", Width: 7},
}

type cpufreqRow struct {
	CPU     uint32
	FreqKHz uint32
}

var cpufreqCols = []table.Column{
	{Title: "CPU", Width: 5},
	{Title: "FREQ (MHz)", Width: 12},
	{Title: "FREQ (GHz)", Width: 12},
}

type Module struct {
	// 0=runqlat, 1=cpudist, 2=offcpu, 3=profile,
	// 4=hardirqs, 5=softirqs, 6=runqlen, 7=cpufreq
	active int

	rlObjs  RunqlatObjects
	rlLinks [3]link.Link
	rlHist  [util.HistSlots]uint64

	cdObjs  CpudistObjects
	cdLink  link.Link
	cdHist  [util.HistSlots]uint64

	ocObjs OffcpuObjects
	ocLink link.Link
	ocHist [util.HistSlots]uint64

	profObjs ProfileObjects
	profFds  []int
	profRows []profileRow
	profTbl  table.Model

	irqObjs  HardirqsObjects
	irqLinks [2]link.Link
	irqHist  [util.HistSlots]uint64

	siObjs  SoftirqsObjects
	siLinks [2]link.Link
	siHist  [util.HistSlots]uint64

	rlqObjs RunqlenObjects
	rlqLink link.Link
	rlqHist [64]uint64

	cfObjs  CpufreqObjects
	cfLink  link.Link
	cfRows  []cpufreqRow
	cfTable table.Model

	util.ModuleBase
	errStr   string
	attached bool
}

func New() *Module { return &Module{profTbl: util.NewTable(profCols), cfTable: util.NewTable(cpufreqCols)} }

func (m *Module) Name() string     { return "cpu" }
func (m *Module) TabLabel() string { return "  CPU  " }

func (m *Module) SubTabs() []modules.SubTabInfo {
	return []modules.SubTabInfo{
		{Label: "runqlat",  Live: true, Count: -1},
		{Label: "cpudist",  Live: true, Count: -1},
		{Label: "offcpu",   Live: true, Count: -1},
		{Label: "profile",  Live: true, Count: len(m.profRows)},
		{Label: "hardirqs", Live: true, Count: -1},
		{Label: "softirqs", Live: true, Count: -1},
		{Label: "runqlen",  Live: true, Count: -1},
		{Label: "cpufreq",  Live: true, Count: len(m.cfRows)},
	}
}

func (m *Module) ActiveSubTab() int { return m.active }
func (m *Module) SelectSubTab(i int) error {
	if i == m.active || i < 0 || i > 7 {
		return nil
	}
	m.detachActive()
	m.active = i
	return m.attachActive()
}

func (m *Module) Attach() error {
	if m.attached {
		return nil
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return err
	}
	if err := m.attachActive(); err != nil {
		return err
	}
	m.attached = true
	return nil
}

func (m *Module) Detach() error {
	if !m.attached {
		return nil
	}
	m.detachActive()
	m.attached = false
	return nil
}

func (m *Module) attachActive() error {
	switch m.active {
	case 0: return m.attachRunqlat()
	case 1: return m.attachCpudist()
	case 2: return m.attachOffcpu()
	case 3: return m.attachProfile()
	case 4: return m.attachHardirqs()
	case 5: return m.attachSoftirqs()
	case 6: return m.attachRunqlen()
	case 7: return m.attachCpufreq()
	}
	return nil
}

func (m *Module) detachActive() {
	switch m.active {
	case 0: m.detachRunqlat()
	case 1: m.detachCpudist()
	case 2: m.detachOffcpu()
	case 3: m.detachProfile()
	case 4: m.detachHardirqs()
	case 5: m.detachSoftirqs()
	case 6: m.detachRunqlen()
	case 7: m.detachCpufreq()
	}
}

// ── runqlat ────────────────────────────────────────────────────────────

func (m *Module) attachRunqlat() error {
	if err := LoadRunqlatObjects(&m.rlObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk0, err := link.AttachTracing(link.TracingOptions{Program: m.rlObjs.SchedWakeup})
	if err != nil { m.rlObjs.Close(); m.errStr = err.Error(); return err }
	lnk1, err := link.AttachTracing(link.TracingOptions{Program: m.rlObjs.SchedWakeupNew})
	if err != nil { lnk0.Close(); m.rlObjs.Close(); m.errStr = err.Error(); return err }
	lnk2, err := link.AttachTracing(link.TracingOptions{Program: m.rlObjs.SchedSwitch})
	if err != nil { lnk0.Close(); lnk1.Close(); m.rlObjs.Close(); m.errStr = err.Error(); return err }
	m.rlLinks[0], m.rlLinks[1], m.rlLinks[2] = lnk0, lnk1, lnk2
	m.errStr = ""; return nil
}

func (m *Module) detachRunqlat() {
	for i := range m.rlLinks { if m.rlLinks[i] != nil { m.rlLinks[i].Close(); m.rlLinks[i] = nil } }
	m.rlObjs.Close(); m.errStr = ""
}

func (m *Module) readRunqlatHist() {
	if m.rlObjs.Hist == nil { return }
	for i := uint32(0); i < util.HistSlots; i++ {
		var v uint64; _ = m.rlObjs.Hist.Lookup(&i, &v); m.rlHist[i] = v
	}
}

// ── cpudist ────────────────────────────────────────────────────────────

func (m *Module) attachCpudist() error {
	if err := LoadCpudistObjects(&m.cdObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk, err := link.AttachTracing(link.TracingOptions{Program: m.cdObjs.SchedSwitch})
	if err != nil { m.cdObjs.Close(); m.errStr = err.Error(); return err }
	m.cdLink = lnk; m.errStr = ""; return nil
}

func (m *Module) detachCpudist() {
	if m.cdLink != nil { m.cdLink.Close(); m.cdLink = nil }
	m.cdObjs.Close(); m.errStr = ""
}

func (m *Module) readCpudistHist() {
	if m.cdObjs.Hist == nil { return }
	for i := uint32(0); i < util.HistSlots; i++ {
		var v uint64; _ = m.cdObjs.Hist.Lookup(&i, &v); m.cdHist[i] = v
	}
}

// ── offcpu ─────────────────────────────────────────────────────────────

func (m *Module) attachOffcpu() error {
	if err := LoadOffcpuObjects(&m.ocObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk, err := link.AttachTracing(link.TracingOptions{Program: m.ocObjs.SchedSwitch})
	if err != nil { m.ocObjs.Close(); m.errStr = err.Error(); return err }
	m.ocLink = lnk; m.errStr = ""; return nil
}

func (m *Module) detachOffcpu() {
	if m.ocLink != nil { m.ocLink.Close(); m.ocLink = nil }
	m.ocObjs.Close(); m.errStr = ""
}

func (m *Module) readOffcpuHist() {
	if m.ocObjs.Hist == nil { return }
	for i := uint32(0); i < util.HistSlots; i++ {
		var v uint64; _ = m.ocObjs.Hist.Lookup(&i, &v); m.ocHist[i] = v
	}
}

// ── profile ────────────────────────────────────────────────────────────

func onlineCPUs() []int {
	data, err := os.ReadFile("/sys/devices/system/cpu/online")
	if err != nil {
		return []int{0}
	}
	var cpus []int
	for _, part := range strings.Split(strings.TrimSpace(string(data)), ",") {
		var lo, hi int
		if n, _ := fmt.Sscanf(part, "%d-%d", &lo, &hi); n == 2 {
			for c := lo; c <= hi; c++ {
				cpus = append(cpus, c)
			}
		} else if n2, _ := fmt.Sscanf(part, "%d", &lo); n2 == 1 {
			cpus = append(cpus, lo)
		}
	}
	if len(cpus) == 0 {
		return []int{0}
	}
	return cpus
}

func (m *Module) attachProfile() error {
	if err := LoadProfileObjects(&m.profObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	progFD := m.profObjs.Profile.FD()
	for _, cpu := range onlineCPUs() {
		fd, err := unix.PerfEventOpen(&unix.PerfEventAttr{
			Type:   unix.PERF_TYPE_SOFTWARE,
			Config: unix.PERF_COUNT_SW_CPU_CLOCK,
			Bits:   unix.PerfBitFreq,
			Sample: 49,
		}, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
		if err != nil {
			continue
		}
		if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_SET_BPF, progFD); err != nil {
			unix.Close(fd)
			continue
		}
		unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0) //nolint
		m.profFds = append(m.profFds, fd)
	}
	if len(m.profFds) == 0 {
		m.profObjs.Close()
		m.errStr = "no online CPUs could be attached"
		return fmt.Errorf("%s", m.errStr)
	}
	m.errStr = ""; return nil
}

func (m *Module) detachProfile() {
	for _, fd := range m.profFds {
		unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_DISABLE, 0) //nolint
		unix.Close(fd)
	}
	m.profFds = nil
	m.profObjs.Close()
	m.errStr = ""
}

func (m *Module) readProfileData() {
	if m.profObjs.Counts == nil {
		return
	}
	var key ProfileProfileKey
	var val uint64
	rows := m.profRows[:0]
	iter := m.profObjs.Counts.Iterate()
	for iter.Next(&key, &val) {
		rows = append(rows, profileRow{
			PID:     key.Pid,
			Comm:    nullStr(key.Comm[:]),
			Samples: val,
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Samples > rows[j].Samples })
	if len(rows) > 20 {
		rows = rows[:20]
	}
	m.profRows = rows

	var total uint64
	for _, r := range rows {
		total += r.Samples
	}
	if total == 0 {
		total = 1
	}
	tableRows := make([]table.Row, len(rows))
	for i, r := range rows {
		pct := float64(r.Samples) / float64(total) * 100
		tableRows[i] = table.Row{
			strconv.Itoa(int(r.PID)),
			r.Comm,
			strconv.FormatUint(r.Samples, 10),
			fmt.Sprintf("%.1f%%", pct),
		}
	}
	m.profTbl.SetRows(tableRows)
}

// ── hardirqs ───────────────────────────────────────────────────────────

func (m *Module) attachHardirqs() error {
	if err := LoadHardirqsObjects(&m.irqObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk0, err := link.AttachTracing(link.TracingOptions{Program: m.irqObjs.IrqHandlerEntry})
	if err != nil { m.irqObjs.Close(); m.errStr = err.Error(); return err }
	lnk1, err := link.AttachTracing(link.TracingOptions{Program: m.irqObjs.IrqHandlerExit})
	if err != nil { lnk0.Close(); m.irqObjs.Close(); m.errStr = err.Error(); return err }
	m.irqLinks[0], m.irqLinks[1] = lnk0, lnk1; m.errStr = ""; return nil
}

func (m *Module) detachHardirqs() {
	for i := range m.irqLinks { if m.irqLinks[i] != nil { m.irqLinks[i].Close(); m.irqLinks[i] = nil } }
	m.irqObjs.Close(); m.errStr = ""
}

func (m *Module) readHardirqsHist() {
	if m.irqObjs.Hist == nil { return }
	for i := uint32(0); i < util.HistSlots; i++ {
		var v uint64; _ = m.irqObjs.Hist.Lookup(&i, &v); m.irqHist[i] = v
	}
}

// ── softirqs ───────────────────────────────────────────────────────────

func (m *Module) attachSoftirqs() error {
	if err := LoadSoftirqsObjects(&m.siObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk0, err := link.AttachTracing(link.TracingOptions{Program: m.siObjs.SoftirqEntry})
	if err != nil { m.siObjs.Close(); m.errStr = err.Error(); return err }
	lnk1, err := link.AttachTracing(link.TracingOptions{Program: m.siObjs.SoftirqExit})
	if err != nil { lnk0.Close(); m.siObjs.Close(); m.errStr = err.Error(); return err }
	m.siLinks[0], m.siLinks[1] = lnk0, lnk1; m.errStr = ""; return nil
}

func (m *Module) detachSoftirqs() {
	for i := range m.siLinks { if m.siLinks[i] != nil { m.siLinks[i].Close(); m.siLinks[i] = nil } }
	m.siObjs.Close(); m.errStr = ""
}

func (m *Module) readSoftirqsHist() {
	if m.siObjs.Hist == nil { return }
	for i := uint32(0); i < util.HistSlots; i++ {
		var v uint64; _ = m.siObjs.Hist.Lookup(&i, &v); m.siHist[i] = v
	}
}

// ── runqlen ────────────────────────────────────────────────────────────

func (m *Module) attachRunqlen() error {
	if err := LoadRunqlenObjects(&m.rlqObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk, err := link.AttachTracing(link.TracingOptions{Program: m.rlqObjs.SchedSwitch})
	if err != nil { m.rlqObjs.Close(); m.errStr = err.Error(); return err }
	m.rlqLink = lnk; m.errStr = ""; return nil
}

func (m *Module) detachRunqlen() {
	if m.rlqLink != nil { m.rlqLink.Close(); m.rlqLink = nil }
	m.rlqObjs.Close(); m.errStr = ""
}

func (m *Module) readRunqlenHist() {
	if m.rlqObjs.Rqhist == nil { return }
	for i := uint32(0); i < 64; i++ {
		var v uint64; _ = m.rlqObjs.Rqhist.Lookup(&i, &v); m.rlqHist[i] = v
	}
}

// ── cpufreq ────────────────────────────────────────────────────────────

func (m *Module) attachCpufreq() error {
	if err := LoadCpufreqObjects(&m.cfObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk, err := link.Tracepoint("power", "cpu_frequency", m.cfObjs.OnCpuFreq, nil)
	if err != nil { m.cfObjs.Close(); m.errStr = err.Error(); return err }
	m.cfLink = lnk; m.errStr = ""; return nil
}

func (m *Module) detachCpufreq() {
	if m.cfLink != nil { m.cfLink.Close(); m.cfLink = nil }
	m.cfObjs.Close(); m.errStr = ""
}

func (m *Module) readCpufreq() {
	if m.cfObjs.CpuFreqs == nil { return }
	rows := m.cfRows[:0]
	var cpu, freq uint32
	iter := m.cfObjs.CpuFreqs.Iterate()
	for iter.Next(&cpu, &freq) {
		rows = append(rows, cpufreqRow{CPU: cpu, FreqKHz: freq})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].CPU < rows[j].CPU })
	m.cfRows = rows
	tableRows := make([]table.Row, len(rows))
	for i, r := range rows {
		mhz := r.FreqKHz / 1000
		ghz := float64(r.FreqKHz) / 1_000_000.0
		tableRows[i] = table.Row{
			strconv.Itoa(int(r.CPU)),
			strconv.Itoa(int(mhz)),
			fmt.Sprintf("%.3f", ghz),
		}
	}
	m.cfTable.SetRows(tableRows)
}

// ── Update / View ──────────────────────────────────────────────────────

// ResetHistograms zeroes the in-memory histogram arrays for the active view.
func (m *Module) ResetHistograms() {
	switch m.active {
	case 0: m.rlHist = [util.HistSlots]uint64{}
	case 1: m.cdHist = [util.HistSlots]uint64{}
	case 2: m.ocHist = [util.HistSlots]uint64{}
	case 4: m.irqHist = [util.HistSlots]uint64{}
	case 5: m.siHist = [util.HistSlots]uint64{}
	case 6: m.rlqHist = [64]uint64{}
	}
}

func (m *Module) ExportRows() ([]string, [][]string) {
	if m.active != 3 { return nil, nil }
	hdr := []string{"PID","COMM","SAMPLES"}
	var rows [][]string
	for _, r := range m.profRows {
		rows = append(rows, []string{strconv.Itoa(int(r.PID)), r.Comm, strconv.FormatUint(r.Samples, 10)})
	}
	return hdr, rows
}

func (m *Module) Update(msg tea.Msg) (modules.Module, tea.Cmd) {
	if ws, ok := msg.(tea.WindowSizeMsg); ok {
		inner := ws.Width - 2
		m.profTbl.SetColumns(util.FillColumn(profCols, 1, inner, 16))     // COMM
		m.cfTable.SetColumns(util.FillColumn(cpufreqCols, 0, inner, 5))   // CPU index
		m.ForceRebuildNow()
		return m, nil
	}
	if _, ok := msg.(modules.TickMsg); ok && m.attached {
		m.TickRate()
		switch m.active {
		case 0: m.readRunqlatHist()
		case 1: m.readCpudistHist()
		case 2: m.readOffcpuHist()
		case 3: m.readProfileData()
		case 4: m.readHardirqsHist()
		case 5: m.readSoftirqsHist()
		case 6: m.readRunqlenHist()
		case 7: m.readCpufreq()
		}
	}
	if km, ok := msg.(tea.KeyMsg); ok && (m.active == 3 || m.active == 7) {
		switch km.String() {
		case "up", "k":
			if m.active == 7 { m.cfTable.MoveUp(1) } else { m.profTbl.MoveUp(1) }
		case "down", "j":
			if m.active == 7 { m.cfTable.MoveDown(1) } else { m.profTbl.MoveDown(1) }
		}
	}
	return m, nil
}

func (m *Module) View(width, height int) string {
	if m.errStr != "" {
		return util.ErrView(m.errStr)
	}
	switch m.active {
	case 0:
		var sb strings.Builder
		sb.WriteString(util.SectionHeader("Run-Queue Latency (μs)") + "\n\n")
		sb.WriteString(util.RenderHistogram(m.rlHist[:], width))
		return sb.String()
	case 1:
		var sb strings.Builder
		sb.WriteString(util.SectionHeader("On-CPU Time Distribution (μs)") + "\n\n")
		sb.WriteString(util.RenderHistogram(m.cdHist[:], width))
		return sb.String()
	case 2:
		var sb strings.Builder
		sb.WriteString(util.SectionHeader("Off-CPU (Blocked) Time Distribution (μs)") + "\n\n")
		sb.WriteString(util.RenderHistogram(m.ocHist[:], width))
		return sb.String()
	case 4:
		var sb strings.Builder
		sb.WriteString(util.SectionHeader("Hard IRQ Handler Latency (μs)") + "\n\n")
		sb.WriteString(util.RenderHistogram(m.irqHist[:], width))
		return sb.String()
	case 5:
		var sb strings.Builder
		sb.WriteString(util.SectionHeader("Soft IRQ Handler Latency (μs)") + "\n\n")
		sb.WriteString(util.RenderHistogram(m.siHist[:], width))
		return sb.String()
	case 3:
		hdr := util.SectionHeader(fmt.Sprintf("CPU Profile  (%d processes)", len(m.profRows)))
		m.profTbl.SetHeight(height - 4)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, m.profTbl.View())
	case 6:
		return m.viewRunqlen(width)
	case 7:
		hdr := util.SectionHeader(fmt.Sprintf("CPU Frequency  (%d cores)", len(m.cfRows)))
		m.cfTable.SetHeight(height - 4)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, m.cfTable.View())
	default:
		return util.MockView(m.SubTabs()[m.active].Label)
	}
}

func (m *Module) viewRunqlen(width int) string {
	var sb strings.Builder
	sb.WriteString(util.SectionHeader("Run-Queue Length Distribution") + "\n\n")

	// format: "  %3d  %s  %6d\n" = 2+3+2+barW+2+6 = 15+barW; set barW=w-15
	barW := width - 15
	if barW < 4 { barW = 4 }
	var maxV uint64 = 1
	for _, v := range m.rlqHist { if v > maxV { maxV = v } }

	for i, v := range m.rlqHist {
		if i > 32 && v == 0 { break }
		filled := int(uint64(barW) * v / maxV)
		bar := strings.Repeat("█", filled) + strings.Repeat("░", barW-filled)
		sb.WriteString(fmt.Sprintf("  %3d  %s  %6d\n", i, bar, v))
	}
	return sb.String()
}

func (m *Module) Keys() []modules.KeyBinding {
	if m.active == 3 || m.active == 7 {
		return []modules.KeyBinding{{Key: "↑↓/jk", Help: "scroll"}}
	}
	return nil
}

func nullStr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
