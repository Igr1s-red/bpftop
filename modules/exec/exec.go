package exec

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/charmbracelet/bubbles/table"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/bpftop/bpftop/modules"
	"github.com/bpftop/bpftop/modules/util"
)

const maxSyscalls = 512

type execEvent struct {
	Time           time.Time
	PID, PPID, UID uint32
	Comm, Filename string
}

type execEventC struct {
	Pid      uint32
	Ppid     uint32
	Uid      uint32
	Comm     [16]byte
	Filename [512]byte
}

type exitEvent struct {
	Time             time.Time
	PID, PPID        uint32
	ExitCode, Signal uint32
	Comm             string
}

type exitEventC struct {
	Pid      uint32
	Ppid     uint32
	ExitCode uint32
	Sig      uint32
	Comm     [16]byte
}

type syscountRow struct {
	Nr    uint32
	Count uint64
	Comm  string
}

// killEventC matches struct kill_event in killsnoop_bpf.c (40 bytes).
// u32 pid,uid (0-7), s32 tpid,sig,ret (8-19), u8[16] comm (20-35), u8[4] pad (36-39).
type killEventC struct {
	Pid  uint32
	Uid  uint32
	Tpid int32
	Sig  int32
	Ret  int32
	Comm [16]byte
	Pad  [4]byte
}

type killEvt struct {
	Time time.Time
	PID  uint32
	UID  uint32
	Tpid int32
	Sig  int32
	Ret  int32
	Comm string
}

// forkEventC matches struct fork_event in pidpersec_bpf.c (24 bytes).
type forkEventC struct {
	Pid  uint32
	Ppid uint32
	Comm [16]byte
}

type forkEvt struct {
	Time time.Time
	PID  uint32
	PPID uint32
	Comm string
}

// sigEventC matches struct sig_event in sigsnoop_bpf.c (56 bytes).
// u32 spid,tpid (0-7), s32 sig,result (8-15), u8[16] scomm (16-31), u8[16] tcomm (32-47).
type sigEventC struct {
	Spid   uint32
	Tpid   uint32
	Sig    int32
	Result int32
	Scomm  [16]byte
	Tcomm  [16]byte
}

type sigEvt struct {
	Time   time.Time
	Spid   uint32
	Tpid   uint32
	Sig    int32
	Result int32
	Scomm  string
	Tcomm  string
}

// ── Module ─────────────────────────────────────────────────────────────

type Module struct {
	active int // 0=execsnoop, 1=exitsnoop, 2=syscount, 3=killsnoop, 4=pidpersec, 5=sigsnoop

	execObjs  ExecObjects
	execTp    link.Link
	execRb    *ringbuf.Reader
	execCh    chan execEvent
	execEvts  []execEvent
	execTable table.Model

	exitObjs  ExitObjects
	exitTp    link.Link
	exitRb    *ringbuf.Reader
	exitCh    chan exitEvent
	exitEvts  []exitEvent
	exitTable table.Model

	scObjs  SyscountObjects
	scTp    link.Link
	scRows  []syscountRow
	scTable table.Model

	killObjs  KillsnoopObjects
	killTps   [2]link.Link
	killRb    *ringbuf.Reader
	killCh    chan killEvt
	killEvts  []killEvt
	killTable table.Model

	forkObjs  PidpersecObjects
	forkTp    link.Link
	forkRb    *ringbuf.Reader
	forkCh    chan forkEvt
	forkEvts  []forkEvt
	forkRate  uint64 // forks/sec
	forkTable table.Model

	sigObjs  SigsnoopObjects
	sigTp    link.Link
	sigRb    *ringbuf.Reader
	sigCh    chan sigEvt
	sigEvts  []sigEvt
	sigTable table.Model

	util.ModuleBase
	errStr   string
	attached bool
}

var execCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "PPID", Width: 7},
	{Title: "UID", Width: 5},
	{Title: "COMM", Width: 16},
	{Title: "FILENAME", Width: 48},
}

var exitCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "PPID", Width: 7},
	{Title: "CODE", Width: 5},
	{Title: "SIG", Width: 4},
	{Title: "COMM", Width: 20},
}

var scCols = []table.Column{
	{Title: "SYSCALL NR", Width: 11},
	{Title: "COUNT", Width: 12},
	{Title: "LAST COMM", Width: 20},
}

var killCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "UID", Width: 5},
	{Title: "COMM", Width: 14},
	{Title: "TPID", Width: 7},
	{Title: "SIG", Width: 5},
	{Title: "RET", Width: 5},
}

var forkCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "PPID", Width: 7},
	{Title: "COMM", Width: 20},
}

var sigCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "SENDER PID", Width: 11},
	{Title: "SENDER", Width: 14},
	{Title: "TARGET PID", Width: 11},
	{Title: "TARGET", Width: 14},
	{Title: "SIG", Width: 5},
	{Title: "RESULT", Width: 7},
}

func New() *Module {
	return &Module{
		execCh:    make(chan execEvent, 2000),
		exitCh:    make(chan exitEvent, 2000),
		killCh:    make(chan killEvt, 2000),
		forkCh:    make(chan forkEvt, 2000),
		sigCh:     make(chan sigEvt, 2000),
		execTable: util.NewTable(execCols),
		exitTable: util.NewTable(exitCols),
		scTable:   util.NewTable(scCols),
		killTable: util.NewTable(killCols),
		forkTable: util.NewTable(forkCols),
		sigTable:  util.NewTable(sigCols),
	}
}

func (m *Module) Name() string     { return "exec" }
func (m *Module) TabLabel() string { return "  Exec  " }


func (m *Module) ActiveSubTab() int { return m.active }
func (m *Module) SelectSubTab(i int) error {
	if i == m.active || i < 0 || i > 5 {
		return nil
	}
	m.detachActive()
	m.active = i
	return m.attachActive()
}

// ── Attach / Detach ────────────────────────────────────────────────────

func (m *Module) Attach() error {
	if m.attached {
		return nil
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		m.errStr = err.Error()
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
	case 0: return m.attachExec()
	case 1: return m.attachExit()
	case 2: return m.attachSyscount()
	case 3: return m.attachKillsnoop()
	case 4: return m.attachPidpersec()
	case 5: return m.attachSigsnoop()
	}
	return nil
}

func (m *Module) detachActive() {
	switch m.active {
	case 0: m.detachExec()
	case 1: m.detachExit()
	case 2: m.detachSyscount()
	case 3: m.detachKillsnoop()
	case 4: m.detachPidpersec()
	case 5: m.detachSigsnoop()
	}
}

// ── execsnoop ──────────────────────────────────────────────────────────

func (m *Module) attachExec() error {
	if err := LoadExecObjects(&m.execObjs, nil); err != nil {
		m.errStr = "exec load: " + err.Error()
		return err
	}
	tp, err := link.Tracepoint("sched", "sched_process_exec", m.execObjs.HandleExec, nil)
	if err != nil {
		m.execObjs.Close()
		m.errStr = "exec tp: " + err.Error()
		return err
	}
	m.execTp = tp
	rb, err := ringbuf.NewReader(m.execObjs.Rb)
	if err != nil {
		tp.Close()
		m.execObjs.Close()
		m.errStr = err.Error()
		return err
	}
	m.execRb = rb
	m.errStr = ""
	go m.readExec()
	return nil
}

func (m *Module) detachExec() {
	if m.execRb != nil { m.execRb.Close(); m.execRb = nil }
	if m.execTp != nil { m.execTp.Close(); m.execTp = nil }
	m.execObjs.Close()
}

// ── exitsnoop ──────────────────────────────────────────────────────────

func (m *Module) attachExit() error {
	if err := LoadExitObjects(&m.exitObjs, nil); err != nil {
		m.errStr = "exit load: " + err.Error()
		return err
	}
	tp, err := link.Tracepoint("sched", "sched_process_exit", m.exitObjs.HandleExit, nil)
	if err != nil {
		m.exitObjs.Close()
		m.errStr = "exit tp: " + err.Error()
		return err
	}
	m.exitTp = tp
	rb, err := ringbuf.NewReader(m.exitObjs.Rb)
	if err != nil {
		tp.Close()
		m.exitObjs.Close()
		m.errStr = err.Error()
		return err
	}
	m.exitRb = rb
	m.errStr = ""
	go m.readExit()
	return nil
}

func (m *Module) detachExit() {
	if m.exitRb != nil { m.exitRb.Close(); m.exitRb = nil }
	if m.exitTp != nil { m.exitTp.Close(); m.exitTp = nil }
	m.exitObjs.Close()
}

// ── syscount ───────────────────────────────────────────────────────────

func (m *Module) attachSyscount() error {
	if err := LoadSyscountObjects(&m.scObjs, nil); err != nil {
		m.errStr = "syscount load: " + err.Error()
		return err
	}
	tp, err := link.Tracepoint("raw_syscalls", "sys_enter", m.scObjs.HandleSysEnter, nil)
	if err != nil {
		m.scObjs.Close()
		m.errStr = "syscount tp: " + err.Error()
		return err
	}
	m.scTp = tp
	m.errStr = ""
	return nil
}

func (m *Module) detachSyscount() {
	if m.scTp != nil { m.scTp.Close(); m.scTp = nil }
	m.scObjs.Close()
}

// ── killsnoop ──────────────────────────────────────────────────────────

func (m *Module) attachKillsnoop() error {
	if err := LoadKillsnoopObjects(&m.killObjs, nil); err != nil {
		m.errStr = "killsnoop load: " + err.Error(); return err
	}
	lnk0, err := link.Tracepoint("syscalls", "sys_enter_kill", m.killObjs.HandleKillEnter, nil)
	if err != nil { m.killObjs.Close(); m.errStr = err.Error(); return err }
	m.killTps[0] = lnk0

	lnk1, err := link.Tracepoint("syscalls", "sys_exit_kill", m.killObjs.HandleKillExit, nil)
	if err != nil { lnk0.Close(); m.killObjs.Close(); m.errStr = err.Error(); return err }
	m.killTps[1] = lnk1

	rb, err := ringbuf.NewReader(m.killObjs.Rb)
	if err != nil {
		lnk0.Close(); lnk1.Close()
		m.killObjs.Close(); m.errStr = err.Error(); return err
	}
	m.killRb = rb; m.errStr = ""; go m.readKillsnoop(); return nil
}

func (m *Module) detachKillsnoop() {
	if m.killRb != nil { m.killRb.Close(); m.killRb = nil }
	for i := range m.killTps { if m.killTps[i] != nil { m.killTps[i].Close(); m.killTps[i] = nil } }
	m.killObjs.Close()
}

func (m *Module) readKillsnoop() {
	sz := int(unsafe.Sizeof(killEventC{}))
	for {
		rec, err := m.killRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*killEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := killEvt{
			Time: time.Now(), PID: raw.Pid, UID: raw.Uid,
			Tpid: raw.Tpid, Sig: raw.Sig, Ret: raw.Ret,
			Comm: nullStr(raw.Comm[:]),
		}
		select { case m.killCh <- e: default: }
	}
}

// ── pidpersec ──────────────────────────────────────────────────────────

func (m *Module) attachPidpersec() error {
	if err := LoadPidpersecObjects(&m.forkObjs, nil); err != nil {
		m.errStr = "pidpersec load: " + err.Error(); return err
	}
	tp, err := link.Tracepoint("sched", "sched_process_fork", m.forkObjs.HandleFork, nil)
	if err != nil {
		m.forkObjs.Close(); m.errStr = err.Error(); return err
	}
	m.forkTp = tp
	rb, err := ringbuf.NewReader(m.forkObjs.Rb)
	if err != nil {
		tp.Close(); m.forkObjs.Close(); m.errStr = err.Error(); return err
	}
	m.forkRb = rb; m.errStr = ""; go m.readPidpersec(); return nil
}

func (m *Module) detachPidpersec() {
	if m.forkRb != nil { m.forkRb.Close(); m.forkRb = nil }
	if m.forkTp != nil { m.forkTp.Close(); m.forkTp = nil }
	m.forkObjs.Close()
}

func (m *Module) readPidpersec() {
	sz := int(unsafe.Sizeof(forkEventC{}))
	for {
		rec, err := m.forkRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*forkEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := forkEvt{Time: time.Now(), PID: raw.Pid, PPID: raw.Ppid, Comm: nullStr(raw.Comm[:])}
		select { case m.forkCh <- e: default: }
	}
}

func (m *Module) readForkRate() {
	if m.forkObjs.ForkCount == nil { return }
	key := uint32(0)
	var cnt uint64
	_ = m.forkObjs.ForkCount.Lookup(&key, &cnt)
	m.forkRate = cnt
}

// ── sigsnoop ───────────────────────────────────────────────────────────

func (m *Module) attachSigsnoop() error {
	if err := LoadSigsnoopObjects(&m.sigObjs, nil); err != nil {
		m.errStr = "sigsnoop load: " + err.Error(); return err
	}
	tp, err := link.Tracepoint("signal", "signal_generate", m.sigObjs.OnSignalGenerate, nil)
	if err != nil { m.sigObjs.Close(); m.errStr = err.Error(); return err }
	m.sigTp = tp
	rb, err := ringbuf.NewReader(m.sigObjs.Rb)
	if err != nil { tp.Close(); m.sigObjs.Close(); m.errStr = err.Error(); return err }
	m.sigRb = rb; m.errStr = ""; go m.readSigsnoop(); return nil
}

func (m *Module) detachSigsnoop() {
	if m.sigRb != nil { m.sigRb.Close(); m.sigRb = nil }
	if m.sigTp != nil { m.sigTp.Close(); m.sigTp = nil }
	m.sigObjs.Close()
}

func (m *Module) readSigsnoop() {
	sz := int(unsafe.Sizeof(sigEventC{}))
	for {
		rec, err := m.sigRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*sigEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := sigEvt{
			Time: time.Now(), Spid: raw.Spid, Tpid: raw.Tpid,
			Sig: raw.Sig, Result: raw.Result,
			Scomm: nullStr(raw.Scomm[:]), Tcomm: nullStr(raw.Tcomm[:]),
		}
		select { case m.sigCh <- e: default: }
	}
}

// ── Ring buffer readers (exec/exit) ────────────────────────────────────

func (m *Module) readExec() {
	for {
		rec, err := m.execRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < int(unsafe.Sizeof(execEventC{})) { continue }
		raw := (*execEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := execEvent{
			Time: time.Now(), PID: raw.Pid, PPID: raw.Ppid, UID: raw.Uid,
			Comm: nullStr(raw.Comm[:]), Filename: nullStr(raw.Filename[:]),
		}
		select { case m.execCh <- e: default: }
	}
}

func (m *Module) readExit() {
	for {
		rec, err := m.exitRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < int(unsafe.Sizeof(exitEventC{})) { continue }
		raw := (*exitEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := exitEvent{
			Time: time.Now(), PID: raw.Pid, PPID: raw.Ppid,
			ExitCode: raw.ExitCode, Signal: raw.Sig,
			Comm: nullStr(raw.Comm[:]),
		}
		select { case m.exitCh <- e: default: }
	}
}

func (m *Module) readSyscountMap() {
	if m.scObjs.SyscallCount == nil {
		return
	}
	rows := m.scRows[:0]
	for nr := uint32(0); nr < maxSyscalls; nr++ {
		var cnt uint64
		if err := m.scObjs.SyscallCount.Lookup(&nr, &cnt); err != nil || cnt == 0 {
			continue
		}
		var comm [16]byte
		_ = m.scObjs.SyscallComm.Lookup(&nr, &comm)
		rows = append(rows, syscountRow{Nr: nr, Count: cnt, Comm: nullStr(comm[:])})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Count > rows[j].Count })
	if len(rows) > 100 {
		rows = rows[:100]
	}
	m.scRows = rows
	m.rebuildScRows()
}

// ── Update / View ──────────────────────────────────────────────────────

func (m *Module) Update(msg tea.Msg) (modules.Module, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		// Inner = terminal width minus panel border (2). Expand the FILENAME /
		// COMM column on each table so rendered rows fill the panel width.
		inner := msg.Width - 2
		m.execTable.SetColumns(util.FillLastColumn(execCols, inner, 24))
		m.killTable.SetColumns(util.FillLastColumn(killCols, inner, 5))
		m.sigTable.SetColumns(util.FillLastColumn(sigCols, inner, 7))
		// Rebuild rows so the new widths take effect immediately.
		m.ForceRebuildNow()
		return m, nil
	case modules.TickMsg:
		m.TickRate()
		switch m.active {
		case 0:
			m.drainExec()
			if m.NeedsRebuild() { m.rebuildExecRows() }
		case 1:
			m.drainExit()
			if m.NeedsRebuild() { m.rebuildExitRows() }
		case 2:
			m.readSyscountMap()
		case 3:
			m.drainKill()
			if m.NeedsRebuild() { m.rebuildKillRows() }
		case 4:
			m.drainFork()
			if m.NeedsRebuild() { m.rebuildForkRows() }
			m.readForkRate()
		case 5:
			m.drainSig()
			if m.NeedsRebuild() { m.rebuildSigRows() }
		}
	case tea.KeyMsg:
		switch msg.String() {
		case "up", "k":
			m.activeTable().MoveUp(1)
		case "down", "j":
			m.activeTable().MoveDown(1)
		}
	}
	return m, nil
}

func (m *Module) activeTable() *table.Model {
	switch m.active {
	case 0: return &m.execTable
	case 1: return &m.exitTable
	case 2: return &m.scTable
	case 3: return &m.killTable
	case 4: return &m.forkTable
	case 5: return &m.sigTable
	default: return &m.execTable
	}
}

func (m *Module) drainExec() {
	n := 0
	for { select { case e := <-m.execCh: m.execEvts = append(m.execEvts, e); n++; default: goto done } }
done:
	m.AddEvents(uint64(n))
	if len(m.execEvts) > util.MaxEvents() { m.execEvts = m.execEvts[len(m.execEvts)-util.MaxEvents():] }
}

func (m *Module) drainExit() {
	n := 0
	for { select { case e := <-m.exitCh: m.exitEvts = append(m.exitEvts, e); n++; default: goto doneExit } }
doneExit:
	m.AddEvents(uint64(n))
	if len(m.exitEvts) > util.MaxEvents() { m.exitEvts = m.exitEvts[len(m.exitEvts)-util.MaxEvents():] }
}

func (m *Module) drainKill() {
	n := 0
	for { select { case e := <-m.killCh: m.killEvts = append(m.killEvts, e); n++; default: goto doneKill } }
doneKill:
	m.AddEvents(uint64(n))
	if len(m.killEvts) > util.MaxEvents() { m.killEvts = m.killEvts[len(m.killEvts)-util.MaxEvents():] }
}

func (m *Module) drainFork() {
	n := 0
	for { select { case e := <-m.forkCh: m.forkEvts = append(m.forkEvts, e); n++; default: goto doneFork } }
doneFork:
	m.AddEvents(uint64(n))
	if len(m.forkEvts) > util.MaxEvents() { m.forkEvts = m.forkEvts[len(m.forkEvts)-util.MaxEvents():] }
}

func (m *Module) rebuildExecRows() {
	f := m.Filter()
	var rows []table.Row
	now := time.Now()
	for i := len(m.execEvts) - 1; i >= 0; i-- {
		e := m.execEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		if !m.IsPinned(pid) {
			ts = util.FlashTime(e.Time.Format("15:04:05"), now.Sub(e.Time))
		}
		cells := []string{ts, pid, strconv.Itoa(int(e.PPID)), strconv.Itoa(int(e.UID)), e.Comm, tailStr(e.Filename, 48)}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.execTable.SetRows(rows)
}

func (m *Module) rebuildExitRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.exitEvts) - 1; i >= 0; i-- {
		e := m.exitEvts[i]
		cells := []string{e.Time.Format("15:04:05"), strconv.Itoa(int(e.PID)), strconv.Itoa(int(e.PPID)), strconv.Itoa(int(e.ExitCode)), strconv.Itoa(int(e.Signal)), e.Comm}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.exitTable.SetRows(rows)
}

func (m *Module) rebuildScRows() {
	rows := make([]table.Row, len(m.scRows))
	for i, r := range m.scRows {
		rows[i] = table.Row{
			strconv.Itoa(int(r.Nr)),
			strconv.FormatUint(r.Count, 10),
			r.Comm,
		}
	}
	m.scTable.SetRows(rows)
}

func (m *Module) rebuildKillRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.killEvts) - 1; i >= 0; i-- {
		e := m.killEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, strconv.Itoa(int(e.UID)), e.Comm, strconv.Itoa(int(e.Tpid)), strconv.Itoa(int(e.Sig)), strconv.Itoa(int(e.Ret))}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.killTable.SetRows(rows)
}

func (m *Module) rebuildForkRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.forkEvts) - 1; i >= 0; i-- {
		e := m.forkEvts[i]
		cells := []string{e.Time.Format("15:04:05"), strconv.Itoa(int(e.PID)), strconv.Itoa(int(e.PPID)), e.Comm}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.forkTable.SetRows(rows)
}

func (m *Module) drainSig() {
	n := 0
	for { select { case e := <-m.sigCh: m.sigEvts = append(m.sigEvts, e); n++; default: goto doneSig } }
doneSig:
	m.AddEvents(uint64(n))
	if len(m.sigEvts) > util.MaxEvents() { m.sigEvts = m.sigEvts[len(m.sigEvts)-util.MaxEvents():] }
}

func (m *Module) rebuildSigRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.sigEvts) - 1; i >= 0; i-- {
		e := m.sigEvts[i]
		res := "OK"
		if e.Result != 0 { res = strconv.Itoa(int(e.Result)) }
		pid := strconv.Itoa(int(e.Spid))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, e.Scomm, strconv.Itoa(int(e.Tpid)), e.Tcomm, strconv.Itoa(int(e.Sig)), res}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.sigTable.SetRows(rows)
}

func (m *Module) View(width, height int) string {
	if m.errStr != "" {
		return util.ErrView(m.errStr)
	}
	switch m.active {
	case 0:
		hdr := util.SectionHeader(fmt.Sprintf("Process Executions  (%d captured)", len(m.execEvts)))
		m.execTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.execTable.View(), util.HLPin, util.HLFlash, util.HLTimestamp, util.HLPath)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 1:
		hdr := util.SectionHeader(fmt.Sprintf("Process Exits  (%d captured)", len(m.exitEvts)))
		m.exitTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.exitTable.View(), util.HLTimestamp)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 2:
		hdr := util.SectionHeader(fmt.Sprintf("Syscall Counts  (%d active)", len(m.scRows)))
		m.scTable.SetHeight(height - 4)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, m.scTable.View())
	case 3:
		hdr := util.SectionHeader(fmt.Sprintf("Kill Signal Events  (%d captured)", len(m.killEvts)))
		m.killTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.killTable.View(), util.HLPin, util.HLTimestamp, util.HLSignal)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 4:
		hdr := util.SectionHeader(fmt.Sprintf("Process Forks  (%d captured, %d total)", len(m.forkEvts), m.forkRate))
		m.forkTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.forkTable.View(), util.HLTimestamp)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 5:
		hdr := util.SectionHeader(fmt.Sprintf("Signal Events  (%d captured)", len(m.sigEvts)))
		m.sigTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.sigTable.View(), util.HLPin, util.HLTimestamp, util.HLSignal)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	default:
		return util.MockView(m.SubTabs()[m.active].Label)
	}
}

func (m *Module) Keys() []modules.KeyBinding {
	return []modules.KeyBinding{{Key: "↑↓/jk", Help: "scroll"}}
}

func (m *Module) SubTabs() []modules.SubTabInfo {
	return []modules.SubTabInfo{
		{Label: "execsnoop", Live: true, Count: len(m.execEvts)},
		{Label: "exitsnoop", Live: true, Count: len(m.exitEvts)},
		{Label: "syscount",  Live: true, Count: -1},
		{Label: "killsnoop", Live: true, Count: len(m.killEvts)},
		{Label: "pidpersec", Live: true, Count: -1},
		{Label: "sigsnoop",  Live: true, Count: len(m.sigEvts)},
	}
}

func (m *Module) ExportRows() ([]string, [][]string) {
	switch m.active {
	case 0:
		hdr := []string{"TIME", "PID", "PPID", "UID", "COMM", "FILENAME"}
		var rows [][]string
		for _, e := range m.execEvts {
			rows = append(rows, []string{e.Time.Format(time.RFC3339), strconv.Itoa(int(e.PID)), strconv.Itoa(int(e.PPID)), strconv.Itoa(int(e.UID)), e.Comm, e.Filename})
		}
		return hdr, rows
	case 3:
		hdr := []string{"TIME", "PID", "UID", "COMM", "TPID", "SIG", "RET"}
		var rows [][]string
		for _, e := range m.killEvts {
			rows = append(rows, []string{e.Time.Format(time.RFC3339), strconv.Itoa(int(e.PID)), strconv.Itoa(int(e.UID)), e.Comm, strconv.Itoa(int(e.Tpid)), strconv.Itoa(int(e.Sig)), strconv.Itoa(int(e.Ret))})
		}
		return hdr, rows
	}
	return nil, nil
}

// SelectedPID returns the PID from the active subtab's selected row.
// All exec subtabs put PID at column 1 except syscount (NR) which returns "".
func (m *Module) SelectedPID() string {
	if m.active == 2 { // syscount has no PID column
		return ""
	}
	tbl := m.activeTable()
	rows := tbl.Rows()
	sel := tbl.Cursor()
	if sel < 0 || sel >= len(rows) || len(rows[sel]) < 2 {
		return ""
	}
	return rows[sel][1]
}

func (m *Module) SelectedDetail() string {
	tbl := m.activeTable()
	rows := tbl.Rows()
	sel  := tbl.Cursor()
	if sel < 0 || sel >= len(rows) { return "" }
	row  := rows[sel]
	cols := m.SubTabs()[m.active].Label
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Tool: %s\n\n", cols))
	headers := [][]string{
		{"TIME","PID","PPID","UID","COMM","FILENAME"},
		{"TIME","PID","PPID","CODE","SIG","COMM"},
		{"NR","COUNT","COMM"},
		{"TIME","PID","UID","COMM","TPID","SIG","RET"},
		{"TIME","PID","PPID","COMM"},
		{"TIME","SPID","SCOMM","TPID","TCOMM","SIG","RESULT"},
	}
	hdrs := headers[m.active]
	for i, v := range row {
		lbl := "?"
		if i < len(hdrs) { lbl = hdrs[i] }
		sb.WriteString(fmt.Sprintf("  %-12s %s\n", lbl+":", v))
	}
	return sb.String()
}

// ── helpers ────────────────────────────────────────────────────────────

func nullStr(b []byte) string {
	for i, c := range b { if c == 0 { return string(b[:i]) } }
	return string(b)
}

func tailStr(s string, n int) string {
	if len(s) <= n { return s }
	return "…" + s[len(s)-n+1:]
}
