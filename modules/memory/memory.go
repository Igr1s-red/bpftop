package memory

import (
	"bufio"
	"fmt"
	"os"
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


// oomEventC matches struct oom_event in oom_bpf.c (40 bytes).
type oomEventC struct {
	Fpid  uint32
	Vpid  uint32
	Fcomm [16]byte
	Vcomm [16]byte
}

type oomEvt struct {
	Time  time.Time
	Fpid  uint32
	Vpid  uint32
	Fcomm string
	Vcomm string
}

// drsnoopEventC matches struct dr_event in drsnoop_bpf.c (32 bytes).
// u32 pid,uid (0-7), u64 lat_us (8-15), u8[16] comm (16-31).
type drsnoopEventC struct {
	Pid   uint32
	Uid   uint32
	LatUs uint64
	Comm  [16]byte
}

type drsnoopEvt struct {
	Time  time.Time
	PID   uint32
	UID   uint32
	LatUs uint64
	Comm  string
}

// shmEventC matches struct shm_event in shmsnoop_bpf.c (56 bytes).
// u32 pid,uid (0-7), s64 id_or_ret (8-15), u64 size (16-23), u64 addr (24-31),
// u32 shmflg (32-35), u8 op (36), u8[16] comm (37-52), u8[3] pad (53-55).
type shmEventC struct {
	Pid     uint32
	Uid     uint32
	IdOrRet int64
	Size    uint64
	Addr    uint64
	Shmflg  uint32
	Op      uint8
	Comm    [16]byte
	Pad     [3]byte
}

type shmEvt struct {
	Time    time.Time
	PID     uint32
	UID     uint32
	Op      string
	IdOrRet int64
	Size    uint64
	Comm    string
}

// ── Module ─────────────────────────────────────────────────────────────

type swapinRow struct {
	PID   uint32
	Count uint64
	Comm  string
}

var swapinCols = []table.Column{
	{Title: "PID", Width: 8},
	{Title: "COMM", Width: 16},
	{Title: "SWAP-INS", Width: 12},
}

type Module struct {
	active int // 0=oomkill, 1=memleak, 2=slabtop, 3=shmsnoop, 4=drsnoop, 5=swapin

	objs OomObjects
	kp   link.Link
	rb   *ringbuf.Reader
	ch   chan oomEvt
	evts []oomEvt
	tbl  table.Model

	shmObjs  ShmsnoopObjects
	shmTps   [5]link.Link
	shmRb    *ringbuf.Reader
	shmCh    chan shmEvt
	shmEvts  []shmEvt
	shmTable table.Model

	drObjs  DrsnoopObjects
	drTps   [2]link.Link
	drRb    *ringbuf.Reader
	drCh    chan drsnoopEvt
	drEvts  []drsnoopEvt
	drTable table.Model

	slabTable table.Model

	mlObjs  MemleakObjects
	mlTp    link.Link
	mlTable table.Model

	swObjs  SwapinObjects
	swKp    link.Link
	swRows  []swapinRow
	swTable table.Model

	util.ModuleBase
	errStr   string
	attached bool
}

var oomCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "KILLER PID", Width: 11},
	{Title: "KILLER", Width: 16},
	{Title: "VICTIM PID", Width: 11},
	{Title: "VICTIM", Width: 16},
}

var drsnoopCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "UID", Width: 5},
	{Title: "LAT(ms)", Width: 9},
	{Title: "COMM", Width: 16},
}

var memleakCols = []table.Column{
	{Title: "CALL_SITE", Width: 18},
	{Title: "TOTAL_KB", Width: 10},
	{Title: "COUNT", Width: 8},
}

var slabCols = []table.Column{
	{Title: "NAME", Width: 24},
	{Title: "ACTIVE_OBJ", Width: 11},
	{Title: "NUM_OBJ", Width: 8},
	{Title: "OBJ_SIZE", Width: 9},
	{Title: "CACHE_SIZE", Width: 12},
}

var shmCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "UID", Width: 5},
	{Title: "OP", Width: 8},
	{Title: "ID/RET", Width: 10},
	{Title: "SIZE", Width: 10},
	{Title: "COMM", Width: 16},
}

func New() *Module {
	return &Module{
		ch:       make(chan oomEvt, 200),
		tbl:      util.NewTable(oomCols),
		shmCh:    make(chan shmEvt, 2000),
		shmTable: util.NewTable(shmCols),
		drCh:      make(chan drsnoopEvt, 500),
		drTable:   util.NewTable(drsnoopCols),
		slabTable: util.NewTable(slabCols),
		mlTable:   util.NewTable(memleakCols),
		swTable:   util.NewTable(swapinCols),
	}
}

func (m *Module) Name() string     { return "memory" }
func (m *Module) TabLabel() string { return "  Mem  " }

func (m *Module) SubTabs() []modules.SubTabInfo {
	return []modules.SubTabInfo{
		{Label: "oomkill",  Live: true, Count: len(m.evts)},
		{Label: "memleak",  Live: true, Count: -1},
		{Label: "slabtop",  Live: true, Count: -1},
		{Label: "shmsnoop", Live: true, Count: len(m.shmEvts)},
		{Label: "drsnoop",  Live: true, Count: len(m.drEvts)},
		{Label: "swapin",   Live: true, Count: len(m.swRows)},
	}
}

func (m *Module) ActiveSubTab() int { return m.active }
func (m *Module) SelectSubTab(i int) error {
	if i == m.active || i < 0 || i > 5 {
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
	case 0: return m.attachOom()
	case 1: return m.attachMemleak()
	case 3: return m.attachShmsnoop()
	case 4: return m.attachDrsnoop()
	case 5: return m.attachSwapin()
	}
	return nil
}

func (m *Module) detachActive() {
	switch m.active {
	case 0: m.detachOom()
	case 1: m.detachMemleak()
	case 3: m.detachShmsnoop()
	case 4: m.detachDrsnoop()
	case 5: m.detachSwapin()
	}
}

// ── oomkill ────────────────────────────────────────────────────────────

func (m *Module) attachOom() error {
	if err := LoadOomObjects(&m.objs, nil); err != nil {
		m.errStr = err.Error()
		return err
	}
	kp, err := link.Kprobe("oom_kill_process", m.objs.OomKillProcess, nil)
	if err != nil {
		m.objs.Close()
		m.errStr = err.Error()
		return err
	}
	m.kp = kp
	rb, err := ringbuf.NewReader(m.objs.Rb)
	if err != nil {
		kp.Close()
		m.objs.Close()
		m.errStr = err.Error()
		return err
	}
	m.rb = rb
	go m.readOom()
	return nil
}

func (m *Module) detachOom() {
	if m.rb != nil { m.rb.Close(); m.rb = nil }
	if m.kp != nil { m.kp.Close(); m.kp = nil }
	m.objs.Close()
	m.errStr = ""
}

func (m *Module) readOom() {
	sz := int(unsafe.Sizeof(oomEventC{}))
	for {
		rec, err := m.rb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*oomEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := oomEvt{
			Time:  time.Now(),
			Fpid:  raw.Fpid,
			Vpid:  raw.Vpid,
			Fcomm: nullStr(raw.Fcomm[:]),
			Vcomm: nullStr(raw.Vcomm[:]),
		}
		select { case m.ch <- e: default: }
	}
}

// ── shmsnoop ───────────────────────────────────────────────────────────

var shmOpNames = [4]string{"shmget", "shmat", "shmdt", "shmctl"}

func shmOpName(op uint8) string {
	if int(op) < len(shmOpNames) {
		return shmOpNames[op]
	}
	return fmt.Sprintf("op%d", op)
}

func (m *Module) attachShmsnoop() error {
	if err := LoadShmsnoopObjects(&m.shmObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk0, err := link.Tracepoint("syscalls", "sys_enter_shmget", m.shmObjs.EnterShmget, nil)
	if err != nil { m.shmObjs.Close(); m.errStr = err.Error(); return err }
	m.shmTps[0] = lnk0

	lnk1, err := link.Tracepoint("syscalls", "sys_exit_shmget", m.shmObjs.ExitShmget, nil)
	if err != nil { lnk0.Close(); m.shmObjs.Close(); m.errStr = err.Error(); return err }
	m.shmTps[1] = lnk1

	lnk2, err := link.Tracepoint("syscalls", "sys_enter_shmat", m.shmObjs.EnterShmat, nil)
	if err != nil { lnk0.Close(); lnk1.Close(); m.shmObjs.Close(); m.errStr = err.Error(); return err }
	m.shmTps[2] = lnk2

	lnk3, err := link.Tracepoint("syscalls", "sys_exit_shmat", m.shmObjs.ExitShmat, nil)
	if err != nil {
		lnk0.Close(); lnk1.Close(); lnk2.Close()
		m.shmObjs.Close(); m.errStr = err.Error(); return err
	}
	m.shmTps[3] = lnk3

	lnk4, err := link.Tracepoint("syscalls", "sys_enter_shmdt", m.shmObjs.EnterShmdt, nil)
	if err != nil {
		lnk0.Close(); lnk1.Close(); lnk2.Close(); lnk3.Close()
		m.shmObjs.Close(); m.errStr = err.Error(); return err
	}
	m.shmTps[4] = lnk4

	rb, err := ringbuf.NewReader(m.shmObjs.Rb)
	if err != nil {
		for i := range m.shmTps { if m.shmTps[i] != nil { m.shmTps[i].Close(); m.shmTps[i] = nil } }
		m.shmObjs.Close(); m.errStr = err.Error(); return err
	}
	m.shmRb = rb; m.errStr = ""; go m.readShmsnoop(); return nil
}

func (m *Module) detachShmsnoop() {
	if m.shmRb != nil { m.shmRb.Close(); m.shmRb = nil }
	for i := range m.shmTps { if m.shmTps[i] != nil { m.shmTps[i].Close(); m.shmTps[i] = nil } }
	m.shmObjs.Close(); m.errStr = ""
}

func (m *Module) readShmsnoop() {
	sz := int(unsafe.Sizeof(shmEventC{}))
	for {
		rec, err := m.shmRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*shmEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := shmEvt{
			Time:    time.Now(),
			PID:     raw.Pid,
			UID:     raw.Uid,
			Op:      shmOpName(raw.Op),
			IdOrRet: raw.IdOrRet,
			Size:    raw.Size,
			Comm:    nullStr(raw.Comm[:]),
		}
		select { case m.shmCh <- e: default: }
	}
}

func (m *Module) drainShm() {
	n := 0
	for { select { case e := <-m.shmCh: m.shmEvts = append(m.shmEvts, e); n++; default: goto doneShm } }
doneShm:
	m.AddEvents(uint64(n))
	if len(m.shmEvts) > util.MaxEvents() { m.shmEvts = m.shmEvts[len(m.shmEvts)-util.MaxEvents():] }
}

func (m *Module) rebuildShmRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.shmEvts) - 1; i >= 0; i-- {
		e := m.shmEvts[i]
		cells := []string{e.Time.Format("15:04:05"), strconv.Itoa(int(e.PID)), strconv.Itoa(int(e.UID)), e.Op, strconv.FormatInt(e.IdOrRet, 10), strconv.FormatUint(e.Size, 10), e.Comm}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.shmTable.SetRows(rows)
}

// ── drsnoop ────────────────────────────────────────────────────────────

func (m *Module) attachDrsnoop() error {
	if err := LoadDrsnoopObjects(&m.drObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk0, err := link.Tracepoint("vmscan", "mm_vmscan_direct_reclaim_begin", m.drObjs.HandleDrBegin, nil)
	if err != nil { m.drObjs.Close(); m.errStr = err.Error(); return err }
	m.drTps[0] = lnk0
	lnk1, err := link.Tracepoint("vmscan", "mm_vmscan_direct_reclaim_end", m.drObjs.HandleDrEnd, nil)
	if err != nil { lnk0.Close(); m.drObjs.Close(); m.errStr = err.Error(); return err }
	m.drTps[1] = lnk1
	rb, err := ringbuf.NewReader(m.drObjs.Rb)
	if err != nil {
		lnk0.Close(); lnk1.Close(); m.drObjs.Close(); m.errStr = err.Error(); return err
	}
	m.drRb = rb; m.errStr = ""; go m.readDrsnoop(); return nil
}

func (m *Module) detachDrsnoop() {
	if m.drRb != nil { m.drRb.Close(); m.drRb = nil }
	for i := range m.drTps { if m.drTps[i] != nil { m.drTps[i].Close(); m.drTps[i] = nil } }
	m.drObjs.Close(); m.errStr = ""
}

func (m *Module) readDrsnoop() {
	sz := int(unsafe.Sizeof(drsnoopEventC{}))
	for {
		rec, err := m.drRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*drsnoopEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := drsnoopEvt{
			Time: time.Now(), PID: raw.Pid, UID: raw.Uid,
			LatUs: raw.LatUs, Comm: nullStr(raw.Comm[:]),
		}
		select { case m.drCh <- e: default: }
	}
}

func (m *Module) drainDrsnoop() {
	n := 0
	for { select { case e := <-m.drCh: m.drEvts = append(m.drEvts, e); n++; default: goto doneDr } }
doneDr:
	m.AddEvents(uint64(n))
	if len(m.drEvts) > util.MaxEvents() { m.drEvts = m.drEvts[len(m.drEvts)-util.MaxEvents():] }
}

func (m *Module) rebuildDrsnoopRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.drEvts) - 1; i >= 0; i-- {
		e := m.drEvts[i]
		cells := []string{e.Time.Format("15:04:05"), strconv.Itoa(int(e.PID)), strconv.Itoa(int(e.UID)), fmt.Sprintf("%.2f", float64(e.LatUs)/1000), e.Comm}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.drTable.SetRows(rows)
}

// ── memleak ────────────────────────────────────────────────────────────

func (m *Module) attachMemleak() error {
	if err := LoadMemleakObjects(&m.mlObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk, err := link.Tracepoint("kmem", "kmalloc", m.mlObjs.HandleKmalloc, nil)
	if err != nil { m.mlObjs.Close(); m.errStr = err.Error(); return err }
	m.mlTp = lnk; m.errStr = ""; return nil
}

func (m *Module) detachMemleak() {
	if m.mlTp != nil { m.mlTp.Close(); m.mlTp = nil }
	m.mlObjs.Close(); m.errStr = ""
}

func (m *Module) readMemleak() {
	if m.mlObjs.Sites == nil { return }

	type siteEntry struct {
		CallSite   uint64
		TotalBytes uint64
		Count      uint64
	}

	var entries []siteEntry
	var key uint64
	var val MemleakAllocSite
	iter := m.mlObjs.Sites.Iterate()
	for iter.Next(&key, &val) {
		entries = append(entries, siteEntry{key, val.TotalBytes, val.Count})
	}
	// Sort by total bytes descending
	for i := 1; i < len(entries); i++ {
		for j := i; j > 0 && entries[j].TotalBytes > entries[j-1].TotalBytes; j-- {
			entries[j], entries[j-1] = entries[j-1], entries[j]
		}
	}
	const maxTop = 30
	if len(entries) > maxTop { entries = entries[:maxTop] }
	rows := make([]table.Row, len(entries))
	for i, e := range entries {
		rows[i] = table.Row{
			fmt.Sprintf("0x%x", e.CallSite),
			strconv.FormatUint(e.TotalBytes/1024, 10),
			strconv.FormatUint(e.Count, 10),
		}
	}
	m.mlTable.SetRows(rows)
}

// ── slabtop ────────────────────────────────────────────────────────────

func (m *Module) readSlabtop() {
	f, err := os.Open("/proc/slabinfo")
	if err != nil { return }
	defer f.Close()

	type entry struct {
		name      string
		activeObj uint64
		numObj    uint64
		objSize   uint64
		pagesSlab uint64
		numSlabs  uint64
	}

	var entries []entry
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "slabinfo") { continue }
		// Format: name active_objs num_objs objsize objperslab pagesperslab : tunables ... : slabdata active_slabs num_slabs ...
		fields := strings.Fields(line)
		if len(fields) < 15 { continue }
		activeObj, _ := strconv.ParseUint(fields[1], 10, 64)
		numObj,    _ := strconv.ParseUint(fields[2], 10, 64)
		objSize,   _ := strconv.ParseUint(fields[3], 10, 64)
		pagesSlab, _ := strconv.ParseUint(fields[5], 10, 64)
		numSlabs,  _ := strconv.ParseUint(fields[14], 10, 64)
		entries = append(entries, entry{fields[0], activeObj, numObj, objSize, pagesSlab, numSlabs})
	}

	// Sort by cache size descending (insertion sort)
	for i := 1; i < len(entries); i++ {
		for j := i; j > 0; j-- {
			si := entries[j].numSlabs * entries[j].pagesSlab * 4096
			sj := entries[j-1].numSlabs * entries[j-1].pagesSlab * 4096
			if si > sj { entries[j], entries[j-1] = entries[j-1], entries[j] } else { break }
		}
	}

	rows := make([]table.Row, len(entries))
	for i, e := range entries {
		cacheKB := e.numSlabs * e.pagesSlab * 4096 / 1024
		rows[i] = table.Row{
			e.name,
			strconv.FormatUint(e.activeObj, 10),
			strconv.FormatUint(e.numObj, 10),
			fmt.Sprintf("%d B", e.objSize),
			fmt.Sprintf("%d KB", cacheKB),
		}
	}
	m.slabTable.SetRows(rows)
}

// ── swapin ─────────────────────────────────────────────────────────────

func (m *Module) attachSwapin() error {
	if err := LoadSwapinObjects(&m.swObjs, nil); err != nil {
		m.errStr = "swapin load: " + err.Error(); return err
	}
	kp, err := link.Kprobe("swap_read_folio", m.swObjs.DoSwapin, nil)
	if err != nil { m.swObjs.Close(); m.errStr = err.Error(); return err }
	m.swKp = kp; m.errStr = ""; return nil
}

func (m *Module) detachSwapin() {
	if m.swKp != nil { m.swKp.Close(); m.swKp = nil }
	m.swObjs.Close(); m.errStr = ""
}

func (m *Module) readSwapin() {
	if m.swObjs.SwapCounts == nil { return }
	rows := m.swRows[:0]
	var pid uint32
	var count uint64
	iter := m.swObjs.SwapCounts.Iterate()
	for iter.Next(&pid, &count) {
		var cv struct{ Comm [16]byte }
		_ = m.swObjs.SwapComms.Lookup(&pid, &cv)
		rows = append(rows, swapinRow{PID: pid, Count: count, Comm: nullStr(cv.Comm[:])})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Count > rows[j].Count })
	if len(rows) > 100 { rows = rows[:100] }
	m.swRows = rows
	tableRows := make([]table.Row, len(rows))
	for i, r := range rows {
		tableRows[i] = table.Row{
			strconv.Itoa(int(r.PID)), r.Comm,
			strconv.FormatUint(r.Count, 10),
		}
	}
	m.swTable.SetRows(tableRows)
}

// ── Update / View ──────────────────────────────────────────────────────

func (m *Module) ExportRows() ([]string, [][]string) {
	switch m.active {
	case 0:
		hdr := []string{"TIME","KILLER_PID","KILLER","VICTIM_PID","VICTIM"}
		var rows [][]string
		for _, e := range m.evts { rows = append(rows, []string{e.Time.Format(time.RFC3339), strconv.Itoa(int(e.Fpid)), e.Fcomm, strconv.Itoa(int(e.Vpid)), e.Vcomm}) }
		return hdr, rows
	}
	return nil, nil
}

func (m *Module) Update(msg tea.Msg) (modules.Module, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		inner := msg.Width - 2
		m.tbl.SetColumns(util.FillLastColumn(oomCols, inner, 16))           // VICTIM (comm)
		m.drTable.SetColumns(util.FillLastColumn(drsnoopCols, inner, 16))   // COMM
		m.shmTable.SetColumns(util.FillLastColumn(shmCols, inner, 16))      // COMM
		m.mlTable.SetColumns(util.FillColumn(memleakCols, 0, inner, 20))    // CALL_SITE
		m.slabTable.SetColumns(util.FillColumn(slabCols, 0, inner, 24))     // NAME
		m.swTable.SetColumns(util.FillColumn(swapinCols, 1, inner, 16))     // COMM
		m.ForceRebuildNow()
		return m, nil
	case modules.TickMsg:
		m.TickRate()
		switch m.active {
		case 0:
			m.drain()
			if m.NeedsRebuild() { m.rebuildRows() }
		case 1:
			m.readMemleak()
		case 2:
			m.readSlabtop()
		case 3:
			m.drainShm()
			if m.NeedsRebuild() { m.rebuildShmRows() }
		case 4:
			m.drainDrsnoop()
			if m.NeedsRebuild() { m.rebuildDrsnoopRows() }
		case 5:
			m.readSwapin()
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
	case 1: return &m.mlTable
	case 2: return &m.slabTable
	case 3: return &m.shmTable
	case 4: return &m.drTable
	case 5: return &m.swTable
	default: return &m.tbl
	}
}

func (m *Module) drain() {
	n := 0
	for { select { case e := <-m.ch: m.evts = append(m.evts, e); n++; default: goto doneOom } }
doneOom:
	m.AddEvents(uint64(n))
	if len(m.evts) > util.MaxEvents() { m.evts = m.evts[len(m.evts)-util.MaxEvents():] }
}

func (m *Module) rebuildRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.evts) - 1; i >= 0; i-- {
		e := m.evts[i]
		cells := []string{e.Time.Format("15:04:05"), strconv.Itoa(int(e.Fpid)), e.Fcomm, strconv.Itoa(int(e.Vpid)), e.Vcomm}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.tbl.SetRows(rows)
}

func (m *Module) View(width, height int) string {
	if m.errStr != "" {
		return util.ErrView(m.errStr)
	}
	switch m.active {
	case 0:
		hdr := util.SectionHeader(fmt.Sprintf("OOM Kills  (%d captured)", len(m.evts)))
		m.tbl.SetHeight(height - 4)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, m.tbl.View())
	case 1:
		hdr := util.SectionHeader(fmt.Sprintf("Kernel kmalloc Hot-Paths  (%d callers)", len(m.mlTable.Rows())))
		m.mlTable.SetHeight(height - 4)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, m.mlTable.View())
	case 2:
		hdr := util.SectionHeader(fmt.Sprintf("Kernel Slab Cache  (%d entries)", len(m.slabTable.Rows())))
		m.slabTable.SetHeight(height - 4)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, m.slabTable.View())
	case 3:
		hdr := util.SectionHeader(fmt.Sprintf("Shared Memory Operations  (%d events)", len(m.shmEvts)))
		m.shmTable.SetHeight(height - 4)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, m.shmTable.View())
	case 4:
		hdr := util.SectionHeader(fmt.Sprintf("Direct Reclaim Events  (%d captured)", len(m.drEvts)))
		m.drTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.drTable.View(), util.HLTimestamp)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 5:
		hdr := util.SectionHeader(fmt.Sprintf("Swap Page-In  (%d processes)", len(m.swRows)))
		m.swTable.SetHeight(height - 4)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, m.swTable.View())
	default:
		return util.MockView(m.SubTabs()[m.active].Label)
	}
}

func (m *Module) Keys() []modules.KeyBinding {
	return []modules.KeyBinding{{Key: "↑↓/jk", Help: "scroll"}}
}

// ── helpers ────────────────────────────────────────────────────────────

func nullStr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
