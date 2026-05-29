package disk

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/charmbracelet/bubbles/table"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/bpftop/bpftop/modules"
	"github.com/bpftop/bpftop/modules/util"
)


// biosnoopEventC matches struct bio_event in biosnoop_bpf.c (48 bytes).
type biosnoopEventC struct {
	Pid    uint32
	Dev    uint32
	Len    uint32
	Rwflag uint32
	Comm   [16]byte
	Sector uint64
	LatUs  uint64
}

type biosnoopEvt struct {
	Time   time.Time
	PID    uint32
	Dev    string
	Len    uint32
	RW     string
	Comm   string
	Sector uint64
	LatUs  uint64
}

// mdflushEventC matches struct mdflush_event in mdflush_bpf.c (56 bytes).
type mdflushEventC struct {
	Pid     uint32
	Uid     uint32
	Comm    [16]byte
	Devname [32]byte
}

type mdflushEvt struct {
	Time time.Time
	PID  uint32
	UID  uint32
	Comm string
}

// writebackEventC matches struct writeback_event in writeback_bpf.c (48 bytes).
// u8[32] name (0-31), int64 nr_pages (32-39), u8 type (40), u8[7] pad (41-47).
type writebackEventC struct {
	Name    [32]byte
	NrPages int64
	Type    uint8
	Pad     [7]byte
}

type writebackEvt struct {
	Time    time.Time
	Name    string
	NrPages int64
	Type    string
}

// ── Module ─────────────────────────────────────────────────────────────

type biotopEntry struct {
	PID        uint32
	ReadBytes  uint64
	WriteBytes uint64
	ReadCount  uint64
	WriteCount uint64
	Comm       string
}

type Module struct {
	// 0=biolatency, 1=biosnoop, 2=biotop, 3=mdflush, 4=ext4dist, 5=xfsdist, 6=bitesize, 7=writeback
	active int

	bioObjs   BioObjects
	bioLinks  [2]link.Link
	histRead  [util.HistSlots]uint64
	histWrite [util.HistSlots]uint64

	snoopObjs  BiosnoopObjects
	snoopLinks [2]link.Link
	snoopRb    *ringbuf.Reader
	snoopCh    chan biosnoopEvt
	snoopEvts  []biosnoopEvt
	snoopTable table.Model

	btObjs  BiotopObjects
	btLinks [2]link.Link
	btTable table.Model

	mdObjs  MdflushObjects
	mdLink  link.Link
	mdRb    *ringbuf.Reader
	mdCh    chan mdflushEvt
	mdEvts  []mdflushEvt
	mdTable table.Model

	e4Objs   Ext4distObjects
	e4Links  [8]link.Link
	e4Read   [util.HistSlots]uint64
	e4Write  [util.HistSlots]uint64
	e4Open   [util.HistSlots]uint64
	e4Fsync  [util.HistSlots]uint64

	xfsObjs   XfsdistObjects
	xfsLinks  [8]link.Link
	xfsRead   [util.HistSlots]uint64
	xfsWrite  [util.HistSlots]uint64
	xfsOpen   [util.HistSlots]uint64
	xfsFsync  [util.HistSlots]uint64

	bsObjs       BitesizeObjects
	bsLink       link.Link
	bsReadSizes  [util.HistSlots]uint64
	bsWriteSizes [util.HistSlots]uint64

	wbObjs  WritebackObjects
	wbTps   [2]link.Link
	wbRb    *ringbuf.Reader
	wbCh    chan writebackEvt
	wbEvts  []writebackEvt
	wbTable table.Model

	bpObjs  BiopatternObjects
	bpLink  link.Link
	bpTable table.Model

	util.ModuleBase
	errStr   string
	attached bool
}

var biosnoopCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "COMM", Width: 14},
	{Title: "DEV", Width: 8},
	{Title: "T", Width: 2},
	{Title: "BYTES", Width: 8},
	{Title: "SECTOR", Width: 12},
	{Title: "LAT(μs)", Width: 10},
}

var biotopCols = []table.Column{
	{Title: "PID", Width: 7},
	{Title: "COMM", Width: 14},
	{Title: "READ_KB", Width: 9},
	{Title: "WRITE_KB", Width: 9},
	{Title: "READS", Width: 7},
	{Title: "WRITES", Width: 7},
}

var mdflushCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "UID", Width: 5},
	{Title: "COMM", Width: 16},
}

var writebackCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "DEV", Width: 20},
	{Title: "PAGES", Width: 10},
	{Title: "TYPE", Width: 8},
}

var biopatternCols = []table.Column{
	{Title: "DEV", Width: 12},
	{Title: "RANDOM", Width: 10},
	{Title: "SEQUENTIAL", Width: 12},
	{Title: "RANDOM%", Width: 9},
}

func New() *Module {
	return &Module{
		snoopCh:    make(chan biosnoopEvt, 2000),
		snoopTable: util.NewTable(biosnoopCols),
		btTable:    util.NewTable(biotopCols),
		mdCh:       make(chan mdflushEvt, 500),
		mdTable:    util.NewTable(mdflushCols),
		wbCh:       make(chan writebackEvt, 1000),
		wbTable:    util.NewTable(writebackCols),
		bpTable:    util.NewTable(biopatternCols),
	}
}

func (m *Module) Name() string     { return "disk" }
func (m *Module) TabLabel() string { return "  Disk  " }

func (m *Module) SubTabs() []modules.SubTabInfo {
	return []modules.SubTabInfo{
		{Label: "biolatency", Live: true, Count: -1},
		{Label: "biosnoop",   Live: true, Count: len(m.snoopEvts)},
		{Label: "biotop",     Live: true, Count: -1},
		{Label: "mdflush",    Live: true, Count: len(m.mdEvts)},
		{Label: "ext4dist",   Live: true, Count: -1},
		{Label: "xfsdist",    Live: true, Count: -1},
		{Label: "bitesize",   Live: true, Count: -1},
		{Label: "writeback",  Live: true, Count: len(m.wbEvts)},
		{Label: "biopattern", Live: true, Count: -1},
	}
}

func (m *Module) ActiveSubTab() int { return m.active }
func (m *Module) SelectSubTab(i int) error {
	if i == m.active || i < 0 || i > 8 {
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
	case 0: return m.attachBio()
	case 1: return m.attachBiosnoop()
	case 2: return m.attachBiotop()
	case 3: return m.attachMdflush()
	case 4: return m.attachExt4dist()
	case 5: return m.attachXfsdist()
	case 6: return m.attachBitesize()
	case 7: return m.attachWriteback()
	case 8: return m.attachBiopattern()
	}
	return nil
}

func (m *Module) detachActive() {
	switch m.active {
	case 0: m.detachBio()
	case 1: m.detachBiosnoop()
	case 2: m.detachBiotop()
	case 3: m.detachMdflush()
	case 4: m.detachExt4dist()
	case 5: m.detachXfsdist()
	case 6: m.detachBitesize()
	case 7: m.detachWriteback()
	case 8: m.detachBiopattern()
	}
}

// ── biolatency ─────────────────────────────────────────────────────────

func (m *Module) attachBio() error {
	if err := LoadBioObjects(&m.bioObjs, nil); err != nil {
		m.errStr = err.Error()
		return err
	}
	lnk0, err := link.Kprobe("blk_mq_start_request", m.bioObjs.BlkMqStartRequest, nil)
	if err != nil {
		m.bioObjs.Close()
		m.errStr = err.Error()
		return err
	}
	lnk1, err := link.Kprobe("blk_mq_end_request", m.bioObjs.BlkMqEndRequest, nil)
	if err != nil {
		lnk0.Close()
		m.bioObjs.Close()
		m.errStr = err.Error()
		return err
	}
	m.bioLinks[0], m.bioLinks[1] = lnk0, lnk1
	m.errStr = ""
	return nil
}

func (m *Module) detachBio() {
	for i := range m.bioLinks {
		if m.bioLinks[i] != nil { m.bioLinks[i].Close(); m.bioLinks[i] = nil }
	}
	m.bioObjs.Close()
	m.errStr = ""
}

func (m *Module) readHists() {
	if m.bioObjs.HistRead == nil {
		return
	}
	for i := uint32(0); i < util.HistSlots; i++ {
		var val uint64
		_ = m.bioObjs.HistRead.Lookup(&i, &val)
		m.histRead[i] = val
	}
	for i := uint32(0); i < util.HistSlots; i++ {
		var val uint64
		_ = m.bioObjs.HistWrite.Lookup(&i, &val)
		m.histWrite[i] = val
	}
}

// ── biosnoop ───────────────────────────────────────────────────────────

func (m *Module) attachBiosnoop() error {
	if err := LoadBiosnoopObjects(&m.snoopObjs, nil); err != nil {
		m.errStr = err.Error()
		return err
	}
	lnk0, err := link.Kprobe("blk_mq_start_request", m.snoopObjs.BlkMqStartRequest, nil)
	if err != nil {
		m.snoopObjs.Close()
		m.errStr = err.Error()
		return err
	}
	lnk1, err := link.Kprobe("blk_mq_end_request", m.snoopObjs.BlkMqEndRequest, nil)
	if err != nil {
		lnk0.Close()
		m.snoopObjs.Close()
		m.errStr = err.Error()
		return err
	}
	m.snoopLinks[0], m.snoopLinks[1] = lnk0, lnk1
	rb, err := ringbuf.NewReader(m.snoopObjs.Rb)
	if err != nil {
		lnk0.Close(); lnk1.Close()
		m.snoopObjs.Close()
		m.errStr = err.Error()
		return err
	}
	m.snoopRb = rb
	m.errStr = ""
	go m.readBiosnoop()
	return nil
}

func (m *Module) detachBiosnoop() {
	if m.snoopRb != nil { m.snoopRb.Close(); m.snoopRb = nil }
	for i := range m.snoopLinks {
		if m.snoopLinks[i] != nil { m.snoopLinks[i].Close(); m.snoopLinks[i] = nil }
	}
	m.snoopObjs.Close()
	m.errStr = ""
}

func (m *Module) readBiosnoop() {
	sz := int(unsafe.Sizeof(biosnoopEventC{}))
	for {
		rec, err := m.snoopRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*biosnoopEventC)(unsafe.Pointer(&rec.RawSample[0]))
		major := raw.Dev >> 20
		minor := raw.Dev & 0xFFFFF
		rw := "R"
		if raw.Rwflag != 0 { rw = "W" }
		e := biosnoopEvt{
			Time:   time.Now(),
			PID:    raw.Pid,
			Dev:    fmt.Sprintf("%d:%d", major, minor),
			Len:    raw.Len,
			RW:     rw,
			Comm:   nullStr(raw.Comm[:]),
			Sector: raw.Sector,
			LatUs:  raw.LatUs,
		}
		select { case m.snoopCh <- e: default: }
	}
}

func (m *Module) drainBiosnoop() {
	n := 0
	for { select { case e := <-m.snoopCh: m.snoopEvts = append(m.snoopEvts, e); n++; default: goto doneBsnoop } }
doneBsnoop:
	m.AddEvents(uint64(n))
	if len(m.snoopEvts) > util.MaxEvents() { m.snoopEvts = m.snoopEvts[len(m.snoopEvts)-util.MaxEvents():] }
}

func (m *Module) rebuildBiosnoopRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.snoopEvts) - 1; i >= 0; i-- {
		e := m.snoopEvts[i]
		cells := []string{e.Time.Format("15:04:05"), strconv.Itoa(int(e.PID)), e.Comm, e.Dev, e.RW, strconv.Itoa(int(e.Len)), strconv.FormatUint(e.Sector, 10), strconv.FormatUint(e.LatUs, 10)}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.snoopTable.SetRows(rows)
}

// ── biotop ─────────────────────────────────────────────────────────────

func (m *Module) attachBiotop() error {
	if err := LoadBiotopObjects(&m.btObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk0, err := link.Kprobe("blk_mq_start_request", m.btObjs.BiotopStart, nil)
	if err != nil { m.btObjs.Close(); m.errStr = err.Error(); return err }
	m.btLinks[0] = lnk0
	lnk1, err := link.Kprobe("blk_mq_end_request", m.btObjs.BiotopEnd, nil)
	if err != nil { lnk0.Close(); m.btObjs.Close(); m.errStr = err.Error(); return err }
	m.btLinks[1] = lnk1
	m.errStr = ""; return nil
}

func (m *Module) detachBiotop() {
	for i := range m.btLinks {
		if m.btLinks[i] != nil { m.btLinks[i].Close(); m.btLinks[i] = nil }
	}
	m.btObjs.Close(); m.errStr = ""
}

func (m *Module) readBiotop() {
	if m.btObjs.Stats == nil { return }
	var entries []biotopEntry
	var key uint32
	var val BiotopBiotopStat
	iter := m.btObjs.Stats.Iterate()
	for iter.Next(&key, &val) {
		entries = append(entries, biotopEntry{
			PID: key, ReadBytes: val.ReadBytes, WriteBytes: val.WriteBytes,
			ReadCount: val.ReadCount, WriteCount: val.WriteCount,
			Comm: nullStr(val.Comm[:]),
		})
	}
	for i := 1; i < len(entries); i++ {
		for j := i; j > 0 && (entries[j].ReadBytes+entries[j].WriteBytes) > (entries[j-1].ReadBytes+entries[j-1].WriteBytes); j-- {
			entries[j], entries[j-1] = entries[j-1], entries[j]
		}
	}
	const maxTop = 20
	if len(entries) > maxTop { entries = entries[:maxTop] }
	rows := make([]table.Row, len(entries))
	for i, e := range entries {
		rows[i] = table.Row{
			strconv.Itoa(int(e.PID)), e.Comm,
			strconv.FormatUint(e.ReadBytes/1024, 10),
			strconv.FormatUint(e.WriteBytes/1024, 10),
			strconv.FormatUint(e.ReadCount, 10),
			strconv.FormatUint(e.WriteCount, 10),
		}
	}
	m.btTable.SetRows(rows)
}

// ── mdflush ────────────────────────────────────────────────────────────

func (m *Module) attachMdflush() error {
	if err := util.RequireKsym("md_flush_request", "load the MD RAID module (modprobe md_mod) or use a RAID array"); err != nil {
		m.errStr = err.Error(); return err
	}
	if err := LoadMdflushObjects(&m.mdObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk, err := link.Kprobe("md_flush_request", m.mdObjs.MdFlushRequest, nil)
	if err != nil {
		m.mdObjs.Close(); m.errStr = err.Error(); return err
	}
	m.mdLink = lnk
	rb, err := ringbuf.NewReader(m.mdObjs.Rb)
	if err != nil {
		lnk.Close(); m.mdObjs.Close(); m.errStr = err.Error(); return err
	}
	m.mdRb = rb; m.errStr = ""; go m.readMdflush(); return nil
}

func (m *Module) detachMdflush() {
	if m.mdRb != nil { m.mdRb.Close(); m.mdRb = nil }
	if m.mdLink != nil { m.mdLink.Close(); m.mdLink = nil }
	m.mdObjs.Close(); m.errStr = ""
}

func (m *Module) readMdflush() {
	sz := int(unsafe.Sizeof(mdflushEventC{}))
	for {
		rec, err := m.mdRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*mdflushEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := mdflushEvt{Time: time.Now(), PID: raw.Pid, UID: raw.Uid, Comm: nullStr(raw.Comm[:])}
		select { case m.mdCh <- e: default: }
	}
}

func (m *Module) drainMdflush() {
	n := 0
	for { select { case e := <-m.mdCh: m.mdEvts = append(m.mdEvts, e); n++; default: goto doneMd } }
doneMd:
	m.AddEvents(uint64(n))
	if len(m.mdEvts) > util.MaxEvents() { m.mdEvts = m.mdEvts[len(m.mdEvts)-util.MaxEvents():] }
}

func (m *Module) rebuildMdflushRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.mdEvts) - 1; i >= 0; i-- {
		e := m.mdEvts[i]
		cells := []string{e.Time.Format("15:04:05"), strconv.Itoa(int(e.PID)), strconv.Itoa(int(e.UID)), e.Comm}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.mdTable.SetRows(rows)
}

// ── ext4dist ───────────────────────────────────────────────────────────

func (m *Module) attachExt4dist() error {
	if err := util.RequireKsym("ext4_file_read_iter", "load the ext4 module (modprobe ext4) or mount an ext4 filesystem"); err != nil {
		m.errStr = err.Error(); return err
	}
	if err := LoadExt4distObjects(&m.e4Objs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	type kp struct{ sym string; prog *ebpf.Program; ret bool }
	probes := []kp{
		{"ext4_file_read_iter", m.e4Objs.Ext4ReadEntry, false},
		{"ext4_file_read_iter", m.e4Objs.Ext4ReadExit, true},
		{"ext4_file_write_iter", m.e4Objs.Ext4WriteEntry, false},
		{"ext4_file_write_iter", m.e4Objs.Ext4WriteExit, true},
		{"ext4_file_open", m.e4Objs.Ext4OpenEntry, false},
		{"ext4_file_open", m.e4Objs.Ext4OpenExit, true},
		{"ext4_sync_file", m.e4Objs.Ext4FsyncEntry, false},
		{"ext4_sync_file", m.e4Objs.Ext4FsyncExit, true},
	}
	for i, p := range probes {
		var (lnk link.Link; err error)
		if p.ret {
			lnk, err = link.Kretprobe(p.sym, p.prog, nil)
		} else {
			lnk, err = link.Kprobe(p.sym, p.prog, nil)
		}
		if err != nil {
			for j := 0; j < i; j++ { if m.e4Links[j] != nil { m.e4Links[j].Close(); m.e4Links[j] = nil } }
			m.e4Objs.Close(); m.errStr = err.Error(); return err
		}
		m.e4Links[i] = lnk
	}
	m.errStr = ""; return nil
}

func (m *Module) detachExt4dist() {
	for i := range m.e4Links { if m.e4Links[i] != nil { m.e4Links[i].Close(); m.e4Links[i] = nil } }
	m.e4Objs.Close(); m.errStr = ""
}

func (m *Module) readExt4dist() {
	type readPair struct{ src *ebpf.Map; dst *[util.HistSlots]uint64 }
	if m.e4Objs.ReadHist == nil { return }
	pairs := []readPair{
		{m.e4Objs.ReadHist, &m.e4Read},
		{m.e4Objs.WriteHist, &m.e4Write},
		{m.e4Objs.OpenHist, &m.e4Open},
		{m.e4Objs.FsyncHist, &m.e4Fsync},
	}
	for _, p := range pairs {
		for i := uint32(0); i < util.HistSlots; i++ {
			var v uint64; _ = p.src.Lookup(&i, &v); (*p.dst)[i] = v
		}
	}
}

// ── xfsdist ────────────────────────────────────────────────────────────

func (m *Module) attachXfsdist() error {
	if err := util.RequireKsym("xfs_file_read_iter", "load the XFS module (modprobe xfs) or mount an XFS filesystem"); err != nil {
		m.errStr = err.Error(); return err
	}
	if err := LoadXfsdistObjects(&m.xfsObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	type kp struct{ sym string; prog *ebpf.Program; ret bool }
	probes := []kp{
		{"xfs_file_read_iter", m.xfsObjs.XfsReadEntry, false},
		{"xfs_file_read_iter", m.xfsObjs.XfsReadExit, true},
		{"xfs_file_write_iter", m.xfsObjs.XfsWriteEntry, false},
		{"xfs_file_write_iter", m.xfsObjs.XfsWriteExit, true},
		{"xfs_file_open", m.xfsObjs.XfsOpenEntry, false},
		{"xfs_file_open", m.xfsObjs.XfsOpenExit, true},
		{"xfs_file_fsync", m.xfsObjs.XfsFsyncEntry, false},
		{"xfs_file_fsync", m.xfsObjs.XfsFsyncExit, true},
	}
	for i, p := range probes {
		var (lnk link.Link; err error)
		if p.ret {
			lnk, err = link.Kretprobe(p.sym, p.prog, nil)
		} else {
			lnk, err = link.Kprobe(p.sym, p.prog, nil)
		}
		if err != nil {
			for j := 0; j < i; j++ { if m.xfsLinks[j] != nil { m.xfsLinks[j].Close(); m.xfsLinks[j] = nil } }
			m.xfsObjs.Close(); m.errStr = err.Error(); return err
		}
		m.xfsLinks[i] = lnk
	}
	m.errStr = ""; return nil
}

func (m *Module) detachXfsdist() {
	for i := range m.xfsLinks { if m.xfsLinks[i] != nil { m.xfsLinks[i].Close(); m.xfsLinks[i] = nil } }
	m.xfsObjs.Close(); m.errStr = ""
}

func (m *Module) readXfsdist() {
	if m.xfsObjs.XfsReadHist == nil { return }
	type readPair struct{ src *ebpf.Map; dst *[util.HistSlots]uint64 }
	pairs := []readPair{
		{m.xfsObjs.XfsReadHist, &m.xfsRead},
		{m.xfsObjs.XfsWriteHist, &m.xfsWrite},
		{m.xfsObjs.XfsOpenHist, &m.xfsOpen},
		{m.xfsObjs.XfsFsyncHist, &m.xfsFsync},
	}
	for _, p := range pairs {
		for i := uint32(0); i < util.HistSlots; i++ {
			var v uint64; _ = p.src.Lookup(&i, &v); (*p.dst)[i] = v
		}
	}
}

// ── bitesize ───────────────────────────────────────────────────────────

func (m *Module) attachBitesize() error {
	if err := LoadBitesizeObjects(&m.bsObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk, err := link.Kprobe("blk_mq_start_request", m.bsObjs.BitesizeProbe, nil)
	if err != nil {
		m.bsObjs.Close(); m.errStr = err.Error(); return err
	}
	m.bsLink = lnk; m.errStr = ""; return nil
}

func (m *Module) detachBitesize() {
	if m.bsLink != nil { m.bsLink.Close(); m.bsLink = nil }
	m.bsObjs.Close(); m.errStr = ""
}

func (m *Module) readBitesize() {
	if m.bsObjs.ReadSizes == nil { return }
	for i := uint32(0); i < util.HistSlots; i++ {
		var v uint64; _ = m.bsObjs.ReadSizes.Lookup(&i, &v); m.bsReadSizes[i] = v
	}
	for i := uint32(0); i < util.HistSlots; i++ {
		var v uint64; _ = m.bsObjs.WriteSizes.Lookup(&i, &v); m.bsWriteSizes[i] = v
	}
}

// ── writeback ──────────────────────────────────────────────────────────

func (m *Module) attachWriteback() error {
	if err := LoadWritebackObjects(&m.wbObjs, nil); err != nil {
		m.errStr = "writeback load: " + err.Error(); return err
	}
	lnk0, err := link.Tracepoint("writeback", "writeback_start", m.wbObjs.OnWbStart, nil)
	if err != nil { m.wbObjs.Close(); m.errStr = err.Error(); return err }
	m.wbTps[0] = lnk0
	lnk1, err := link.Tracepoint("writeback", "writeback_written", m.wbObjs.OnWbWritten, nil)
	if err != nil { lnk0.Close(); m.wbObjs.Close(); m.errStr = err.Error(); return err }
	m.wbTps[1] = lnk1
	rb, err := ringbuf.NewReader(m.wbObjs.Rb)
	if err != nil { lnk0.Close(); lnk1.Close(); m.wbObjs.Close(); m.errStr = err.Error(); return err }
	m.wbRb = rb; m.errStr = ""; go m.readWriteback(); return nil
}

func (m *Module) detachWriteback() {
	if m.wbRb != nil { m.wbRb.Close(); m.wbRb = nil }
	for i := range m.wbTps { if m.wbTps[i] != nil { m.wbTps[i].Close(); m.wbTps[i] = nil } }
	m.wbObjs.Close()
}

func (m *Module) readWriteback() {
	sz := int(unsafe.Sizeof(writebackEventC{}))
	for {
		rec, err := m.wbRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*writebackEventC)(unsafe.Pointer(&rec.RawSample[0]))
		typ := "start"
		if raw.Type == 1 { typ = "written" }
		e := writebackEvt{
			Time: time.Now(), Name: nullStr(raw.Name[:]),
			NrPages: raw.NrPages, Type: typ,
		}
		select { case m.wbCh <- e: default: }
	}
}

func (m *Module) drainWriteback() {
	n := 0
	for { select { case e := <-m.wbCh: m.wbEvts = append(m.wbEvts, e); n++; default: goto doneWb } }
doneWb:
	m.AddEvents(uint64(n))
	if len(m.wbEvts) > util.MaxEvents() { m.wbEvts = m.wbEvts[len(m.wbEvts)-util.MaxEvents():] }
}

func (m *Module) rebuildWritebackRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.wbEvts) - 1; i >= 0; i-- {
		e := m.wbEvts[i]
		cells := []string{e.Time.Format("15:04:05"), e.Name, strconv.FormatInt(e.NrPages, 10), e.Type}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.wbTable.SetRows(rows)
}

// ── biopattern ─────────────────────────────────────────────────────────

func (m *Module) attachBiopattern() error {
	if err := LoadBiopatternObjects(&m.bpObjs, nil); err != nil {
		m.errStr = "biopattern load: " + err.Error(); return err
	}
	lnk, err := link.Kprobe("blk_mq_start_request", m.bpObjs.BiopatternStart, nil)
	if err != nil { m.bpObjs.Close(); m.errStr = err.Error(); return err }
	m.bpLink = lnk; m.errStr = ""; return nil
}

func (m *Module) detachBiopattern() {
	if m.bpLink != nil { m.bpLink.Close(); m.bpLink = nil }
	m.bpObjs.Close(); m.errStr = ""
}

func (m *Module) readBiopattern() {
	if m.bpObjs.DevMap == nil { return }
	var dev uint32
	var stats BiopatternDevStats
	var rows []table.Row
	iter := m.bpObjs.DevMap.Iterate()
	for iter.Next(&dev, &stats) {
		total := stats.Random + stats.Sequential
		var randPct float64
		if total > 0 { randPct = float64(stats.Random) / float64(total) * 100 }
		major, minor := dev>>20, dev&0xFFFFF
		devStr := fmt.Sprintf("%d:%d", major, minor)
		pctS := fmt.Sprintf("%.1f%%", randPct)
		cells := []string{devStr, strconv.FormatUint(stats.Random, 10), strconv.FormatUint(stats.Sequential, 10), pctS}
		row := table.Row(cells)
		if randPct > 70 { row = table.Row(util.ColRow(cells, util.RowStyleError)) } else if randPct > 40 { row = table.Row(util.ColRow(cells, util.RowStyleWarn)) }
		rows = append(rows, row)
	}
	// Sort by dev number.
	m.bpTable.SetRows(rows)
}

// ResetHistograms zeroes in-memory histogram data for the active view.
func (m *Module) ResetHistograms() {
	switch m.active {
	case 0: m.histRead = [util.HistSlots]uint64{}; m.histWrite = [util.HistSlots]uint64{}
	case 4: m.e4Read = [util.HistSlots]uint64{}; m.e4Write = [util.HistSlots]uint64{}; m.e4Open = [util.HistSlots]uint64{}; m.e4Fsync = [util.HistSlots]uint64{}
	case 5: m.xfsRead = [util.HistSlots]uint64{}; m.xfsWrite = [util.HistSlots]uint64{}; m.xfsOpen = [util.HistSlots]uint64{}; m.xfsFsync = [util.HistSlots]uint64{}
	case 6: m.bsReadSizes = [util.HistSlots]uint64{}; m.bsWriteSizes = [util.HistSlots]uint64{}
	}
}

func (m *Module) ExportRows() ([]string, [][]string) {
	switch m.active {
	case 1:
		hdr := []string{"TIME","PID","COMM","DEV","RW","BYTES","SECTOR","LAT_US"}
		var rows [][]string
		for _, e := range m.snoopEvts {
			rows = append(rows, []string{e.Time.Format(time.RFC3339), strconv.Itoa(int(e.PID)), e.Comm, e.Dev, e.RW, strconv.Itoa(int(e.Len)), strconv.FormatUint(e.Sector, 10), strconv.FormatUint(e.LatUs, 10)})
		}
		return hdr, rows
	case 3:
		hdr := []string{"TIME","PID","UID","COMM"}
		var rows [][]string
		for _, e := range m.mdEvts {
			rows = append(rows, []string{e.Time.Format(time.RFC3339), strconv.Itoa(int(e.PID)), strconv.Itoa(int(e.UID)), e.Comm})
		}
		return hdr, rows
	}
	return nil, nil
}

// ── Update / View ──────────────────────────────────────────────────────

func (m *Module) Update(msg tea.Msg) (modules.Module, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		inner := msg.Width - 2
		// Expand COMM / DEV / NAME columns so trailing numeric columns stay
		// at their natural width and empty space fills useful identifiers.
		m.snoopTable.SetColumns(util.FillColumn(biosnoopCols, 2, inner, 14))  // COMM
		m.btTable.SetColumns(util.FillColumn(biotopCols, 1, inner, 14))      // COMM
		m.mdTable.SetColumns(util.FillLastColumn(mdflushCols, inner, 16))    // COMM (last)
		m.wbTable.SetColumns(util.FillColumn(writebackCols, 1, inner, 16))   // DEV
		m.bpTable.SetColumns(util.FillColumn(biopatternCols, 0, inner, 12))  // DEV
		m.ForceRebuildNow()
		return m, nil
	case modules.TickMsg:
		m.TickRate()
		if m.attached {
			switch m.active {
			case 0: m.readHists()
			case 1: m.drainBiosnoop(); if m.NeedsRebuild() { m.rebuildBiosnoopRows() }
			case 2: m.readBiotop()
			case 3: m.drainMdflush(); if m.NeedsRebuild() { m.rebuildMdflushRows() }
			case 4: m.readExt4dist()
			case 5: m.readXfsdist()
			case 6: m.readBitesize()
			case 7: m.drainWriteback(); if m.NeedsRebuild() { m.rebuildWritebackRows() }
			case 8: m.readBiopattern()
			}
		}
	case tea.KeyMsg:
		switch m.active {
		case 1:
			switch msg.String() {
			case "up", "k": m.snoopTable.MoveUp(1)
			case "down", "j": m.snoopTable.MoveDown(1)
			}
		case 2:
			switch msg.String() {
			case "up", "k": m.btTable.MoveUp(1)
			case "down", "j": m.btTable.MoveDown(1)
			}
		case 3:
			switch msg.String() {
			case "up", "k": m.mdTable.MoveUp(1)
			case "down", "j": m.mdTable.MoveDown(1)
			}
		case 7:
			switch msg.String() {
			case "up", "k": m.wbTable.MoveUp(1)
			case "down", "j": m.wbTable.MoveDown(1)
			}
		case 8:
			switch msg.String() {
			case "up", "k": m.bpTable.MoveUp(1)
			case "down", "j": m.bpTable.MoveDown(1)
			}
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
		sb.WriteString(util.SectionHeader("Block I/O Latency") + "\n")
		rdHdr := lipgloss.NewStyle().Foreground(util.ColorFg).Padding(0, 1).Render("▶ Reads")
		wrHdr := lipgloss.NewStyle().Foreground(util.ColorFg).Padding(0, 1).Render("▶ Writes")
		sb.WriteString(rdHdr + "\n")
		sb.WriteString(util.RenderHistogramAdaptive(util.MaybeDiff("disk.biolat.read", m.histRead[:]), width))
		sb.WriteString(wrHdr + "\n")
		sb.WriteString(util.RenderHistogramAdaptive(util.MaybeDiff("disk.biolat.write", m.histWrite[:]), width))
		return sb.String()
	case 1:
		hdr := util.SectionHeader(fmt.Sprintf("Block I/O Snoop  (%d events)", len(m.snoopEvts)))
		m.snoopTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.snoopTable.View(), util.HLTimestamp)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 2:
		hdr := util.SectionHeader(fmt.Sprintf("Block I/O Top  (%d processes)", len(m.btTable.Rows())))
		m.btTable.SetHeight(height - 4)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, m.btTable.View())
	case 3:
		hdr := util.SectionHeader(fmt.Sprintf("MD RAID Flush Requests  (%d events)", len(m.mdEvts)))
		m.mdTable.SetHeight(height - 4)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, m.mdTable.View())
	case 4:
		return m.viewExt4dist(width)
	case 5:
		return m.viewXfsdist(width)
	case 6:
		return m.viewBitesize(width)
	case 7:
		hdr := util.SectionHeader(fmt.Sprintf("Page Writeback Events  (%d events)", len(m.wbEvts)))
		m.wbTable.SetHeight(height - 4)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, m.wbTable.View())
	case 8:
		hdr := util.SectionHeader(fmt.Sprintf("I/O Pattern (Random vs Sequential)  (%d devices)", len(m.bpTable.Rows())))
		m.bpTable.SetHeight(height - 4)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, m.bpTable.View())
	default:
		return util.MockView(m.SubTabs()[m.active].Label)
	}
}

func (m *Module) viewBitesize(width int) string {
	var sb strings.Builder
	sb.WriteString(util.SectionHeader("Block I/O Size Distribution") + "\n")
	hdrStyle := lipgloss.NewStyle().Foreground(util.ColorFg).Padding(0, 1)
	sb.WriteString(hdrStyle.Render("▶ Reads") + "\n")
	sb.WriteString(util.RenderHistogramAdaptiveLabeled(util.MaybeDiff("disk.bitesize.read", m.bsReadSizes[:]), util.SizeLabels[:], width))
	sb.WriteString(hdrStyle.Render("▶ Writes") + "\n")
	sb.WriteString(util.RenderHistogramAdaptiveLabeled(util.MaybeDiff("disk.bitesize.write", m.bsWriteSizes[:]), util.SizeLabels[:], width))
	return sb.String()
}

func (m *Module) viewXfsdist(width int) string {
	type opHist struct{ label string; hist *[util.HistSlots]uint64 }
	ops := []opHist{
		{"▶ Reads", &m.xfsRead},
		{"▶ Writes", &m.xfsWrite},
		{"▶ Opens", &m.xfsOpen},
		{"▶ Fsyncs", &m.xfsFsync},
	}
	var sb strings.Builder
	sb.WriteString(util.SectionHeader("XFS Operation Latency (μs)") + "\n")
	hdrStyle := lipgloss.NewStyle().Foreground(util.ColorFg).Padding(0, 1)
	for _, op := range ops {
		sb.WriteString(hdrStyle.Render(op.label) + "\n")
		sb.WriteString(util.RenderHistogramAdaptive(util.MaybeDiff("disk.xfs."+op.label, op.hist[:]), width))
	}
	return sb.String()
}

func (m *Module) viewExt4dist(width int) string {
	type opHist struct{ label string; hist *[util.HistSlots]uint64 }
	ops := []opHist{
		{"▶ Reads", &m.e4Read},
		{"▶ Writes", &m.e4Write},
		{"▶ Opens", &m.e4Open},
		{"▶ Fsyncs", &m.e4Fsync},
	}
	var sb strings.Builder
	sb.WriteString(util.SectionHeader("ext4 Operation Latency (μs)") + "\n")
	hdrStyle := lipgloss.NewStyle().Foreground(util.ColorFg).Padding(0, 1)
	for _, op := range ops {
		sb.WriteString(hdrStyle.Render(op.label) + "\n")
		sb.WriteString(util.RenderHistogramAdaptive(util.MaybeDiff("disk.ext4."+op.label, op.hist[:]), width))
	}
	return sb.String()
}

func (m *Module) Keys() []modules.KeyBinding {
	return []modules.KeyBinding{{Key: "↑↓/jk", Help: "scroll"}}
}

func nullStr(b []byte) string {
	for i, c := range b {
		if c == 0 { return string(b[:i]) }
	}
	return string(b)
}