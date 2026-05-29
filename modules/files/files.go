package files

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


// ── C event structs ────────────────────────────────────────────────────

// openEventC: {u32 pid, uid, s32 ret, flags, u8[16] comm, u8[256] fname} = 288 bytes
type openEventC struct {
	Pid   uint32
	Uid   uint32
	Ret   int32
	Flags int32
	Comm  [16]byte
	Fname [256]byte
}

// filelifeEventC: {u32 pid, uid, u64 span_us, u8[16] comm, u8[64] fname, u8 op, u8[7] pad}
// offset 0-7: pid+uid (8), offset 8-15: span_us (8), offset 16-31: comm (16),
// offset 32-95: fname (64), offset 96: op (1), offset 97-103: pad (7) = 104 bytes
type filelifeEventC struct {
	Pid    uint32
	Uid    uint32
	SpanUs uint64
	Comm   [16]byte
	Fname  [64]byte
	Op     uint8
	Pad    [7]byte
}

// statEventC: {u32 pid, uid, s32 ret, u8[16] comm, u8[128] fname, u8[4] pad}
// = 4+4+4+16+128+4 = 160 bytes
type statEventC struct {
	Pid  uint32
	Uid  uint32
	Ret  int32
	Comm [16]byte
	Fname [128]byte
	Pad  [4]byte
}

// syncEventC: {u32 pid, uid, u64 lat_us, u8[16] comm, u8[12] syscall, u8[4] pad}
// = 4+4+8+16+12+4 = 48 bytes
type syncEventC struct {
	Pid     uint32
	Uid     uint32
	LatUs   uint64
	Comm    [16]byte
	Syscall [12]byte
	Pad     [4]byte
}

// cachestat counts struct (matches BPF cachestat_counts)
type cachestatCounts struct {
	Hits    uint64
	Misses  uint64
	Dirties uint64
	Reads   uint64
}

// fileSlowEventC matches struct slow_event in fileslower_bpf.c (104 bytes).
// u32 pid,uid (0-7), u64 lat_us (8-15), u8 rw (16), u8[16] comm (17-32),
// u8[64] fname (33-96), u8[7] pad (97-103).
type fileSlowEventC struct {
	Pid   uint32
	Uid   uint32
	LatUs uint64
	Rw    uint8
	Comm  [16]byte
	Fname [64]byte
	Pad   [7]byte
}

// mountEventC matches struct mount_event in mountsnoop_bpf.c (108 bytes).
// u32 pid,uid (0-7), u8 op (8), u8[16] comm (9-24), u8[64] target (25-88),
// u8[16] fstype (89-104), u8[3] pad (105-107).
type mountEventC struct {
	Pid    uint32
	Uid    uint32
	Op     uint8
	Comm   [16]byte
	Target [64]byte
	Fstype [16]byte
	Pad    [3]byte
}

// ── Go event types ─────────────────────────────────────────────────────

type openEvt struct {
	Time  time.Time
	PID   uint32
	UID   uint32
	Ret   int32
	Flags int32
	Comm  string
	Fname string
}

type filelifeEvt struct {
	Time   time.Time
	PID    uint32
	Op     string
	SpanUs uint64
	Comm   string
	Fname  string
}

type statEvt struct {
	Time  time.Time
	PID   uint32
	Ret   int32
	Comm  string
	Fname string
}

type syncEvt struct {
	Time    time.Time
	PID     uint32
	LatUs   uint64
	Comm    string
	Syscall string
}

type mountEvt struct {
	Time   time.Time
	PID    uint32
	UID    uint32
	Op     string
	Target string
	Fstype string
	Comm   string
}

type fileSlowEvt struct {
	Time  time.Time
	PID   uint32
	LatUs uint64
	RW    string
	Comm  string
	Fname string
}

type filetopEntry struct {
	PID        uint32
	ReadBytes  uint64
	WriteBytes uint64
	ReadCount  uint64
	WriteCount uint64
	Comm       string
}

// ── Module ─────────────────────────────────────────────────────────────

type Module struct {
	// 0=opensnoop, 1=filelife, 2=filetop, 3=cachestat,
	// 4=statsnoop, 5=syncsnoop, 6=vfsstat, 7=mountsnoop, 8=fileslower, 9=dcstat
	active int

	openObjs  OpensnoopObjects
	openTp    [2]link.Link
	openRb    *ringbuf.Reader
	openCh    chan openEvt
	openEvts  []openEvt
	openTable table.Model

	flObjs  FilelifeObjects
	flLinks [2]link.Link
	flRb    *ringbuf.Reader
	flCh    chan filelifeEvt
	flEvts  []filelifeEvt
	flTable table.Model

	csObjs   CachestatObjects
	csLinks  [4]link.Link
	csCounts cachestatCounts

	ssObjs  StatsnoopObjects
	ssTps   [4]link.Link
	ssRb    *ringbuf.Reader
	ssCh    chan statEvt
	ssEvts  []statEvt
	ssTable table.Model

	syncObjs  SyncsnoopObjects
	syncTps   [6]link.Link
	syncRb    *ringbuf.Reader
	syncCh    chan syncEvt
	syncEvts  []syncEvt
	syncTable table.Model

	vsObjs   VfsstatObjects
	vsLinks  [5]link.Link
	vsCounts [5]uint64

	mnObjs  MountsnoopObjects
	mnTps   [4]link.Link
	mnRb    *ringbuf.Reader
	mnCh    chan mountEvt
	mnEvts  []mountEvt
	mnTable table.Model

	fsObjs  FileslowerObjects
	fsLinks [4]link.Link
	fsRb    *ringbuf.Reader
	fsCh    chan fileSlowEvt
	fsEvts  []fileSlowEvt
	fsTable table.Model

	ftObjs  FiletopObjects
	ftLinks [2]link.Link
	ftTable table.Model

	dcObjs  DcstatObjects
	dcKps   [2]link.Link
	dcTotal uint64
	dcHits  uint64

	util.ModuleBase
	errStr   string
	attached bool
}

var openCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "UID", Width: 5},
	{Title: "RET", Width: 5},
	{Title: "COMM", Width: 14},
	{Title: "FILE", Width: 48},
}

var fileCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "OP", Width: 7},
	{Title: "SPAN_MS", Width: 9},
	{Title: "COMM", Width: 14},
	{Title: "FILE", Width: 40},
}

var statCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "RET", Width: 5},
	{Title: "COMM", Width: 14},
	{Title: "FILE", Width: 52},
}

var syncCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "LAT(μs)", Width: 9},
	{Title: "COMM", Width: 14},
	{Title: "SYSCALL", Width: 12},
}

var fileslowerCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "T", Width: 2},
	{Title: "LAT(ms)", Width: 9},
	{Title: "COMM", Width: 14},
	{Title: "FILE", Width: 42},
}

var filetopCols = []table.Column{
	{Title: "PID", Width: 7},
	{Title: "COMM", Width: 14},
	{Title: "READ_KB", Width: 9},
	{Title: "WRITE_KB", Width: 9},
	{Title: "READS", Width: 7},
	{Title: "WRITES", Width: 7},
}

var mountCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "UID", Width: 5},
	{Title: "COMM", Width: 14},
	{Title: "OP", Width: 7},
	{Title: "TARGET", Width: 32},
	{Title: "FSTYPE", Width: 12},
}

func New() *Module {
	return &Module{
		openCh:    make(chan openEvt, 2000),
		flCh:      make(chan filelifeEvt, 2000),
		ssCh:      make(chan statEvt, 2000),
		syncCh:    make(chan syncEvt, 2000),
		mnCh:      make(chan mountEvt, 500),
		fsCh:      make(chan fileSlowEvt, 500),
		openTable: util.NewTable(openCols),
		flTable:   util.NewTable(fileCols),
		ssTable:   util.NewTable(statCols),
		syncTable: util.NewTable(syncCols),
		mnTable:   util.NewTable(mountCols),
		fsTable:   util.NewTable(fileslowerCols),
		ftTable:   util.NewTable(filetopCols),
	}
}

func (m *Module) Name() string     { return "files" }
func (m *Module) TabLabel() string { return "  Files  " }

func (m *Module) SubTabs() []modules.SubTabInfo {
	return []modules.SubTabInfo{
		{Label: "opensnoop", Live: true, Count: len(m.openEvts)},
		{Label: "filelife",  Live: true, Count: len(m.flEvts)},
		{Label: "filetop",   Live: true, Count: -1},
		{Label: "cachestat", Live: true, Count: -1},
		{Label: "statsnoop", Live: true, Count: len(m.ssEvts)},
		{Label: "syncsnoop", Live: true, Count: len(m.syncEvts)},
		{Label: "vfsstat",   Live: true, Count: -1},
		{Label: "mountsnoop",Live: true, Count: len(m.mnEvts)},
		{Label: "fileslower",Live: true, Count: len(m.fsEvts)},
		{Label: "dcstat",    Live: true, Count: -1},
	}
}

func (m *Module) ActiveSubTab() int { return m.active }
func (m *Module) SelectSubTab(i int) error {
	if i == m.active || i < 0 || i > 9 {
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
	case 0: return m.attachOpen()
	case 1: return m.attachFilelife()
	case 2: return m.attachFiletop()
	case 3: return m.attachCachestat()
	case 4: return m.attachStatsnoop()
	case 5: return m.attachSyncsnoop()
	case 6: return m.attachVfsstat()
	case 7: return m.attachMountsnoop()
	case 8: return m.attachFileslower()
	case 9: return m.attachDcstat()
	}
	return nil
}

func (m *Module) detachActive() {
	switch m.active {
	case 0: m.detachOpen()
	case 1: m.detachFilelife()
	case 2: m.detachFiletop()
	case 3: m.detachCachestat()
	case 4: m.detachStatsnoop()
	case 5: m.detachSyncsnoop()
	case 6: m.detachVfsstat()
	case 7: m.detachMountsnoop()
	case 8: m.detachFileslower()
	case 9: m.detachDcstat()
	}
}

// ── opensnoop ──────────────────────────────────────────────────────────

func (m *Module) attachOpen() error {
	if err := LoadOpensnoopObjects(&m.openObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	tp0, err := link.Tracepoint("syscalls", "sys_enter_openat", m.openObjs.HandleOpenatEnter, nil)
	if err != nil { m.openObjs.Close(); m.errStr = err.Error(); return err }
	tp1, err := link.Tracepoint("syscalls", "sys_exit_openat", m.openObjs.HandleOpenatExit, nil)
	if err != nil { tp0.Close(); m.openObjs.Close(); m.errStr = err.Error(); return err }
	m.openTp[0], m.openTp[1] = tp0, tp1
	rb, err := ringbuf.NewReader(m.openObjs.Rb)
	if err != nil { tp0.Close(); tp1.Close(); m.openObjs.Close(); m.errStr = err.Error(); return err }
	m.openRb = rb; m.errStr = ""; go m.readOpen(); return nil
}

func (m *Module) detachOpen() {
	if m.openRb != nil { m.openRb.Close(); m.openRb = nil }
	for i := range m.openTp { if m.openTp[i] != nil { m.openTp[i].Close(); m.openTp[i] = nil } }
	m.openObjs.Close()
}

func (m *Module) readOpen() {
	sz := int(unsafe.Sizeof(openEventC{}))
	for {
		rec, err := m.openRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*openEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := openEvt{
			Time: time.Now(), PID: raw.Pid, UID: raw.Uid,
			Ret: raw.Ret, Flags: raw.Flags,
			Comm: nullStr(raw.Comm[:]), Fname: nullStr(raw.Fname[:]),
		}
		select { case m.openCh <- e: default: }
	}
}

// ── filelife ───────────────────────────────────────────────────────────

func (m *Module) attachFilelife() error {
	if err := LoadFilelifeObjects(&m.flObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk0, err := link.Kprobe("vfs_create", m.flObjs.VfsCreate, nil)
	if err != nil { m.flObjs.Close(); m.errStr = err.Error(); return err }
	lnk1, err := link.Kprobe("vfs_unlink", m.flObjs.VfsUnlink, nil)
	if err != nil { lnk0.Close(); m.flObjs.Close(); m.errStr = err.Error(); return err }
	m.flLinks[0], m.flLinks[1] = lnk0, lnk1
	rb, err := ringbuf.NewReader(m.flObjs.Rb)
	if err != nil { lnk0.Close(); lnk1.Close(); m.flObjs.Close(); m.errStr = err.Error(); return err }
	m.flRb = rb; m.errStr = ""; go m.readFilelife(); return nil
}

func (m *Module) detachFilelife() {
	if m.flRb != nil { m.flRb.Close(); m.flRb = nil }
	for i := range m.flLinks { if m.flLinks[i] != nil { m.flLinks[i].Close(); m.flLinks[i] = nil } }
	m.flObjs.Close()
}

func (m *Module) readFilelife() {
	sz := int(unsafe.Sizeof(filelifeEventC{}))
	for {
		rec, err := m.flRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*filelifeEventC)(unsafe.Pointer(&rec.RawSample[0]))
		op := "CREATE"
		if raw.Op != 0 { op = "DELETE" }
		e := filelifeEvt{
			Time: time.Now(), PID: raw.Pid, Op: op,
			SpanUs: raw.SpanUs,
			Comm: nullStr(raw.Comm[:]), Fname: nullStr(raw.Fname[:]),
		}
		select { case m.flCh <- e: default: }
	}
}

// ── cachestat ──────────────────────────────────────────────────────────

func (m *Module) attachCachestat() error {
	if err := LoadCachestatObjects(&m.csObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk0, err := link.Kprobe("mark_page_accessed", m.csObjs.MarkPageAccessed, nil)
	if err != nil { m.csObjs.Close(); m.errStr = err.Error(); return err }
	lnk1, err := link.Kprobe("add_to_page_cache_lru", m.csObjs.AddToPageCacheLru, nil)
	if err != nil { lnk0.Close(); m.csObjs.Close(); m.errStr = err.Error(); return err }
	lnk2, err := link.Kprobe("mark_buffer_dirty", m.csObjs.MarkBufferDirty, nil)
	if err != nil { lnk0.Close(); lnk1.Close(); m.csObjs.Close(); m.errStr = err.Error(); return err }
	lnk3, err := link.Kprobe("generic_file_read_iter", m.csObjs.GenericFileReadIter, nil)
	if err != nil { lnk0.Close(); lnk1.Close(); lnk2.Close(); m.csObjs.Close(); m.errStr = err.Error(); return err }
	m.csLinks[0], m.csLinks[1], m.csLinks[2], m.csLinks[3] = lnk0, lnk1, lnk2, lnk3
	m.errStr = ""; return nil
}

func (m *Module) detachCachestat() {
	for i := range m.csLinks { if m.csLinks[i] != nil { m.csLinks[i].Close(); m.csLinks[i] = nil } }
	m.csObjs.Close()
}

func (m *Module) readCachestat() {
	if m.csObjs.Counts == nil { return }
	key := uint32(0)
	_ = m.csObjs.Counts.Lookup(&key, &m.csCounts)
}

// ── statsnoop ──────────────────────────────────────────────────────────

func (m *Module) attachStatsnoop() error {
	if err := LoadStatsnoopObjects(&m.ssObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	progs := [4]struct{ name string; lnk *link.Link }{
		{"syscalls/sys_enter_newfstatat", &m.ssTps[0]},
		{"syscalls/sys_exit_newfstatat", &m.ssTps[1]},
		{"syscalls/sys_enter_statx", &m.ssTps[2]},
		{"syscalls/sys_exit_statx", &m.ssTps[3]},
	}
	tpProgs := [4]*ebpf.Program{
		m.ssObjs.HandleStatEnter, m.ssObjs.HandleStatExit,
		m.ssObjs.HandleStatxEnter, m.ssObjs.HandleStatxExit,
	}
	for i, p := range progs {
		parts := strings.SplitN(p.name, "/", 2)
		lnk, err := link.Tracepoint(parts[0], parts[1], tpProgs[i], nil)
		if err != nil {
			for j := 0; j < i; j++ { if m.ssTps[j] != nil { m.ssTps[j].Close(); m.ssTps[j] = nil } }
			m.ssObjs.Close(); m.errStr = err.Error(); return err
		}
		*p.lnk = lnk
	}
	rb, err := ringbuf.NewReader(m.ssObjs.Rb)
	if err != nil {
		for i := range m.ssTps { if m.ssTps[i] != nil { m.ssTps[i].Close(); m.ssTps[i] = nil } }
		m.ssObjs.Close(); m.errStr = err.Error(); return err
	}
	m.ssRb = rb; m.errStr = ""; go m.readStatsnoop(); return nil
}

func (m *Module) detachStatsnoop() {
	if m.ssRb != nil { m.ssRb.Close(); m.ssRb = nil }
	for i := range m.ssTps { if m.ssTps[i] != nil { m.ssTps[i].Close(); m.ssTps[i] = nil } }
	m.ssObjs.Close()
}

func (m *Module) readStatsnoop() {
	sz := int(unsafe.Sizeof(statEventC{}))
	for {
		rec, err := m.ssRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*statEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := statEvt{
			Time: time.Now(), PID: raw.Pid, Ret: raw.Ret,
			Comm: nullStr(raw.Comm[:]), Fname: nullStr(raw.Fname[:]),
		}
		select { case m.ssCh <- e: default: }
	}
}

// ── syncsnoop ──────────────────────────────────────────────────────────

func (m *Module) attachSyncsnoop() error {
	if err := LoadSyncsnoopObjects(&m.syncObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	type tp struct{ cat, name string; prog *ebpf.Program }
	tps := []tp{
		{"syscalls", "sys_enter_sync", m.syncObjs.EnterSync},
		{"syscalls", "sys_exit_sync", m.syncObjs.ExitSync},
		{"syscalls", "sys_enter_fsync", m.syncObjs.EnterFsync},
		{"syscalls", "sys_exit_fsync", m.syncObjs.ExitFsync},
		{"syscalls", "sys_enter_fdatasync", m.syncObjs.EnterFdatasync},
		{"syscalls", "sys_exit_fdatasync", m.syncObjs.ExitFdatasync},
	}
	for i, t := range tps {
		lnk, err := link.Tracepoint(t.cat, t.name, t.prog, nil)
		if err != nil {
			for j := 0; j < i; j++ { if m.syncTps[j] != nil { m.syncTps[j].Close(); m.syncTps[j] = nil } }
			m.syncObjs.Close(); m.errStr = err.Error(); return err
		}
		m.syncTps[i] = lnk
	}
	rb, err := ringbuf.NewReader(m.syncObjs.Rb)
	if err != nil {
		for i := range m.syncTps { if m.syncTps[i] != nil { m.syncTps[i].Close(); m.syncTps[i] = nil } }
		m.syncObjs.Close(); m.errStr = err.Error(); return err
	}
	m.syncRb = rb; m.errStr = ""; go m.readSyncsnoop(); return nil
}

func (m *Module) detachSyncsnoop() {
	if m.syncRb != nil { m.syncRb.Close(); m.syncRb = nil }
	for i := range m.syncTps { if m.syncTps[i] != nil { m.syncTps[i].Close(); m.syncTps[i] = nil } }
	m.syncObjs.Close()
}

func (m *Module) readSyncsnoop() {
	sz := int(unsafe.Sizeof(syncEventC{}))
	for {
		rec, err := m.syncRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*syncEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := syncEvt{
			Time: time.Now(), PID: raw.Pid, LatUs: raw.LatUs,
			Comm: nullStr(raw.Comm[:]), Syscall: nullStr(raw.Syscall[:]),
		}
		select { case m.syncCh <- e: default: }
	}
}

// ── vfsstat ────────────────────────────────────────────────────────────

func (m *Module) attachVfsstat() error {
	if err := LoadVfsstatObjects(&m.vsObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	type kp struct{ sym string; prog *ebpf.Program }
	probes := []kp{
		{"vfs_read", m.vsObjs.VfsReadProbe},
		{"vfs_write", m.vsObjs.VfsWriteProbe},
		{"vfs_fsync_range", m.vsObjs.VfsFsyncProbe},
		{"vfs_open", m.vsObjs.VfsOpenProbe},
		{"vfs_create", m.vsObjs.VfsCreateProbe},
	}
	for i, p := range probes {
		lnk, err := link.Kprobe(p.sym, p.prog, nil)
		if err != nil {
			for j := 0; j < i; j++ { if m.vsLinks[j] != nil { m.vsLinks[j].Close(); m.vsLinks[j] = nil } }
			m.vsObjs.Close(); m.errStr = err.Error(); return err
		}
		m.vsLinks[i] = lnk
	}
	m.errStr = ""; return nil
}

func (m *Module) detachVfsstat() {
	for i := range m.vsLinks { if m.vsLinks[i] != nil { m.vsLinks[i].Close(); m.vsLinks[i] = nil } }
	m.vsObjs.Close()
}

func (m *Module) readVfsstat() {
	if m.vsObjs.VfsCounts == nil { return }
	for i := uint32(0); i < 5; i++ {
		var v uint64
		_ = m.vsObjs.VfsCounts.Lookup(&i, &v)
		m.vsCounts[i] = v
	}
}

// ── mountsnoop ─────────────────────────────────────────────────────────

func (m *Module) attachMountsnoop() error {
	if err := LoadMountsnoopObjects(&m.mnObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	type tp struct{ cat, name string; prog *ebpf.Program }
	tps := []tp{
		{"syscalls", "sys_enter_mount", m.mnObjs.HandleMountEnter},
		{"syscalls", "sys_exit_mount", m.mnObjs.HandleMountExit},
		{"syscalls", "sys_enter_umount", m.mnObjs.HandleUmountEnter},
		{"syscalls", "sys_exit_umount", m.mnObjs.HandleUmountExit},
	}
	for i, t := range tps {
		lnk, err := link.Tracepoint(t.cat, t.name, t.prog, nil)
		if err != nil {
			for j := 0; j < i; j++ { if m.mnTps[j] != nil { m.mnTps[j].Close(); m.mnTps[j] = nil } }
			m.mnObjs.Close(); m.errStr = err.Error(); return err
		}
		m.mnTps[i] = lnk
	}
	rb, err := ringbuf.NewReader(m.mnObjs.Rb)
	if err != nil {
		for i := range m.mnTps { if m.mnTps[i] != nil { m.mnTps[i].Close(); m.mnTps[i] = nil } }
		m.mnObjs.Close(); m.errStr = err.Error(); return err
	}
	m.mnRb = rb; m.errStr = ""; go m.readMountsnoop(); return nil
}

func (m *Module) detachMountsnoop() {
	if m.mnRb != nil { m.mnRb.Close(); m.mnRb = nil }
	for i := range m.mnTps { if m.mnTps[i] != nil { m.mnTps[i].Close(); m.mnTps[i] = nil } }
	m.mnObjs.Close()
}

func (m *Module) readMountsnoop() {
	sz := int(unsafe.Sizeof(mountEventC{}))
	for {
		rec, err := m.mnRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*mountEventC)(unsafe.Pointer(&rec.RawSample[0]))
		op := "mount"
		if raw.Op != 0 { op = "umount" }
		e := mountEvt{
			Time: time.Now(), PID: raw.Pid, UID: raw.Uid, Op: op,
			Target: nullStr(raw.Target[:]), Fstype: nullStr(raw.Fstype[:]),
			Comm:   nullStr(raw.Comm[:]),
		}
		select { case m.mnCh <- e: default: }
	}
}

func (m *Module) drainMountsnoop() {
	n := 0
	for { select { case e := <-m.mnCh: m.mnEvts = append(m.mnEvts, e); n++; default: goto doneMn } }
doneMn:
	m.AddEvents(uint64(n))
	if len(m.mnEvts) > util.MaxEvents() { m.mnEvts = m.mnEvts[len(m.mnEvts)-util.MaxEvents():] }
}

func (m *Module) rebuildMountsnoopRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.mnEvts) - 1; i >= 0; i-- {
		e := m.mnEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, strconv.Itoa(int(e.UID)), e.Comm, e.Op, tailStr(e.Target, 32), e.Fstype}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.mnTable.SetRows(rows)
}

// ── fileslower ─────────────────────────────────────────────────────────

func (m *Module) attachFileslower() error {
	if err := LoadFileslowerObjects(&m.fsObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	type kp struct{ sym string; prog *ebpf.Program; ret bool }
	probes := []kp{
		{"generic_file_read_iter", m.fsObjs.FslowReadEntry, false},
		{"generic_file_read_iter", m.fsObjs.FslowReadExit, true},
		{"generic_file_write_iter", m.fsObjs.FslowWriteEntry, false},
		{"generic_file_write_iter", m.fsObjs.FslowWriteExit, true},
	}
	for i, p := range probes {
		var (lnk link.Link; err error)
		if p.ret {
			lnk, err = link.Kretprobe(p.sym, p.prog, nil)
		} else {
			lnk, err = link.Kprobe(p.sym, p.prog, nil)
		}
		if err != nil {
			for j := 0; j < i; j++ { if m.fsLinks[j] != nil { m.fsLinks[j].Close(); m.fsLinks[j] = nil } }
			m.fsObjs.Close(); m.errStr = err.Error(); return err
		}
		m.fsLinks[i] = lnk
	}
	rb, err := ringbuf.NewReader(m.fsObjs.Rb)
	if err != nil {
		for i := range m.fsLinks { if m.fsLinks[i] != nil { m.fsLinks[i].Close(); m.fsLinks[i] = nil } }
		m.fsObjs.Close(); m.errStr = err.Error(); return err
	}
	m.fsRb = rb; m.errStr = ""; go m.readFileslower(); return nil
}

func (m *Module) detachFileslower() {
	if m.fsRb != nil { m.fsRb.Close(); m.fsRb = nil }
	for i := range m.fsLinks { if m.fsLinks[i] != nil { m.fsLinks[i].Close(); m.fsLinks[i] = nil } }
	m.fsObjs.Close()
}

func (m *Module) readFileslower() {
	sz := int(unsafe.Sizeof(fileSlowEventC{}))
	for {
		rec, err := m.fsRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*fileSlowEventC)(unsafe.Pointer(&rec.RawSample[0]))
		rw := "R"
		if raw.Rw != 0 { rw = "W" }
		e := fileSlowEvt{
			Time: time.Now(), PID: raw.Pid, LatUs: raw.LatUs, RW: rw,
			Comm: nullStr(raw.Comm[:]), Fname: nullStr(raw.Fname[:]),
		}
		select { case m.fsCh <- e: default: }
	}
}

func (m *Module) drainFileslower() {
	n := 0
	for { select { case e := <-m.fsCh: m.fsEvts = append(m.fsEvts, e); n++; default: goto doneFs } }
doneFs:
	m.AddEvents(uint64(n))
	if len(m.fsEvts) > util.MaxEvents() { m.fsEvts = m.fsEvts[len(m.fsEvts)-util.MaxEvents():] }
}

func (m *Module) rebuildFileslowerRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.fsEvts) - 1; i >= 0; i-- {
		e := m.fsEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, e.RW, fmt.Sprintf("%.2f", float64(e.LatUs)/1000), e.Comm, tailStr(e.Fname, 42)}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.fsTable.SetRows(rows)
}

// ── filetop ────────────────────────────────────────────────────────────

func (m *Module) attachFiletop() error {
	if err := LoadFiletopObjects(&m.ftObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk0, err := link.Kretprobe("vfs_read", m.ftObjs.FiletopRead, nil)
	if err != nil { m.ftObjs.Close(); m.errStr = err.Error(); return err }
	m.ftLinks[0] = lnk0
	lnk1, err := link.Kretprobe("vfs_write", m.ftObjs.FiletopWrite, nil)
	if err != nil { lnk0.Close(); m.ftObjs.Close(); m.errStr = err.Error(); return err }
	m.ftLinks[1] = lnk1
	m.errStr = ""; return nil
}

func (m *Module) detachFiletop() {
	for i := range m.ftLinks {
		if m.ftLinks[i] != nil { m.ftLinks[i].Close(); m.ftLinks[i] = nil }
	}
	m.ftObjs.Close(); m.errStr = ""
}

func (m *Module) readFiletop() {
	if m.ftObjs.Stats == nil { return }
	var entries []filetopEntry
	var key uint32
	var val FiletopFiletopStat
	iter := m.ftObjs.Stats.Iterate()
	for iter.Next(&key, &val) {
		entries = append(entries, filetopEntry{
			PID: key, ReadBytes: val.ReadBytes, WriteBytes: val.WriteBytes,
			ReadCount: val.ReadCount, WriteCount: val.WriteCount,
			Comm: nullStr(val.Comm[:]),
		})
	}
	// Sort by total bytes descending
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
	m.ftTable.SetRows(rows)
}

// ── dcstat ─────────────────────────────────────────────────────────────

func (m *Module) attachDcstat() error {
	if err := LoadDcstatObjects(&m.dcObjs, nil); err != nil {
		m.errStr = "dcstat load: " + err.Error(); return err
	}
	kp0, err := link.Kprobe("__d_lookup", m.dcObjs.D_lookupEntry, nil)
	if err != nil { m.dcObjs.Close(); m.errStr = err.Error(); return err }
	m.dcKps[0] = kp0
	kp1, err := link.Kretprobe("__d_lookup", m.dcObjs.D_lookupReturn, nil)
	if err != nil { kp0.Close(); m.dcObjs.Close(); m.errStr = err.Error(); return err }
	m.dcKps[1] = kp1; m.errStr = ""; return nil
}

func (m *Module) detachDcstat() {
	for i := range m.dcKps { if m.dcKps[i] != nil { m.dcKps[i].Close(); m.dcKps[i] = nil } }
	m.dcObjs.Close(); m.errStr = ""
}

func (m *Module) readDcstat() {
	if m.dcObjs.DcCounts == nil { return }
	key0 := uint32(0); _ = m.dcObjs.DcCounts.Lookup(&key0, &m.dcTotal)
	key1 := uint32(1); _ = m.dcObjs.DcCounts.Lookup(&key1, &m.dcHits)
}

func (m *Module) viewDcstat() string {
	total := m.dcTotal
	hits := m.dcHits
	misses := total - hits
	var hitPct float64
	if total > 0 { hitPct = float64(hits) / float64(total) * 100 }

	var sb strings.Builder
	sb.WriteString(util.SectionHeader("Dentry Cache Statistics") + "\n\n")
	sb.WriteString(fmt.Sprintf("  LOOKUPS: %12d\n", total))
	sb.WriteString(fmt.Sprintf("  HITS:    %12d\n", hits))
	sb.WriteString(fmt.Sprintf("  MISSES:  %12d\n", misses))
	sb.WriteString(fmt.Sprintf("\n  Hit Rate: %.2f%%\n", hitPct))
	return sb.String()
}

// ── Update / View ──────────────────────────────────────────────────────

func (m *Module) ExportRows() ([]string, [][]string) {
	switch m.active {
	case 0:
		hdr := []string{"TIME","PID","UID","RET","COMM","FILE"}
		var rows [][]string
		for _, e := range m.openEvts { rows = append(rows, []string{e.Time.Format(time.RFC3339), strconv.Itoa(int(e.PID)), strconv.Itoa(int(e.UID)), strconv.Itoa(int(e.Ret)), e.Comm, e.Fname}) }
		return hdr, rows
	case 8:
		hdr := []string{"TIME","PID","RW","LAT_MS","COMM","FILE"}
		var rows [][]string
		for _, e := range m.fsEvts { rows = append(rows, []string{e.Time.Format(time.RFC3339), strconv.Itoa(int(e.PID)), e.RW, fmt.Sprintf("%.2f", float64(e.LatUs)/1000), e.Comm, e.Fname}) }
		return hdr, rows
	}
	return nil, nil
}

func (m *Module) Update(msg tea.Msg) (modules.Module, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		inner := msg.Width - 2
		m.openTable.SetColumns(util.FillLastColumn(openCols, inner, 24))
		m.flTable.SetColumns(util.FillLastColumn(fileCols, inner, 20))
		m.ssTable.SetColumns(util.FillLastColumn(statCols, inner, 24))
		m.syncTable.SetColumns(util.FillLastColumn(syncCols, inner, 8))
		m.fsTable.SetColumns(util.FillLastColumn(fileslowerCols, inner, 20))
		m.mnTable.SetColumns(util.FillLastColumn(mountCols, inner, 8))
		m.ForceRebuildNow()
		return m, nil
	case modules.TickMsg:
		m.TickRate()
		if m.attached {
			switch m.active {
			case 0: m.drainOpen(); if m.NeedsRebuild() { m.rebuildOpenRows() }
			case 1: m.drainFilelife(); if m.NeedsRebuild() { m.rebuildFilelifeRows() }
			case 2: m.readFiletop()
			case 3: m.readCachestat()
			case 4: m.drainStatsnoop(); if m.NeedsRebuild() { m.rebuildStatsnoopRows() }
			case 5: m.drainSyncsnoop(); if m.NeedsRebuild() { m.rebuildSyncsnoopRows() }
			case 6: m.readVfsstat()
			case 7: m.drainMountsnoop(); if m.NeedsRebuild() { m.rebuildMountsnoopRows() }
			case 8: m.drainFileslower(); if m.NeedsRebuild() { m.rebuildFileslowerRows() }
			case 9: m.readDcstat()
			}
		}
	case tea.KeyMsg:
		switch msg.String() {
		case "up", "k": m.activeTable().MoveUp(1)
		case "down", "j": m.activeTable().MoveDown(1)
		}
	}
	return m, nil
}

func (m *Module) activeTable() *table.Model {
	switch m.active {
	case 1: return &m.flTable
	case 2: return &m.ftTable
	case 4: return &m.ssTable
	case 5: return &m.syncTable
	case 7: return &m.mnTable
	case 8: return &m.fsTable
	default: return &m.openTable
	}
}

func (m *Module) drainOpen() {
	n := 0
	for { select { case e := <-m.openCh: m.openEvts = append(m.openEvts, e); n++; default: goto doneOpen } }
doneOpen:
	m.AddEvents(uint64(n))
	if len(m.openEvts) > util.MaxEvents() { m.openEvts = m.openEvts[len(m.openEvts)-util.MaxEvents():] }
}

func (m *Module) drainFilelife() {
	n := 0
	for { select { case e := <-m.flCh: m.flEvts = append(m.flEvts, e); n++; default: goto doneFl } }
doneFl:
	m.AddEvents(uint64(n))
	if len(m.flEvts) > util.MaxEvents() { m.flEvts = m.flEvts[len(m.flEvts)-util.MaxEvents():] }
}

func (m *Module) drainStatsnoop() {
	n := 0
	for { select { case e := <-m.ssCh: m.ssEvts = append(m.ssEvts, e); n++; default: goto doneSs } }
doneSs:
	m.AddEvents(uint64(n))
	if len(m.ssEvts) > util.MaxEvents() { m.ssEvts = m.ssEvts[len(m.ssEvts)-util.MaxEvents():] }
}

func (m *Module) drainSyncsnoop() {
	n := 0
	for { select { case e := <-m.syncCh: m.syncEvts = append(m.syncEvts, e); n++; default: goto doneSync } }
doneSync:
	m.AddEvents(uint64(n))
	if len(m.syncEvts) > util.MaxEvents() { m.syncEvts = m.syncEvts[len(m.syncEvts)-util.MaxEvents():] }
}

func (m *Module) rebuildOpenRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.openEvts) - 1; i >= 0; i-- {
		e := m.openEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, strconv.Itoa(int(e.UID)), strconv.Itoa(int(e.Ret)), e.Comm, tailStr(e.Fname, 48)}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.openTable.SetRows(rows)
}

func (m *Module) rebuildFilelifeRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.flEvts) - 1; i >= 0; i-- {
		e := m.flEvts[i]
		span := ""
		if e.SpanUs > 0 { span = strconv.FormatUint(e.SpanUs/1000, 10) }
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, e.Op, span, e.Comm, tailStr(e.Fname, 40)}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.flTable.SetRows(rows)
}

func (m *Module) rebuildStatsnoopRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.ssEvts) - 1; i >= 0; i-- {
		e := m.ssEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, strconv.Itoa(int(e.Ret)), e.Comm, tailStr(e.Fname, 52)}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.ssTable.SetRows(rows)
}

func (m *Module) rebuildSyncsnoopRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.syncEvts) - 1; i >= 0; i-- {
		e := m.syncEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, strconv.FormatUint(e.LatUs, 10), e.Comm, e.Syscall}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.syncTable.SetRows(rows)
}

func (m *Module) View(width, height int) string {
	if m.errStr != "" {
		return util.ErrView(m.errStr)
	}
	switch m.active {
	case 0:
		hdr := util.SectionHeader(fmt.Sprintf("File Opens  (%d captured)", len(m.openEvts)))
		m.openTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.openTable.View(), util.HLPin, util.HLTimestamp, util.HLPath)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 1:
		hdr := util.SectionHeader(fmt.Sprintf("File Lifetimes  (%d events)", len(m.flEvts)))
		m.flTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.flTable.View(), util.HLPin, util.HLTimestamp, util.HLPath)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 2:
		hdr := util.SectionHeader(fmt.Sprintf("File I/O Top  (%d processes)", len(m.ftTable.Rows())))
		m.ftTable.SetHeight(height - 4)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, m.ftTable.View())
	case 3:
		return m.viewCachestat(width)
	case 4:
		hdr := util.SectionHeader(fmt.Sprintf("stat() Calls  (%d captured)", len(m.ssEvts)))
		m.ssTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.ssTable.View(), util.HLPin, util.HLTimestamp, util.HLPath)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 5:
		hdr := util.SectionHeader(fmt.Sprintf("Sync Operations  (%d captured)", len(m.syncEvts)))
		m.syncTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.syncTable.View(), util.HLPin, util.HLTimestamp)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 6:
		return m.viewVfsstat()
	case 7:
		hdr := util.SectionHeader(fmt.Sprintf("Mount Events  (%d captured)", len(m.mnEvts)))
		m.mnTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.mnTable.View(), util.HLPin, util.HLTimestamp, util.HLPath)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 8:
		hdr := util.SectionHeader(fmt.Sprintf("Slow File I/O  (%d events >10ms)", len(m.fsEvts)))
		m.fsTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.fsTable.View(), util.HLPin, util.HLTimestamp, util.HLPath)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 9:
		return m.viewDcstat()
	default:
		return util.MockView(m.SubTabs()[m.active].Label)
	}
}

func (m *Module) viewVfsstat() string {
	names := [5]string{"READ", "WRITE", "FSYNC", "OPEN", "CREATE"}
	var sb strings.Builder
	sb.WriteString(util.SectionHeader("VFS Operation Counts") + "\n\n")
	for i, name := range names {
		sb.WriteString(fmt.Sprintf("  %-8s %12d\n", name+":", m.vsCounts[i]))
	}
	return sb.String()
}

func (m *Module) viewCachestat(width int) string {
	c := m.csCounts
	total := c.Hits + c.Misses
	var pct float64
	if total > 0 { pct = float64(c.Hits) / float64(total) * 100 }

	var sb strings.Builder
	sb.WriteString(util.SectionHeader("Page Cache Statistics") + "\n\n")
	sb.WriteString(fmt.Sprintf("  HITS:    %12d\n", c.Hits))
	sb.WriteString(fmt.Sprintf("  MISSES:  %12d\n", c.Misses))
	sb.WriteString(fmt.Sprintf("  DIRTIES: %12d\n", c.Dirties))
	sb.WriteString(fmt.Sprintf("  READS:   %12d\n", c.Reads))
	sb.WriteString(fmt.Sprintf("\n  Hit Rate: %.1f%%\n", pct))
	return sb.String()
}

// SelectedPID returns the PID at column 1 of the selected row.
// Returns "" for the histogram-style views (vfsstat, cachestat, dcstat).
func (m *Module) SelectedPID() string {
	switch m.active {
	case 3, 6, 9: // cachestat, vfsstat, dcstat — no rows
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

func (m *Module) Keys() []modules.KeyBinding {
	if m.active == 3 || m.active == 6 { return nil }
	return []modules.KeyBinding{{Key: "↑↓/jk", Help: "scroll"}}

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
