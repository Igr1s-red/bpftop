package security

import (
	"fmt"
	"net"
	"os"
	"strconv"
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


// capEventC matches struct cap_event in capable_bpf.c (28 bytes).
type capEventC struct {
	Pid  uint32
	Uid  uint32
	Cap  int32
	Ret  int32
	Comm [16]byte
}

type capEvt struct {
	Time time.Time
	PID  uint32
	UID  uint32
	Cap  int32
	Ret  int32
	Comm string
}

// bindEventC matches struct bind_event in bindsnoop_bpf.c (56 bytes).
// u32 pid,uid,addr (0-11), u8[16] addr6 (12-27), u16 af,port (28-31),
// s32 ret (32-35), u8[4] proto (36-39), u8[16] comm (40-55).
type bindEventC struct {
	Pid   uint32
	Uid   uint32
	Addr  uint32
	Addr6 [16]byte
	Af    uint16
	Port  uint16
	Ret   int32
	Proto [4]byte
	Comm  [16]byte
}

type bindEvt struct {
	Time  time.Time
	PID   uint32
	UID   uint32
	Proto string
	Addr  string
	Port  uint16
	Ret   int32
	Comm  string
}

// mprotectEventC matches struct mprotect_event in mprotectsnoop_bpf.c (48 bytes).
// u32 pid,uid (0-7), u64 addr,len (8-23), u32 prot (24-27), u8[16] comm (28-43), u8[4] pad (44-47).
type mprotectEventC struct {
	Pid  uint32
	Uid  uint32
	Addr uint64
	Len  uint64
	Prot uint32
	Comm [16]byte
	Pad  [4]byte
}

type mprotectEvt struct {
	Time time.Time
	PID  uint32
	UID  uint32
	Addr uint64
	Len  uint64
	Prot string
	Comm string
}

// sslEventC matches struct ssl_event in sslsniff_bpf.c (156 bytes).
// u32 pid,uid,len (0-11), u8 rw (12), u8[16] comm (13-28), u8[128] data (29-156) + _pad[3].
type sslEventC struct {
	Pid  uint32
	Uid  uint32
	Len  uint32
	RW   uint8
	Comm [16]byte
	Data [128]byte
	Pad  [3]byte
}

type sslEvt struct {
	Time time.Time
	PID  uint32
	UID  uint32
	RW   string
	Comm string
	Len  uint32
	Data string
}

// readlineEventC matches struct readline_event in bashreadline_bpf.c (100 bytes).
// u32 pid,uid (0-7), u8[16] comm (8-23), u8[80] line (24-103).
type readlineEventC struct {
	Pid  uint32
	Uid  uint32
	Comm [16]byte
	Line [80]byte
}

type readlineEvt struct {
	Time time.Time
	PID  uint32
	UID  uint32
	Comm string
	Line string
}

// socketEventC matches struct socket_event in socketsnoop_bpf.c (40 bytes).
// u32 pid,uid (0-7), s32 domain,type,protocol (8-19), u8[16] comm (20-35), u8[3] pad (36-38) + 1 implicit = 40.
type socketEventC struct {
	Pid      uint32
	Uid      uint32
	Domain   int32
	Type     int32
	Protocol int32
	Comm     [16]byte
	Pad      [3]byte
}

type socketEvt struct {
	Time     time.Time
	PID      uint32
	UID      uint32
	Domain   string
	SockType string
	Comm     string
}

// ── Module ─────────────────────────────────────────────────────────────

type Module struct {
	// 0=capable, 1=sslsniff, 2=bashreadline, 3=bindsnoop, 4=mprotectsnoop, 5=socketsnoop
	active int

	capObjs       CapableObjects
	capLinks      [2]link.Link
	capRb         *ringbuf.Reader
	capCh         chan capEvt
	capEvts       []capEvt
	capTbl        table.Model
	capLastFilter string // detect filter changes; bypasses rate-limit

	bsObjs  BindsnoopObjects
	bsLinks [4]link.Link
	bsRb    *ringbuf.Reader
	bsCh    chan bindEvt
	bsEvts  []bindEvt
	bsTbl   table.Model

	brlObjs  BashreadlineObjects
	brlLink  link.Link
	brlRb    *ringbuf.Reader
	brlCh    chan readlineEvt
	brlEvts  []readlineEvt
	brlTable table.Model

	mpObjs  MprotectsnoopObjects
	mpTp    link.Link
	mpRb    *ringbuf.Reader
	mpCh    chan mprotectEvt
	mpEvts  []mprotectEvt
	mpTable table.Model

	sockObjs  SocketsnoopObjects
	sockTp    link.Link
	sockRb    *ringbuf.Reader
	sockCh    chan socketEvt
	sockEvts  []socketEvt
	sockTable table.Model

	sslObjs  SslsniffObjects
	sslLinks [4]link.Link
	sslRb    *ringbuf.Reader
	sslCh    chan sslEvt
	sslEvts  []sslEvt
	sslTable table.Model

	util.ModuleBase
	errStr   string
	attached bool
}

var sslCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "UID", Width: 5},
	{Title: "COMM", Width: 10},
	{Title: "DIR", Width: 5},
	{Title: "LEN", Width: 6},
	{Title: "DATA", Width: 50},
}

// capColsDefault: initial column set used before the first WindowSizeMsg arrives.
// CAP width is replaced by resizeCapCols() once the terminal size is known.
var capColsDefault = []table.Column{
	{Title: "TIME",   Width: 9},
	{Title: "PID",    Width: 7},
	{Title: "UID",    Width: 5},
	{Title: "COMM",   Width: 16},
	{Title: "CAP",    Width: 22},
	{Title: "RESULT", Width: 7},
}

var readlineCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "UID", Width: 5},
	{Title: "COMM", Width: 10},
	{Title: "COMMAND", Width: 60},
}

var mprotectCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "UID", Width: 5},
	{Title: "COMM", Width: 14},
	{Title: "ADDR", Width: 18},
	{Title: "LEN", Width: 8},
	{Title: "PROT", Width: 14},
}

var socketCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "UID", Width: 5},
	{Title: "COMM", Width: 14},
	{Title: "DOMAIN", Width: 10},
	{Title: "TYPE", Width: 12},
}

var bindCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "UID", Width: 5},
	{Title: "COMM", Width: 14},
	{Title: "PROTO", Width: 5},
	{Title: "ADDR", Width: 21},
	{Title: "PORT", Width: 6},
	{Title: "RET", Width: 5},
}

func New() *Module {
	return &Module{
		capCh:  make(chan capEvt, 2000),
		capTbl: util.NewTable(capColsDefault),
		bsCh:      make(chan bindEvt, 2000),
		bsTbl:     util.NewTable(bindCols),
		sslCh:     make(chan sslEvt, 2000),
		sslTable:  util.NewTable(sslCols),
		brlCh:     make(chan readlineEvt, 2000),
		brlTable:  util.NewTable(readlineCols),
		mpCh:      make(chan mprotectEvt, 500),
		mpTable:   util.NewTable(mprotectCols),
		sockCh:    make(chan socketEvt, 2000),
		sockTable: util.NewTable(socketCols),
	}
}

func (m *Module) Name() string     { return "security" }
func (m *Module) TabLabel() string { return "  Sec  " }

func (m *Module) SubTabs() []modules.SubTabInfo {
	return []modules.SubTabInfo{
		{Label: "capable",       Live: true, Count: len(m.capEvts)},
		{Label: "sslsniff",      Live: true, Count: len(m.sslEvts)},
		{Label: "bashreadline",  Live: true, Count: len(m.brlEvts)},
		{Label: "bindsnoop",     Live: true, Count: len(m.bsEvts)},
		{Label: "mprotectsnoop", Live: true, Count: len(m.mpEvts)},
		{Label: "socketsnoop",   Live: true, Count: len(m.sockEvts)},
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
	case 0: return m.attachCapable()
	case 1: return m.attachSslsniff()
	case 2: return m.attachBashreadline()
	case 3: return m.attachBindsnoop()
	case 4: return m.attachMprotectsnoop()
	case 5: return m.attachSocketsnoop()
	}
	return nil
}

func (m *Module) detachActive() {
	switch m.active {
	case 0: m.detachCapable()
	case 1: m.detachSslsniff()
	case 2: m.detachBashreadline()
	case 3: m.detachBindsnoop()
	case 4: m.detachMprotectsnoop()
	case 5: m.detachSocketsnoop()
	}
}

// ── capable ────────────────────────────────────────────────────────────

func (m *Module) attachCapable() error {
	if err := LoadCapableObjects(&m.capObjs, nil); err != nil {
		m.errStr = err.Error()
		return err
	}
	lnk0, err := link.Kprobe("cap_capable", m.capObjs.CapCapable, nil)
	if err != nil {
		m.capObjs.Close()
		m.errStr = err.Error()
		return err
	}
	lnk1, err := link.Kretprobe("cap_capable", m.capObjs.CapCapableRet, nil)
	if err != nil {
		lnk0.Close()
		m.capObjs.Close()
		m.errStr = err.Error()
		return err
	}
	m.capLinks[0], m.capLinks[1] = lnk0, lnk1
	rb, err := ringbuf.NewReader(m.capObjs.Rb)
	if err != nil {
		lnk0.Close()
		lnk1.Close()
		m.capObjs.Close()
		m.errStr = err.Error()
		return err
	}
	m.capRb = rb

	go m.readCapable()
	return nil
}

func (m *Module) detachCapable() {
	if m.capRb != nil { m.capRb.Close(); m.capRb = nil }
	for i := range m.capLinks {
		if m.capLinks[i] != nil { m.capLinks[i].Close(); m.capLinks[i] = nil }
	}
	m.capObjs.Close()
	m.errStr = ""
}

func (m *Module) readCapable() {
	sz := int(unsafe.Sizeof(capEventC{}))
	for {
		rec, err := m.capRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*capEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := capEvt{
			Time: time.Now(), PID: raw.Pid, UID: raw.Uid,
			Cap: raw.Cap, Ret: raw.Ret, Comm: nullStr(raw.Comm[:]),
		}
		select { case m.capCh <- e: default: }
	}
}

// ── bashreadline ───────────────────────────────────────────────────────

func (m *Module) attachBashreadline() error {
	if err := LoadBashreadlineObjects(&m.brlObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	ex, err := link.OpenExecutable("/bin/bash")
	if err != nil { m.brlObjs.Close(); m.errStr = err.Error(); return err }
	lnk, err := ex.Uretprobe("readline", m.brlObjs.CaptureReadline, nil)
	if err != nil { m.brlObjs.Close(); m.errStr = err.Error(); return err }
	m.brlLink = lnk
	rb, err := ringbuf.NewReader(m.brlObjs.Rb)
	if err != nil { lnk.Close(); m.brlObjs.Close(); m.errStr = err.Error(); return err }
	m.brlRb = rb; m.errStr = ""; go m.readBashreadline(); return nil
}

func (m *Module) detachBashreadline() {
	if m.brlRb != nil { m.brlRb.Close(); m.brlRb = nil }
	if m.brlLink != nil { m.brlLink.Close(); m.brlLink = nil }
	m.brlObjs.Close(); m.errStr = ""
}

func (m *Module) readBashreadline() {
	sz := int(unsafe.Sizeof(readlineEventC{}))
	for {
		rec, err := m.brlRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*readlineEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := readlineEvt{
			Time: time.Now(), PID: raw.Pid, UID: raw.Uid,
			Comm: nullStr(raw.Comm[:]), Line: nullStr(raw.Line[:]),
		}
		select { case m.brlCh <- e: default: }
	}
}

func (m *Module) drainBashreadline() {
	n := 0
	for { select { case e := <-m.brlCh: m.brlEvts = append(m.brlEvts, e); n++; default: goto doneBrl } }
doneBrl:
	m.AddEvents(uint64(n))
	if len(m.brlEvts) > util.MaxEvents() { m.brlEvts = m.brlEvts[len(m.brlEvts)-util.MaxEvents():] }
}

func (m *Module) rebuildReadlineRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.brlEvts) - 1; i >= 0; i-- {
		e := m.brlEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, strconv.Itoa(int(e.UID)), e.Comm, e.Line}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.brlTable.SetRows(rows)
}

// ── bindsnoop ──────────────────────────────────────────────────────────

func (m *Module) attachBindsnoop() error {
	if err := LoadBindsnoopObjects(&m.bsObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk0, err := link.Kprobe("inet_bind", m.bsObjs.InetBind, nil)
	if err != nil { m.bsObjs.Close(); m.errStr = err.Error(); return err }
	m.bsLinks[0] = lnk0

	lnk1, err := link.Kretprobe("inet_bind", m.bsObjs.InetBindRet, nil)
	if err != nil { lnk0.Close(); m.bsObjs.Close(); m.errStr = err.Error(); return err }
	m.bsLinks[1] = lnk1

	lnk2, err := link.Kprobe("inet6_bind", m.bsObjs.Inet6Bind, nil)
	if err != nil {
		lnk0.Close(); lnk1.Close()
		m.bsObjs.Close(); m.errStr = err.Error(); return err
	}
	m.bsLinks[2] = lnk2

	lnk3, err := link.Kretprobe("inet6_bind", m.bsObjs.Inet6BindRet, nil)
	if err != nil {
		lnk0.Close(); lnk1.Close(); lnk2.Close()
		m.bsObjs.Close(); m.errStr = err.Error(); return err
	}
	m.bsLinks[3] = lnk3

	rb, err := ringbuf.NewReader(m.bsObjs.Rb)
	if err != nil {
		for i := range m.bsLinks { if m.bsLinks[i] != nil { m.bsLinks[i].Close(); m.bsLinks[i] = nil } }
		m.bsObjs.Close(); m.errStr = err.Error(); return err
	}
	m.bsRb = rb; m.errStr = ""; go m.readBindsnoop(); return nil
}

func (m *Module) detachBindsnoop() {
	if m.bsRb != nil { m.bsRb.Close(); m.bsRb = nil }
	for i := range m.bsLinks { if m.bsLinks[i] != nil { m.bsLinks[i].Close(); m.bsLinks[i] = nil } }
	m.bsObjs.Close(); m.errStr = ""
}

func (m *Module) readBindsnoop() {
	sz := int(unsafe.Sizeof(bindEventC{}))
	for {
		rec, err := m.bsRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*bindEventC)(unsafe.Pointer(&rec.RawSample[0]))
		var addr string
		if raw.Af == 10 { // AF_INET6
			addr = net.IP(raw.Addr6[:]).String()
		} else {
			addr = ipv4Str(raw.Addr)
		}
		e := bindEvt{
			Time:  time.Now(),
			PID:   raw.Pid,
			UID:   raw.Uid,
			Proto: nullStr(raw.Proto[:]),
			Addr:  addr,
			Port:  raw.Port,
			Ret:   raw.Ret,
			Comm:  nullStr(raw.Comm[:]),
		}
		select { case m.bsCh <- e: default: }
	}
}

func (m *Module) drainCapable() {
	n := 0
	for { select { case e := <-m.capCh: m.capEvts = append(m.capEvts, e); n++; default: goto doneCap } }
doneCap:
	m.AddEvents(uint64(n))
	if len(m.capEvts) > util.MaxEvents() { m.capEvts = m.capEvts[len(m.capEvts)-util.MaxEvents():] }
}

func (m *Module) drainBind() {
	n := 0
	for { select { case e := <-m.bsCh: m.bsEvts = append(m.bsEvts, e); n++; default: goto doneBind } }
doneBind:
	m.AddEvents(uint64(n))
	if len(m.bsEvts) > util.MaxEvents() { m.bsEvts = m.bsEvts[len(m.bsEvts)-util.MaxEvents():] }
}

func (m *Module) rebuildCapRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.capEvts) - 1; i >= 0; i-- {
		e := m.capEvts[i]
		result := "ALLOW"
		if e.Ret != 0 { result = "DENY" }
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, strconv.Itoa(int(e.UID)), e.Comm, capName(e.Cap), result}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.capTbl.SetRows(rows)
}

func (m *Module) rebuildBindRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.bsEvts) - 1; i >= 0; i-- {
		e := m.bsEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, strconv.Itoa(int(e.UID)), e.Comm, e.Proto, e.Addr, strconv.Itoa(int(e.Port)), strconv.Itoa(int(e.Ret))}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.bsTbl.SetRows(rows)
}

// ── mprotectsnoop ─────────────────────────────────────────────────────

func (m *Module) attachMprotectsnoop() error {
	if err := LoadMprotectsnoopObjects(&m.mpObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk, err := link.Tracepoint("syscalls", "sys_enter_mprotect", m.mpObjs.HandleMprotect, nil)
	if err != nil { m.mpObjs.Close(); m.errStr = err.Error(); return err }
	m.mpTp = lnk
	rb, err := ringbuf.NewReader(m.mpObjs.Rb)
	if err != nil { lnk.Close(); m.mpObjs.Close(); m.errStr = err.Error(); return err }
	m.mpRb = rb; m.errStr = ""; go m.readMprotectsnoop(); return nil
}

func (m *Module) detachMprotectsnoop() {
	if m.mpRb != nil { m.mpRb.Close(); m.mpRb = nil }
	if m.mpTp != nil { m.mpTp.Close(); m.mpTp = nil }
	m.mpObjs.Close(); m.errStr = ""
}

func (m *Module) readMprotectsnoop() {
	sz := int(unsafe.Sizeof(mprotectEventC{}))
	for {
		rec, err := m.mpRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*mprotectEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := mprotectEvt{
			Time: time.Now(), PID: raw.Pid, UID: raw.Uid,
			Addr: raw.Addr, Len: raw.Len, Prot: protStr(raw.Prot),
			Comm: nullStr(raw.Comm[:]),
		}
		select { case m.mpCh <- e: default: }
	}
}

func (m *Module) drainMprotect() {
	n := 0
	for { select { case e := <-m.mpCh: m.mpEvts = append(m.mpEvts, e); n++; default: goto doneMp } }
doneMp:
	m.AddEvents(uint64(n))
	if len(m.mpEvts) > util.MaxEvents() { m.mpEvts = m.mpEvts[len(m.mpEvts)-util.MaxEvents():] }
}

func (m *Module) rebuildMprotectRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.mpEvts) - 1; i >= 0; i-- {
		e := m.mpEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, strconv.Itoa(int(e.UID)), e.Comm, fmt.Sprintf("0x%x", e.Addr), strconv.FormatUint(e.Len, 10), e.Prot}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.mpTable.SetRows(rows)
}

// ── socketsnoop ────────────────────────────────────────────────────────

func (m *Module) attachSocketsnoop() error {
	if err := LoadSocketsnoopObjects(&m.sockObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk, err := link.Tracepoint("syscalls", "sys_enter_socket", m.sockObjs.HandleSocket, nil)
	if err != nil { m.sockObjs.Close(); m.errStr = err.Error(); return err }
	m.sockTp = lnk
	rb, err := ringbuf.NewReader(m.sockObjs.Rb)
	if err != nil { lnk.Close(); m.sockObjs.Close(); m.errStr = err.Error(); return err }
	m.sockRb = rb; m.errStr = ""; go m.readSocketsnoop(); return nil
}

func (m *Module) detachSocketsnoop() {
	if m.sockRb != nil { m.sockRb.Close(); m.sockRb = nil }
	if m.sockTp != nil { m.sockTp.Close(); m.sockTp = nil }
	m.sockObjs.Close(); m.errStr = ""
}

func (m *Module) readSocketsnoop() {
	sz := int(unsafe.Sizeof(socketEventC{}))
	for {
		rec, err := m.sockRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*socketEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := socketEvt{
			Time: time.Now(), PID: raw.Pid, UID: raw.Uid,
			Domain: domainStr(raw.Domain), SockType: sockTypeStr(raw.Type),
			Comm: nullStr(raw.Comm[:]),
		}
		select { case m.sockCh <- e: default: }
	}
}

func (m *Module) drainSocket() {
	n := 0
	for { select { case e := <-m.sockCh: m.sockEvts = append(m.sockEvts, e); n++; default: goto doneSock } }
doneSock:
	m.AddEvents(uint64(n))
	if len(m.sockEvts) > util.MaxEvents() { m.sockEvts = m.sockEvts[len(m.sockEvts)-util.MaxEvents():] }
}

func (m *Module) rebuildSocketRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.sockEvts) - 1; i >= 0; i-- {
		e := m.sockEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, strconv.Itoa(int(e.UID)), e.Comm, e.Domain, e.SockType}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.sockTable.SetRows(rows)
}

// ── sslsniff ───────────────────────────────────────────────────────────

func (m *Module) attachSslsniff() error {
	const libssl = "/usr/lib/x86_64-linux-gnu/libssl.so.3"
	// cilium/ebpf requires execute bits on the library; Debian/Kali package
	// them without execute bits. We run as root for BPF, so temporarily add +x.
	if info, err := os.Stat(libssl); err == nil && info.Mode()&0111 == 0 {
		orig := info.Mode()
		_ = os.Chmod(libssl, orig|0111)
		defer os.Chmod(libssl, orig) //nolint:errcheck
	}

	if err := LoadSslsniffObjects(&m.sslObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	ex, err := link.OpenExecutable("/usr/lib/x86_64-linux-gnu/libssl.so.3")
	if err != nil { m.sslObjs.Close(); m.errStr = err.Error(); return err }

	lnk0, err := ex.Uprobe("SSL_write", m.sslObjs.SslWriteEntry, nil)
	if err != nil { m.sslObjs.Close(); m.errStr = err.Error(); return err }
	m.sslLinks[0] = lnk0

	lnk1, err := ex.Uretprobe("SSL_write", m.sslObjs.SslWriteExit, nil)
	if err != nil {
		lnk0.Close(); m.sslObjs.Close(); m.errStr = err.Error(); return err
	}
	m.sslLinks[1] = lnk1

	lnk2, err := ex.Uprobe("SSL_read", m.sslObjs.SslReadEntry, nil)
	if err != nil {
		lnk0.Close(); lnk1.Close(); m.sslObjs.Close(); m.errStr = err.Error(); return err
	}
	m.sslLinks[2] = lnk2

	lnk3, err := ex.Uretprobe("SSL_read", m.sslObjs.SslReadExit, nil)
	if err != nil {
		lnk0.Close(); lnk1.Close(); lnk2.Close()
		m.sslObjs.Close(); m.errStr = err.Error(); return err
	}
	m.sslLinks[3] = lnk3

	rb, err := ringbuf.NewReader(m.sslObjs.Rb)
	if err != nil {
		for i := range m.sslLinks { if m.sslLinks[i] != nil { m.sslLinks[i].Close(); m.sslLinks[i] = nil } }
		m.sslObjs.Close(); m.errStr = err.Error(); return err
	}
	m.sslRb = rb; m.errStr = ""; go m.readSslsniff(); return nil
}

func (m *Module) detachSslsniff() {
	if m.sslRb != nil { m.sslRb.Close(); m.sslRb = nil }
	for i := range m.sslLinks { if m.sslLinks[i] != nil { m.sslLinks[i].Close(); m.sslLinks[i] = nil } }
	m.sslObjs.Close(); m.errStr = ""
}

func (m *Module) readSslsniff() {
	sz := int(unsafe.Sizeof(sslEventC{}))
	for {
		rec, err := m.sslRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*sslEventC)(unsafe.Pointer(&rec.RawSample[0]))
		dir := "READ"
		if raw.RW == 1 { dir = "WRITE" }
		data := sanitize(raw.Data[:raw.Len])
		e := sslEvt{
			Time: time.Now(), PID: raw.Pid, UID: raw.Uid,
			RW: dir, Comm: nullStr(raw.Comm[:]),
			Len: raw.Len, Data: data,
		}
		select { case m.sslCh <- e: default: }
	}
}

func (m *Module) drainSslsniff() {
	n := 0
	for { select { case e := <-m.sslCh: m.sslEvts = append(m.sslEvts, e); n++; default: goto doneSsl } }
doneSsl:
	m.AddEvents(uint64(n))
	if len(m.sslEvts) > util.MaxEvents() { m.sslEvts = m.sslEvts[len(m.sslEvts)-util.MaxEvents():] }
}

func (m *Module) rebuildSslRows() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.sslEvts) - 1; i >= 0; i-- {
		e := m.sslEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, strconv.Itoa(int(e.UID)), e.Comm, e.RW, strconv.Itoa(int(e.Len)), e.Data}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.sslTable.SetRows(rows)
}

func (m *Module) ExportRows() ([]string, [][]string) {
	switch m.active {
	case 0:
		hdr := []string{"TIME","PID","UID","COMM","CAP","RESULT"}
		var rows [][]string
		for _, e := range m.capEvts {
			res := "ALLOW"
			if e.Ret != 0 { res = "DENY" }
			rows = append(rows, []string{e.Time.Format(time.RFC3339), strconv.Itoa(int(e.PID)), strconv.Itoa(int(e.UID)), e.Comm, capName(e.Cap), res})
		}
		return hdr, rows
	case 2:
		hdr := []string{"TIME","PID","UID","COMM","LINE"}
		var rows [][]string
		for _, e := range m.brlEvts { rows = append(rows, []string{e.Time.Format(time.RFC3339), strconv.Itoa(int(e.PID)), strconv.Itoa(int(e.UID)), e.Comm, e.Line}) }
		return hdr, rows
	}
	return nil, nil
}

// ── Update / View ──────────────────────────────────────────────────────

func (m *Module) Update(msg tea.Msg) (modules.Module, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		inner := msg.Width - 2
		// CAP/DATA/LINE/TARGET columns expand to fill remaining panel width.
		m.capTbl.SetColumns(util.FillLastColumn(capColsDefault, inner, 22))
		m.sslTable.SetColumns(util.FillLastColumn(sslCols, inner, 30))
		m.brlTable.SetColumns(util.FillLastColumn(readlineCols, inner, 30))
		m.bsTbl.SetColumns(util.FillLastColumn(bindCols, inner, 6))
		m.mpTable.SetColumns(util.FillLastColumn(mprotectCols, inner, 8))
		m.sockTable.SetColumns(util.FillLastColumn(socketCols, inner, 8))
		m.ForceRebuildNow()
		return m, nil
	case modules.TickMsg:
		m.TickRate()
		switch m.active {
		case 0:
			m.drainCapable() // drain every tick to prevent channel overflow
			if m.NeedsRebuild() {
				m.rebuildCapRows()
				m.capLastFilter = m.Filter()
			}
		case 1:
			m.drainSslsniff()
			if m.NeedsRebuild() { m.rebuildSslRows() }
		case 2:
			m.drainBashreadline()
			if m.NeedsRebuild() { m.rebuildReadlineRows() }
		case 3:
			m.drainBind()
			if m.NeedsRebuild() { m.rebuildBindRows() }
		case 4:
			m.drainMprotect()
			if m.NeedsRebuild() { m.rebuildMprotectRows() }
		case 5:
			m.drainSocket()
			if m.NeedsRebuild() { m.rebuildSocketRows() }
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
	case 1: return &m.sslTable
	case 2: return &m.brlTable
	case 3: return &m.bsTbl
	case 4: return &m.mpTable
	case 5: return &m.sockTable
	}
	return &m.capTbl
}

func (m *Module) View(_ int, height int) string {
	if m.errStr != "" {
		return util.ErrView(m.errStr)
	}
	switch m.active {
	case 0:
		hdr := util.SectionHeader(fmt.Sprintf("Capability Checks  (%d captured)", len(m.capEvts)))
		m.capTbl.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.capTbl.View(), util.HLPin, util.HLTimestamp, util.HLCap)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 1:
		hdr := util.SectionHeader(fmt.Sprintf("SSL/TLS Plaintext  (%d captured)", len(m.sslEvts)))
		m.sslTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.sslTable.View(), util.HLPin, util.HLTimestamp)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 2:
		hdr := util.SectionHeader(fmt.Sprintf("Bash Commands  (%d captured)", len(m.brlEvts)))
		m.brlTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.brlTable.View(), util.HLPin, util.HLTimestamp)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 3:
		hdr := util.SectionHeader(fmt.Sprintf("Socket Bind Events  (%d captured)", len(m.bsEvts)))
		m.bsTbl.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.bsTbl.View(), util.HLPin, util.HLTimestamp, util.HLIP)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 4:
		hdr := util.SectionHeader(fmt.Sprintf("mprotect() Calls  (%d captured)", len(m.mpEvts)))
		m.mpTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.mpTable.View(), util.HLPin, util.HLTimestamp)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	case 5:
		hdr := util.SectionHeader(fmt.Sprintf("Socket Creations  (%d captured)", len(m.sockEvts)))
		m.sockTable.SetHeight(height - 4)
		body := util.ApplyTableHighlights(m.sockTable.View(), util.HLPin, util.HLTimestamp)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
	default:
		return util.MockView(m.SubTabs()[m.active].Label)
	}
}

// SelectedPID returns the PID at column 1 of the selected row.
func (m *Module) SelectedPID() string {
	tbl := m.activeTable()
	rows := tbl.Rows()
	sel := tbl.Cursor()
	if sel < 0 || sel >= len(rows) || len(rows[sel]) < 2 {
		return ""
	}
	return rows[sel][1]
}

func (m *Module) Keys() []modules.KeyBinding {
	return []modules.KeyBinding{{Key: "↑↓/jk", Help: "scroll"}}
}

// ── helpers ────────────────────────────────────────────────────────────

var capNames = map[int32]string{
	0: "CAP_CHOWN", 1: "CAP_DAC_OVERRIDE", 2: "CAP_DAC_READ_SEARCH",
	3: "CAP_FOWNER", 4: "CAP_FSETID", 5: "CAP_KILL", 6: "CAP_SETGID",
	7: "CAP_SETUID", 8: "CAP_SETPCAP", 9: "CAP_LINUX_IMMUTABLE",
	10: "CAP_NET_BIND_SERVICE", 11: "CAP_NET_BROADCAST", 12: "CAP_NET_ADMIN",
	13: "CAP_NET_RAW", 14: "CAP_IPC_LOCK", 15: "CAP_IPC_OWNER",
	16: "CAP_SYS_MODULE", 17: "CAP_SYS_RAWIO", 18: "CAP_SYS_CHROOT",
	19: "CAP_SYS_PTRACE", 20: "CAP_SYS_PACCT", 21: "CAP_SYS_ADMIN",
	22: "CAP_SYS_BOOT", 23: "CAP_SYS_NICE", 24: "CAP_SYS_RESOURCE",
	25: "CAP_SYS_TIME", 26: "CAP_SYS_TTY_CONFIG", 27: "CAP_MKNOD",
	28: "CAP_LEASE", 29: "CAP_AUDIT_WRITE", 30: "CAP_AUDIT_CONTROL",
	31: "CAP_SETFCAP", 32: "CAP_MAC_OVERRIDE", 33: "CAP_MAC_ADMIN",
	34: "CAP_SYSLOG", 35: "CAP_WAKE_ALARM", 36: "CAP_BLOCK_SUSPEND",
	37: "CAP_AUDIT_READ", 38: "CAP_PERFMON", 39: "CAP_BPF",
	40: "CAP_CHECKPOINT_RESTORE",
}

func capName(c int32) string {
	if name, ok := capNames[c]; ok {
		return name
	}
	return fmt.Sprintf("CAP_%d", c)
}

func nullStr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func ipv4Str(n uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", n&0xFF, (n>>8)&0xFF, (n>>16)&0xFF, (n>>24)&0xFF)
}

func protStr(prot uint32) string {
	if prot == 0 {
		return "NONE"
	}
	var parts []string
	if prot&1 != 0 { parts = append(parts, "READ") }
	if prot&2 != 0 { parts = append(parts, "WRITE") }
	if prot&4 != 0 { parts = append(parts, "EXEC") }
	if len(parts) == 0 {
		return fmt.Sprintf("0x%x", prot)
	}
	result := parts[0]
	for _, p := range parts[1:] {
		result += "|" + p
	}
	return result
}

func domainStr(d int32) string {
	switch d {
	case 1:  return "AF_UNIX"
	case 2:  return "AF_INET"
	case 3:  return "AF_AX25"
	case 10: return "AF_INET6"
	case 16: return "AF_NETLINK"
	case 17: return "AF_PACKET"
	}
	return fmt.Sprintf("AF_%d", d)
}

// sanitize replaces non-printable bytes with '.' and trims at the first null.
func sanitize(b []byte) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 { break }
		if c < 32 || c > 126 { c = '.' }
		out = append(out, c)
	}
	return string(out)
}

func sockTypeStr(t int32) string {
	// mask off SOCK_NONBLOCK (2048) and SOCK_CLOEXEC (524288)
	switch t & 0xF {
	case 1: return "SOCK_STREAM"
	case 2: return "SOCK_DGRAM"
	case 3: return "SOCK_RAW"
	case 4: return "SOCK_RDM"
	case 5: return "SOCK_SEQPACKET"
	case 6: return "SOCK_DCCP"
	case 10: return "SOCK_PACKET"
	}
	return fmt.Sprintf("SOCK_%d", t)
}
