package network

import (
	"fmt"
	"net"
	"strconv"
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

// ── event types ────────────────────────────────────────────────────────

type connEvt struct {
	Time         time.Time
	PID          uint32
	SrcIP, DstIP string
	Sport, Dport uint16
	Comm         string
}

type lifeEvt struct {
	Time         time.Time
	PID          uint32
	SrcIP, DstIP string
	Sport, Dport uint16
	Comm         string
	SpanUs       uint64
	TxB, RxB     uint64
}

type dropEvt struct {
	Time         time.Time
	PID          uint32
	SrcIP, DstIP string
	Sport, Dport uint16
	State        uint8
	Comm         string
}

type statesEvt struct {
	Time     time.Time
	PID      uint32
	SrcIP    string
	Lport    uint16
	Dport    uint16
	OldState uint8
	NewState uint8
	DeltaUs  uint64
	Comm     string
}

type listenEvt struct {
	Time    time.Time
	PID     uint32
	UID     uint32
	Addr    string
	Port    uint16
	Backlog int32
	Proto   string
	Comm    string
}

type udpConnEvt struct {
	Time         time.Time
	PID          uint32
	SrcIP, DstIP string
	Sport, Dport uint16
	Comm         string
}

type ghlEvt struct {
	Time    time.Time
	PID     uint32
	UID     uint32
	Comm    string
	Host    string
	DeltaUs uint64
}

type connectEventC struct {
	Pid    uint32
	Uid    uint32
	Saddr  uint32
	Daddr  uint32
	Saddr6 [16]byte
	Daddr6 [16]byte
	Af     uint16
	Sport  uint16
	Dport  uint16
	Comm   [16]byte
	Pad    [2]byte
}

type acceptEventC struct {
	Pid    uint32
	Uid    uint32
	Laddr  uint32
	Raddr  uint32
	Laddr6 [16]byte
	Raddr6 [16]byte
	Af     uint16
	Lport  uint16
	Rport  uint16
	Comm   [16]byte
	Pad    [2]byte
}

type retransEventC struct {
	Pid    uint32
	Saddr  uint32
	Daddr  uint32
	Saddr6 [16]byte
	Daddr6 [16]byte
	Af     uint16
	Sport  uint16
	Dport  uint16
	State  uint8
	Comm   [16]byte
	Pad    [1]byte
}

// tcplifeEventC matches struct tcplife_event in tcplife_bpf.c (96 bytes).
type tcplifeEventC struct {
	Pid    uint32
	Uid    uint32
	Laddr  uint32
	Raddr  uint32
	Laddr6 [16]byte
	Raddr6 [16]byte
	Af     uint16
	Lport  uint16
	Dport  uint16
	Comm   [16]byte
	Pad    [2]byte
	SpanUs uint64
	TxB    uint64
	RxB    uint64
}

// tcpdropEventC matches struct drop_event in tcpdrop_bpf.c (68 bytes).
// u32×3 (0-11), u8[16]×2 (12-43), u16×3 (44-49), u8 state (50), u8[16] comm (51-66), u8[1] pad (67).
type tcpdropEventC struct {
	Pid    uint32
	Saddr  uint32
	Daddr  uint32
	Saddr6 [16]byte
	Daddr6 [16]byte
	Af     uint16
	Sport  uint16
	Dport  uint16
	State  uint8
	Comm   [16]byte
	Pad    [1]byte
}

// tcpstatesEventC matches struct state_event in tcpstates_bpf.c (80 bytes).
// u32×3 (0-11), u8[16]×2 (12-43), u16×3 (44-49), u8×2 (50-51), u8[16] comm (52-67),
// u8[4] implicit pad (68-71), u64 delta_us (72-79).
type tcpstatesEventC struct {
	Pid      uint32
	Saddr    uint32
	Daddr    uint32
	Saddr6   [16]byte
	Daddr6   [16]byte
	Af       uint16
	Lport    uint16
	Dport    uint16
	Oldstate uint8
	Newstate uint8
	Comm     [16]byte
	Pad      [4]byte
	DeltaUs  uint64
}

// udpEventC matches struct udp_event in udpconnect_bpf.c.
type udpEventC struct {
	Pid    uint32
	Uid    uint32
	Saddr  uint32
	Daddr  uint32
	Saddr6 [16]byte
	Daddr6 [16]byte
	Af     uint16
	Sport  uint16
	Dport  uint16
	Comm   [16]byte
	Pad    [2]byte
}

// dnsEventC matches struct dns_event in gethostlatency_bpf.c.
type dnsEventC struct {
	Pid     uint32
	Uid     uint32
	Comm    [16]byte
	Host    [80]byte
	DeltaUs uint64
}

// listenEventC matches struct listen_event in solisten_bpf.c (56 bytes).
// u32×3 (0-11), u8[16] laddr6 (12-27), u16×2 (28-31), s32 backlog (32-35),
// u8[16] comm (36-51), u8[4] proto (52-55).
type listenEventC struct {
	Pid     uint32
	Uid     uint32
	Laddr   uint32
	Laddr6  [16]byte
	Af      uint16
	Lport   uint16
	Backlog int32
	Comm    [16]byte
	Proto   [4]byte
}

// ── Module ─────────────────────────────────────────────────────────────

type Module struct {
	// 0=tcpconnect, 1=tcpaccept, 2=tcpretrans, 3=tcplife, 4=tcptop,
	// 5=tcpdrop, 6=tcpstates, 7=solisten, 8=udpconnect, 9=gethostlatency
	active int

	connObjs  ConnectObjects
	connLinks []link.Link
	connRb    *ringbuf.Reader
	connCh    chan connEvt
	connEvts  []connEvt
	connTable table.Model

	accObjs  AcceptObjects
	accLink  link.Link
	accRb    *ringbuf.Reader
	accCh    chan connEvt
	accEvts  []connEvt
	accTable table.Model

	retObjs  RetransObjects
	retLink  link.Link
	retRb    *ringbuf.Reader
	retCh    chan connEvt
	retEvts  []connEvt
	retTable table.Model

	lifeObjs  TcplifeObjects
	lifeLink  link.Link
	lifeRb    *ringbuf.Reader
	lifeCh    chan lifeEvt
	lifeEvts  []lifeEvt
	lifeTable table.Model

	dropObjs  TcpdropObjects
	dropLink  link.Link
	dropRb    *ringbuf.Reader
	dropCh    chan dropEvt
	dropEvts  []dropEvt
	dropTable table.Model

	statesObjs  TcpstatesObjects
	statesLink  link.Link
	statesRb    *ringbuf.Reader
	statesCh    chan statesEvt
	statesEvts  []statesEvt
	statesTable table.Model

	listenObjs  SolistenObjects
	listenLink  link.Link
	listenRb    *ringbuf.Reader
	listenCh    chan listenEvt
	listenEvts  []listenEvt
	listenTable table.Model

	topObjs  TcptopObjects
	topLinks [2]link.Link
	topRows  []table.Row
	topTable table.Model

	udpObjs  UdpconnectObjects
	udpLinks [4]link.Link
	udpRb    *ringbuf.Reader
	udpCh    chan udpConnEvt
	udpEvts  []udpConnEvt
	udpTable table.Model

	ghlObjs  GethostlatencyObjects
	ghlLinks [2]link.Link
	ghlRb    *ringbuf.Reader
	ghlCh    chan ghlEvt
	ghlEvts  []ghlEvt
	ghlTable table.Model

	util.ModuleBase
	errStr   string
	attached bool
}

type tcptopEntry struct {
	PID       uint32
	SendBytes uint64
	RecvBytes uint64
	Comm      string
}

var netCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "COMM", Width: 14},
	{Title: "SRC", Width: 21},
	{Title: "DST", Width: 21},
	{Title: "DPORT", Width: 6},
}

var lifeCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "COMM", Width: 14},
	{Title: "LADDR", Width: 21},
	{Title: "RADDR", Width: 21},
	{Title: "PORT", Width: 6},
	{Title: "TX_KB", Width: 7},
	{Title: "RX_KB", Width: 7},
	{Title: "SPAN_MS", Width: 9},
}

var dropCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "COMM", Width: 14},
	{Title: "SRC", Width: 21},
	{Title: "DST", Width: 21},
	{Title: "DPORT", Width: 6},
	{Title: "STATE", Width: 14},
}

var statesCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "COMM", Width: 14},
	{Title: "SADDR", Width: 21},
	{Title: "LPORT", Width: 6},
	{Title: "DPORT", Width: 6},
	{Title: "OLD→NEW", Width: 25},
	{Title: "DELTA_MS", Width: 9},
}

var topCols = []table.Column{
	{Title: "PID", Width: 7},
	{Title: "COMM", Width: 16},
	{Title: "SEND_KB", Width: 9},
	{Title: "RECV_KB", Width: 9},
	{Title: "TOTAL_KB", Width: 10},
}

var udpCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "COMM", Width: 14},
	{Title: "SRC", Width: 21},
	{Title: "DST", Width: 21},
	{Title: "DPORT", Width: 6},
}

var ghlCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "COMM", Width: 14},
	{Title: "HOST", Width: 40},
	{Title: "LAT_MS", Width: 8},
}

var listenCols = []table.Column{
	{Title: "TIME", Width: 9},
	{Title: "PID", Width: 7},
	{Title: "UID", Width: 5},
	{Title: "COMM", Width: 14},
	{Title: "PROTO", Width: 5},
	{Title: "ADDR", Width: 21},
	{Title: "PORT", Width: 6},
	{Title: "BACKLOG", Width: 8},
}

func New() *Module {
	return &Module{
		connCh:      make(chan connEvt, 2000),
		accCh:       make(chan connEvt, 2000),
		retCh:       make(chan connEvt, 2000),
		lifeCh:      make(chan lifeEvt, 2000),
		dropCh:      make(chan dropEvt, 2000),
		statesCh:    make(chan statesEvt, 2000),
		listenCh:    make(chan listenEvt, 2000),
		udpCh:       make(chan udpConnEvt, 2000),
		ghlCh:       make(chan ghlEvt, 2000),
		connTable:   util.NewTable(netCols),
		accTable:    util.NewTable(netCols),
		retTable:    util.NewTable(netCols),
		lifeTable:   util.NewTable(lifeCols),
		dropTable:   util.NewTable(dropCols),
		statesTable: util.NewTable(statesCols),
		listenTable: util.NewTable(listenCols),
		topTable:    util.NewTable(topCols),
		udpTable:    util.NewTable(udpCols),
		ghlTable:    util.NewTable(ghlCols),
	}
}

func (m *Module) Name() string     { return "network" }
func (m *Module) TabLabel() string { return "  Net  " }

func (m *Module) SubTabs() []modules.SubTabInfo {
	connCount := 0
	if m.active <= 1 { connCount = len(*m.activeConnEvts()) }
	return []modules.SubTabInfo{
		{Label: "tcpconnect",     Live: true, Count: connCount},
		{Label: "tcpaccept",      Live: true, Count: connCount},
		{Label: "tcpretrans",     Live: true, Count: len(m.retEvts)},
		{Label: "tcplife",        Live: true, Count: len(m.lifeEvts)},
		{Label: "tcptop",         Live: true, Count: -1},
		{Label: "tcpdrop",        Live: true, Count: len(m.dropEvts)},
		{Label: "tcpstates",      Live: true, Count: len(m.statesEvts)},
		{Label: "solisten",       Live: true, Count: len(m.listenEvts)},
		{Label: "udpconnect",     Live: true, Count: len(m.udpEvts)},
		{Label: "gethostlatency", Live: true, Count: len(m.ghlEvts)},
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
	case 0: return m.attachConnect()
	case 1: return m.attachAccept()
	case 2: return m.attachRetrans()
	case 3: return m.attachTcplife()
	case 4: return m.attachTcptop()
	case 5: return m.attachTcpdrop()
	case 6: return m.attachTcpstates()
	case 7: return m.attachSolisten()
	case 8: return m.attachUdpconnect()
	case 9: return m.attachGethostlatency()
	}
	return nil
}

func (m *Module) detachActive() {
	switch m.active {
	case 0: m.detachConnect()
	case 1: m.detachAccept()
	case 2: m.detachRetrans()
	case 3: m.detachTcplife()
	case 4: m.detachTcptop()
	case 5: m.detachTcpdrop()
	case 6: m.detachTcpstates()
	case 7: m.detachSolisten()
	case 8: m.detachUdpconnect()
	case 9: m.detachGethostlatency()
	}
}

// ── connect ─────────────────────────────────────────────────────────

func (m *Module) attachConnect() error {
	if err := LoadConnectObjects(&m.connObjs, nil); err != nil {
		m.errStr = err.Error()
		return err
	}
	type probe struct {
		sym  string
		prog *ebpf.Program
		ret  bool
	}
	probes := []probe{
		{"tcp_v4_connect", m.connObjs.TcpV4Connect, false},
		{"tcp_v4_connect", m.connObjs.TcpV4ConnectRet, true},
		{"tcp_v6_connect", m.connObjs.TcpV6Connect, false},
		{"tcp_v6_connect", m.connObjs.TcpV6ConnectRet, true},
	}
	for _, p := range probes {
		var lnk link.Link
		var err error
		if p.ret {
			lnk, err = link.Kretprobe(p.sym, p.prog, nil)
		} else {
			lnk, err = link.Kprobe(p.sym, p.prog, nil)
		}
		if err != nil {
			for _, l := range m.connLinks { l.Close() }
			m.connLinks = nil
			m.connObjs.Close()
			m.errStr = err.Error()
			return err
		}
		m.connLinks = append(m.connLinks, lnk)
	}
	rb, err := ringbuf.NewReader(m.connObjs.Rb)
	if err != nil {
		for _, l := range m.connLinks { l.Close() }
		m.connObjs.Close()
		m.errStr = err.Error()
		return err
	}
	m.connRb = rb
	m.errStr = ""
	go m.readConnect()
	return nil
}

func (m *Module) detachConnect() {
	if m.connRb != nil { m.connRb.Close(); m.connRb = nil }
	for _, l := range m.connLinks { l.Close() }
	m.connLinks = nil
	m.connObjs.Close()
}

func (m *Module) readConnect() {
	sz := int(unsafe.Sizeof(connectEventC{}))
	for {
		rec, err := m.connRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*connectEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := connEvt{Time: time.Now(), PID: raw.Pid, Sport: raw.Sport, Dport: raw.Dport, Comm: nullStr(raw.Comm[:])}
		if raw.Af == 10 {
			e.SrcIP = net.IP(raw.Saddr6[:]).String()
			e.DstIP = net.IP(raw.Daddr6[:]).String()
		} else {
			e.SrcIP = ipv4Str(raw.Saddr)
			e.DstIP = ipv4Str(raw.Daddr)
		}
		select { case m.connCh <- e: default: }
	}
}

// ── accept ──────────────────────────────────────────────────────────

func (m *Module) attachAccept() error {
	if err := LoadAcceptObjects(&m.accObjs, nil); err != nil {
		m.errStr = err.Error()
		return err
	}
	lnk, err := link.Kretprobe("inet_csk_accept", m.accObjs.InetCskAcceptRet, nil)
	if err != nil {
		m.accObjs.Close()
		m.errStr = err.Error()
		return err
	}
	m.accLink = lnk
	rb, err := ringbuf.NewReader(m.accObjs.Rb)
	if err != nil {
		lnk.Close(); m.accObjs.Close()
		m.errStr = err.Error()
		return err
	}
	m.accRb = rb
	m.errStr = ""
	go m.readAccept()
	return nil
}

func (m *Module) detachAccept() {
	if m.accRb != nil { m.accRb.Close(); m.accRb = nil }
	if m.accLink != nil { m.accLink.Close(); m.accLink = nil }
	m.accObjs.Close()
}

func (m *Module) readAccept() {
	sz := int(unsafe.Sizeof(acceptEventC{}))
	for {
		rec, err := m.accRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*acceptEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := connEvt{Time: time.Now(), PID: raw.Pid, Sport: raw.Lport, Dport: raw.Rport, Comm: nullStr(raw.Comm[:])}
		if raw.Af == 10 {
			e.SrcIP = net.IP(raw.Laddr6[:]).String()
			e.DstIP = net.IP(raw.Raddr6[:]).String()
		} else {
			e.SrcIP = ipv4Str(raw.Laddr)
			e.DstIP = ipv4Str(raw.Raddr)
		}
		select { case m.accCh <- e: default: }
	}
}

// ── retrans ──────────────────────────────────────────────────────────

func (m *Module) attachRetrans() error {
	if err := LoadRetransObjects(&m.retObjs, nil); err != nil {
		m.errStr = err.Error()
		return err
	}
	lnk, err := link.Kprobe("tcp_retransmit_skb", m.retObjs.TcpRetransmitSkb, nil)
	if err != nil {
		m.retObjs.Close()
		m.errStr = err.Error()
		return err
	}
	m.retLink = lnk
	rb, err := ringbuf.NewReader(m.retObjs.Rb)
	if err != nil {
		lnk.Close(); m.retObjs.Close()
		m.errStr = err.Error()
		return err
	}
	m.retRb = rb
	m.errStr = ""
	go m.readRetrans()
	return nil
}

func (m *Module) detachRetrans() {
	if m.retRb != nil { m.retRb.Close(); m.retRb = nil }
	if m.retLink != nil { m.retLink.Close(); m.retLink = nil }
	m.retObjs.Close()
}

func (m *Module) readRetrans() {
	sz := int(unsafe.Sizeof(retransEventC{}))
	for {
		rec, err := m.retRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*retransEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := connEvt{Time: time.Now(), PID: raw.Pid, Sport: raw.Sport, Dport: raw.Dport, Comm: nullStr(raw.Comm[:])}
		if raw.Af == 10 {
			e.SrcIP = net.IP(raw.Saddr6[:]).String()
			e.DstIP = net.IP(raw.Daddr6[:]).String()
		} else {
			e.SrcIP = ipv4Str(raw.Saddr)
			e.DstIP = ipv4Str(raw.Daddr)
		}
		select { case m.retCh <- e: default: }
	}
}

// ── tcplife ──────────────────────────────────────────────────────────

func (m *Module) attachTcplife() error {
	if err := LoadTcplifeObjects(&m.lifeObjs, nil); err != nil {
		m.errStr = err.Error()
		return err
	}
	lnk, err := link.AttachTracing(link.TracingOptions{Program: m.lifeObjs.InetSockSetState})
	if err != nil {
		m.lifeObjs.Close()
		m.errStr = "inet_sock_set_state: " + err.Error()
		return err
	}
	m.lifeLink = lnk
	rb, err := ringbuf.NewReader(m.lifeObjs.Rb)
	if err != nil {
		lnk.Close(); m.lifeObjs.Close()
		m.errStr = err.Error()
		return err
	}
	m.lifeRb = rb
	m.errStr = ""
	go m.readTcplife()
	return nil
}

func (m *Module) detachTcplife() {
	if m.lifeRb != nil { m.lifeRb.Close(); m.lifeRb = nil }
	if m.lifeLink != nil { m.lifeLink.Close(); m.lifeLink = nil }
	m.lifeObjs.Close()
}

func (m *Module) readTcplife() {
	sz := int(unsafe.Sizeof(tcplifeEventC{}))
	for {
		rec, err := m.lifeRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*tcplifeEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := lifeEvt{
			Time:   time.Now(),
			PID:    raw.Pid,
			Sport:  raw.Lport,
			Dport:  raw.Dport,
			Comm:   nullStr(raw.Comm[:]),
			SpanUs: raw.SpanUs,
			TxB:    raw.TxB,
			RxB:    raw.RxB,
		}
		if raw.Af == 10 {
			e.SrcIP = net.IP(raw.Laddr6[:]).String()
			e.DstIP = net.IP(raw.Raddr6[:]).String()
		} else {
			e.SrcIP = ipv4Str(raw.Laddr)
			e.DstIP = ipv4Str(raw.Raddr)
		}
		select { case m.lifeCh <- e: default: }
	}
}

// ── tcpdrop ──────────────────────────────────────────────────────────

func (m *Module) attachTcpdrop() error {
	if err := util.RequireKsym("tcp_drop_reason", "kernel ≥ 5.18 required (older kernels used tcp_drop)"); err != nil {
		m.errStr = err.Error(); return err
	}
	if err := LoadTcpdropObjects(&m.dropObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk, err := link.Kprobe("tcp_drop_reason", m.dropObjs.TcpDropReason, nil)
	if err != nil {
		m.dropObjs.Close(); m.errStr = err.Error(); return err
	}
	m.dropLink = lnk
	rb, err := ringbuf.NewReader(m.dropObjs.Rb)
	if err != nil {
		lnk.Close(); m.dropObjs.Close(); m.errStr = err.Error(); return err
	}
	m.dropRb = rb; m.errStr = ""; go m.readTcpdrop(); return nil
}

func (m *Module) detachTcpdrop() {
	if m.dropRb != nil { m.dropRb.Close(); m.dropRb = nil }
	if m.dropLink != nil { m.dropLink.Close(); m.dropLink = nil }
	m.dropObjs.Close()
}

func (m *Module) readTcpdrop() {
	sz := int(unsafe.Sizeof(tcpdropEventC{}))
	for {
		rec, err := m.dropRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*tcpdropEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := dropEvt{
			Time:  time.Now(),
			PID:   raw.Pid,
			Sport: raw.Sport,
			Dport: raw.Dport,
			State: raw.State,
			Comm:  nullStr(raw.Comm[:]),
		}
		if raw.Af == 10 {
			e.SrcIP = net.IP(raw.Saddr6[:]).String()
			e.DstIP = net.IP(raw.Daddr6[:]).String()
		} else {
			e.SrcIP = ipv4Str(raw.Saddr)
			e.DstIP = ipv4Str(raw.Daddr)
		}
		select { case m.dropCh <- e: default: }
	}
}

// ── tcpstates ────────────────────────────────────────────────────────

func (m *Module) attachTcpstates() error {
	if err := LoadTcpstatesObjects(&m.statesObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk, err := link.AttachTracing(link.TracingOptions{Program: m.statesObjs.InetSockSetState})
	if err != nil {
		m.statesObjs.Close(); m.errStr = err.Error(); return err
	}
	m.statesLink = lnk
	rb, err := ringbuf.NewReader(m.statesObjs.Rb)
	if err != nil {
		lnk.Close(); m.statesObjs.Close(); m.errStr = err.Error(); return err
	}
	m.statesRb = rb; m.errStr = ""; go m.readTcpstates(); return nil
}

func (m *Module) detachTcpstates() {
	if m.statesRb != nil { m.statesRb.Close(); m.statesRb = nil }
	if m.statesLink != nil { m.statesLink.Close(); m.statesLink = nil }
	m.statesObjs.Close()
}

func (m *Module) readTcpstates() {
	sz := int(unsafe.Sizeof(tcpstatesEventC{}))
	for {
		rec, err := m.statesRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*tcpstatesEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := statesEvt{
			Time:     time.Now(),
			PID:      raw.Pid,
			Lport:    raw.Lport,
			Dport:    raw.Dport,
			OldState: raw.Oldstate,
			NewState: raw.Newstate,
			DeltaUs:  raw.DeltaUs,
			Comm:     nullStr(raw.Comm[:]),
		}
		if raw.Af == 10 {
			e.SrcIP = net.IP(raw.Saddr6[:]).String()
		} else {
			e.SrcIP = ipv4Str(raw.Saddr)
		}
		select { case m.statesCh <- e: default: }
	}
}

// ── solisten ─────────────────────────────────────────────────────────

func (m *Module) attachSolisten() error {
	if err := LoadSolistenObjects(&m.listenObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk, err := link.Kprobe("inet_listen", m.listenObjs.InetListen, nil)
	if err != nil {
		m.listenObjs.Close(); m.errStr = err.Error(); return err
	}
	m.listenLink = lnk
	rb, err := ringbuf.NewReader(m.listenObjs.Rb)
	if err != nil {
		lnk.Close(); m.listenObjs.Close(); m.errStr = err.Error(); return err
	}
	m.listenRb = rb; m.errStr = ""; go m.readSolisten(); return nil
}

func (m *Module) detachSolisten() {
	if m.listenRb != nil { m.listenRb.Close(); m.listenRb = nil }
	if m.listenLink != nil { m.listenLink.Close(); m.listenLink = nil }
	m.listenObjs.Close()
}

func (m *Module) readSolisten() {
	sz := int(unsafe.Sizeof(listenEventC{}))
	for {
		rec, err := m.listenRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*listenEventC)(unsafe.Pointer(&rec.RawSample[0]))
		var addr string
		if raw.Af == 10 {
			addr = net.IP(raw.Laddr6[:]).String()
		} else {
			addr = ipv4Str(raw.Laddr)
		}
		e := listenEvt{
			Time:    time.Now(),
			PID:     raw.Pid,
			UID:     raw.Uid,
			Addr:    addr,
			Port:    raw.Lport,
			Backlog: raw.Backlog,
			Proto:   nullStr(raw.Proto[:]),
			Comm:    nullStr(raw.Comm[:]),
		}
		select { case m.listenCh <- e: default: }
	}
}

// ── drain/rebuild helpers ─────────────────────────────────────────────

func (m *Module) drainConn() {
	evts := m.activeConnEvts()
	ch := m.activeConnCh()
	n := 0
	for { select { case e := <-ch: *evts = append(*evts, e); n++; default: goto doneConn } }
doneConn:
	m.AddEvents(uint64(n))
	if len(*evts) > 500 { *evts = (*evts)[len(*evts)-500:] }
}

func (m *Module) rebuildConn() {
	evts := *m.activeConnEvts()
	f := m.Filter()
	var rows []table.Row
	for i := len(evts) - 1; i >= 0; i-- {
		e := evts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, e.Comm, e.SrcIP, e.DstIP, strconv.Itoa(int(e.Dport))}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.activeConnTable().SetRows(rows)
}

func (m *Module) drainLife() {
	n := 0
	for { select { case e := <-m.lifeCh: m.lifeEvts = append(m.lifeEvts, e); n++; default: goto doneLife } }
doneLife:
	m.AddEvents(uint64(n))
	if len(m.lifeEvts) > 500 { m.lifeEvts = m.lifeEvts[len(m.lifeEvts)-500:] }
}

func (m *Module) rebuildLife() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.lifeEvts) - 1; i >= 0; i-- {
		e := m.lifeEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, e.Comm, e.SrcIP, e.DstIP, strconv.Itoa(int(e.Dport)), strconv.FormatUint(e.TxB/1024, 10), strconv.FormatUint(e.RxB/1024, 10), strconv.FormatUint(e.SpanUs/1000, 10)}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.lifeTable.SetRows(rows)
}

func (m *Module) drainDrop() {
	n := 0
	for { select { case e := <-m.dropCh: m.dropEvts = append(m.dropEvts, e); n++; default: goto doneDrop } }
doneDrop:
	m.AddEvents(uint64(n))
	if len(m.dropEvts) > 500 { m.dropEvts = m.dropEvts[len(m.dropEvts)-500:] }
}

func (m *Module) rebuildDrop() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.dropEvts) - 1; i >= 0; i-- {
		e := m.dropEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, e.Comm, e.SrcIP, e.DstIP, strconv.Itoa(int(e.Dport)), tcpStateName(e.State)}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.dropTable.SetRows(rows)
}

func (m *Module) drainStates() {
	n := 0
	for { select { case e := <-m.statesCh: m.statesEvts = append(m.statesEvts, e); n++; default: goto doneStates } }
doneStates:
	m.AddEvents(uint64(n))
	if len(m.statesEvts) > 500 { m.statesEvts = m.statesEvts[len(m.statesEvts)-500:] }
}

func (m *Module) rebuildStates() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.statesEvts) - 1; i >= 0; i-- {
		e := m.statesEvts[i]
		transition := tcpStateName(e.OldState) + "→" + tcpStateName(e.NewState)
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, e.Comm, e.SrcIP, strconv.Itoa(int(e.Lport)), strconv.Itoa(int(e.Dport)), transition, strconv.FormatUint(e.DeltaUs/1000, 10)}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.statesTable.SetRows(rows)
}

func (m *Module) drainListen() {
	n := 0
	for { select { case e := <-m.listenCh: m.listenEvts = append(m.listenEvts, e); n++; default: goto doneListen } }
doneListen:
	m.AddEvents(uint64(n))
	if len(m.listenEvts) > 500 { m.listenEvts = m.listenEvts[len(m.listenEvts)-500:] }
}

func (m *Module) rebuildListen() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.listenEvts) - 1; i >= 0; i-- {
		e := m.listenEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, strconv.Itoa(int(e.UID)), e.Comm, e.Proto, e.Addr, strconv.Itoa(int(e.Port)), strconv.Itoa(int(e.Backlog))}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.listenTable.SetRows(rows)
}

// ── active helpers ────────────────────────────────────────────────────

func (m *Module) activeConnEvts() *[]connEvt {
	switch m.active {
	case 0: return &m.connEvts
	case 1: return &m.accEvts
	default: return &m.retEvts
	}
}

func (m *Module) activeConnCh() <-chan connEvt {
	switch m.active {
	case 0: return m.connCh
	case 1: return m.accCh
	default: return m.retCh
	}
}

func (m *Module) activeConnTable() *table.Model {
	switch m.active {
	case 0: return &m.connTable
	case 1: return &m.accTable
	default: return &m.retTable
	}
}

func (m *Module) activeTable() *table.Model {
	switch m.active {
	case 0: return &m.connTable
	case 1: return &m.accTable
	case 2: return &m.retTable
	case 3: return &m.lifeTable
	case 4: return &m.topTable
	case 5: return &m.dropTable
	case 6: return &m.statesTable
	case 7: return &m.listenTable
	case 8: return &m.udpTable
	case 9: return &m.ghlTable
	default: return &m.connTable
	}
}

// ── tcptop ────────────────────────────────────────────────────────────

func (m *Module) attachTcptop() error {
	if err := LoadTcptopObjects(&m.topObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk0, err := link.Kprobe("tcp_sendmsg", m.topObjs.TcptopSend, nil)
	if err != nil { m.topObjs.Close(); m.errStr = err.Error(); return err }
	lnk1, err := link.Kprobe("tcp_cleanup_rbuf", m.topObjs.TcptopRecv, nil)
	if err != nil { lnk0.Close(); m.topObjs.Close(); m.errStr = err.Error(); return err }
	m.topLinks[0], m.topLinks[1] = lnk0, lnk1
	m.errStr = ""; return nil
}

func (m *Module) detachTcptop() {
	for i := range m.topLinks { if m.topLinks[i] != nil { m.topLinks[i].Close(); m.topLinks[i] = nil } }
	m.topObjs.Close(); m.errStr = ""
}

func (m *Module) readTcptop() {
	if m.topObjs.Stats == nil { return }
	var entries []tcptopEntry
	var key uint32
	var val TcptopTcptopStat
	iter := m.topObjs.Stats.Iterate()
	for iter.Next(&key, &val) {
		entries = append(entries, tcptopEntry{
			PID: key, SendBytes: val.SendBytes, RecvBytes: val.RecvBytes,
			Comm: nullStr(val.Comm[:]),
		})
	}
	// Sort by total bytes descending
	for i := 1; i < len(entries); i++ {
		for j := i; j > 0 && (entries[j].SendBytes+entries[j].RecvBytes) > (entries[j-1].SendBytes+entries[j-1].RecvBytes); j-- {
			entries[j], entries[j-1] = entries[j-1], entries[j]
		}
	}
	const maxTop = 20
	if len(entries) > maxTop { entries = entries[:maxTop] }
	rows := make([]table.Row, len(entries))
	for i, e := range entries {
		total := e.SendBytes + e.RecvBytes
		rows[i] = table.Row{
			strconv.Itoa(int(e.PID)), e.Comm,
			strconv.FormatUint(e.SendBytes/1024, 10),
			strconv.FormatUint(e.RecvBytes/1024, 10),
			strconv.FormatUint(total/1024, 10),
		}
	}
	m.topTable.SetRows(rows)
}

// ── udpconnect ────────────────────────────────────────────────────────

func (m *Module) attachUdpconnect() error {
	if err := LoadUdpconnectObjects(&m.udpObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	lnk0, err := link.Kprobe("ip4_datagram_connect", m.udpObjs.Ip4DatagramConnect, nil)
	if err != nil { m.udpObjs.Close(); m.errStr = err.Error(); return err }
	lnk1, err := link.Kretprobe("ip4_datagram_connect", m.udpObjs.Ip4DatagramConnectRet, nil)
	if err != nil { lnk0.Close(); m.udpObjs.Close(); m.errStr = err.Error(); return err }
	lnk2, err := link.Kprobe("ip6_datagram_connect", m.udpObjs.Ip6DatagramConnect, nil)
	if err != nil { lnk0.Close(); lnk1.Close(); m.udpObjs.Close(); m.errStr = err.Error(); return err }
	lnk3, err := link.Kretprobe("ip6_datagram_connect", m.udpObjs.Ip6DatagramConnectRet, nil)
	if err != nil { lnk0.Close(); lnk1.Close(); lnk2.Close(); m.udpObjs.Close(); m.errStr = err.Error(); return err }
	m.udpLinks[0], m.udpLinks[1], m.udpLinks[2], m.udpLinks[3] = lnk0, lnk1, lnk2, lnk3
	rb, err := ringbuf.NewReader(m.udpObjs.Rb)
	if err != nil {
		for i := range m.udpLinks { if m.udpLinks[i] != nil { m.udpLinks[i].Close(); m.udpLinks[i] = nil } }
		m.udpObjs.Close(); m.errStr = err.Error(); return err
	}
	m.udpRb = rb; m.errStr = ""; go m.readUdpconnect(); return nil
}

func (m *Module) detachUdpconnect() {
	if m.udpRb != nil { m.udpRb.Close(); m.udpRb = nil }
	for i := range m.udpLinks { if m.udpLinks[i] != nil { m.udpLinks[i].Close(); m.udpLinks[i] = nil } }
	m.udpObjs.Close()
}

func (m *Module) readUdpconnect() {
	sz := int(unsafe.Sizeof(udpEventC{}))
	for {
		rec, err := m.udpRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*udpEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := udpConnEvt{
			Time: time.Now(), PID: raw.Pid,
			Sport: raw.Sport, Dport: raw.Dport,
			Comm: nullStr(raw.Comm[:]),
		}
		if raw.Af == 10 {
			e.SrcIP = net.IP(raw.Saddr6[:]).String()
			e.DstIP = net.IP(raw.Daddr6[:]).String()
		} else {
			e.SrcIP = ipv4Str(raw.Saddr)
			e.DstIP = ipv4Str(raw.Daddr)
		}
		select { case m.udpCh <- e: default: }
	}
}

func (m *Module) drainUDP() {
	n := 0
	for { select { case e := <-m.udpCh: m.udpEvts = append(m.udpEvts, e); n++; default: goto doneUDP } }
doneUDP:
	m.AddEvents(uint64(n))
	if len(m.udpEvts) > 500 { m.udpEvts = m.udpEvts[len(m.udpEvts)-500:] }
}

func (m *Module) rebuildUDP() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.udpEvts) - 1; i >= 0; i-- {
		e := m.udpEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, e.Comm, e.SrcIP, e.DstIP, strconv.Itoa(int(e.Dport))}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.udpTable.SetRows(rows)
}

// ── gethostlatency ────────────────────────────────────────────────────

const libcPath = "/lib/x86_64-linux-gnu/libc.so.6"

func (m *Module) attachGethostlatency() error {
	if err := LoadGethostlatencyObjects(&m.ghlObjs, nil); err != nil {
		m.errStr = err.Error(); return err
	}
	ex, err := link.OpenExecutable(libcPath)
	if err != nil {
		m.ghlObjs.Close(); m.errStr = err.Error(); return err
	}
	lnk0, err := ex.Uprobe("getaddrinfo", m.ghlObjs.GetaddrinfoEnter, nil)
	if err != nil { m.ghlObjs.Close(); m.errStr = err.Error(); return err }
	lnk1, err := ex.Uretprobe("getaddrinfo", m.ghlObjs.GetaddrinfoExit, nil)
	if err != nil { lnk0.Close(); m.ghlObjs.Close(); m.errStr = err.Error(); return err }
	m.ghlLinks[0], m.ghlLinks[1] = lnk0, lnk1
	rb, err := ringbuf.NewReader(m.ghlObjs.Rb)
	if err != nil {
		lnk0.Close(); lnk1.Close(); m.ghlObjs.Close(); m.errStr = err.Error(); return err
	}
	m.ghlRb = rb; m.errStr = ""; go m.readGethostlatency(); return nil
}

func (m *Module) detachGethostlatency() {
	if m.ghlRb != nil { m.ghlRb.Close(); m.ghlRb = nil }
	for i := range m.ghlLinks { if m.ghlLinks[i] != nil { m.ghlLinks[i].Close(); m.ghlLinks[i] = nil } }
	m.ghlObjs.Close()
}

func (m *Module) readGethostlatency() {
	sz := int(unsafe.Sizeof(dnsEventC{}))
	for {
		rec, err := m.ghlRb.Read()
		if err != nil { return }
		if len(rec.RawSample) < sz { continue }
		raw := (*dnsEventC)(unsafe.Pointer(&rec.RawSample[0]))
		e := ghlEvt{
			Time: time.Now(), PID: raw.Pid, UID: raw.Uid,
			Comm:    nullStr(raw.Comm[:]),
			Host:    nullStr(raw.Host[:]),
			DeltaUs: raw.DeltaUs,
		}
		select { case m.ghlCh <- e: default: }
	}
}

func (m *Module) drainGHL() {
	n := 0
	for { select { case e := <-m.ghlCh: m.ghlEvts = append(m.ghlEvts, e); n++; default: goto doneGHL } }
doneGHL:
	m.AddEvents(uint64(n))
	if len(m.ghlEvts) > 500 { m.ghlEvts = m.ghlEvts[len(m.ghlEvts)-500:] }
}

func (m *Module) rebuildGHL() {
	f := m.Filter()
	var rows []table.Row
	for i := len(m.ghlEvts) - 1; i >= 0; i-- {
		e := m.ghlEvts[i]
		pid := strconv.Itoa(int(e.PID))
		ts := util.PinTime(e.Time.Format("15:04:05"), m.IsPinned(pid))
		cells := []string{ts, pid, e.Comm, e.Host, fmt.Sprintf("%.2f", float64(e.DeltaUs)/1000)}
		if !util.RowMatches(cells, f) { continue }
		rows = append(rows, table.Row(cells))
	}
	m.ghlTable.SetRows(rows)
}

func (m *Module) ExportRows() ([]string, [][]string) {
	switch m.active {
	case 0, 1, 2:
		evts := *m.activeConnEvts()
		hdr := []string{"TIME","PID","COMM","SRC","DST","DPORT"}
		var rows [][]string
		for _, e := range evts { rows = append(rows, []string{e.Time.Format(time.RFC3339), strconv.Itoa(int(e.PID)), e.Comm, e.SrcIP, e.DstIP, strconv.Itoa(int(e.Dport))}) }
		return hdr, rows
	case 5:
		hdr := []string{"TIME","PID","COMM","SRC","DST","DPORT","STATE"}
		var rows [][]string
		for _, e := range m.dropEvts { rows = append(rows, []string{e.Time.Format(time.RFC3339), strconv.Itoa(int(e.PID)), e.Comm, e.SrcIP, e.DstIP, strconv.Itoa(int(e.Dport)), tcpStateName(e.State)}) }
		return hdr, rows
	}
	return nil, nil
}

// ── Update / View ──────────────────────────────────────────────────────

func (m *Module) Update(msg tea.Msg) (modules.Module, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		inner := msg.Width - 2
		// Distribute extra width across all variable-content columns proportionally
		// (CSS-flex style) instead of dumping it all into one column. COMM, SRC, DST,
		// HOST, etc. each get a share so no single column wraps while others sit idle.
		m.connTable.SetColumns(util.FillFlex(netCols,     []int{2, 3, 4}, inner)) // COMM, SRC, DST
		m.accTable.SetColumns(util.FillFlex(netCols,      []int{2, 3, 4}, inner))
		m.retTable.SetColumns(util.FillFlex(netCols,      []int{2, 3, 4}, inner))
		m.lifeTable.SetColumns(util.FillFlex(lifeCols,    []int{2, 3, 4}, inner)) // COMM, LADDR, RADDR
		m.dropTable.SetColumns(util.FillFlex(dropCols,    []int{2, 3, 4}, inner)) // COMM, SRC, DST
		m.statesTable.SetColumns(util.FillFlex(statesCols,[]int{2, 3, 6}, inner)) // COMM, SADDR, transition
		m.topTable.SetColumns(util.FillColumn(topCols,    1, inner, 16))          // COMM
		m.udpTable.SetColumns(util.FillFlex(udpCols,      []int{2, 3, 4}, inner))
		m.ghlTable.SetColumns(util.FillFlex(ghlCols,      []int{2, 3},    inner)) // COMM, HOST
		m.listenTable.SetColumns(util.FillFlex(listenCols,[]int{3, 5},    inner)) // COMM, ADDR
		m.ForceRebuildNow()
		return m, nil
	case modules.TickMsg:
		m.TickRate()
		switch m.active {
		case 0, 1, 2:
			m.drainConn(); if m.NeedsRebuild() { m.rebuildConn() }
		case 3:
			m.drainLife(); if m.NeedsRebuild() { m.rebuildLife() }
		case 4:
			m.readTcptop()
		case 5:
			m.drainDrop(); if m.NeedsRebuild() { m.rebuildDrop() }
		case 6:
			m.drainStates(); if m.NeedsRebuild() { m.rebuildStates() }
		case 7:
			m.drainListen(); if m.NeedsRebuild() { m.rebuildListen() }
		case 8:
			m.drainUDP(); if m.NeedsRebuild() { m.rebuildUDP() }
		case 9:
			m.drainGHL(); if m.NeedsRebuild() { m.rebuildGHL() }
		}
	case tea.KeyMsg:
		switch msg.String() {
		case "up", "k":   m.activeTable().MoveUp(1)
		case "down", "j": m.activeTable().MoveDown(1)
		}
	}
	return m, nil
}

func (m *Module) View(width, height int) string {
	subtabs := m.SubTabs()
	label := subtabs[m.active].Label
	if m.errStr != "" {
		return util.ErrView(m.errStr)
	}
	if m.active == 4 {
		hdr := util.SectionHeader(fmt.Sprintf("TCP Top  (%d processes)", len(m.topTable.Rows())))
		m.topTable.SetHeight(height - 4)
		return lipgloss.JoinVertical(lipgloss.Left, hdr, m.topTable.View())
	}

	var count int
	switch m.active {
	case 3: count = len(m.lifeEvts)
	case 5: count = len(m.dropEvts)
	case 6: count = len(m.statesEvts)
	case 7: count = len(m.listenEvts)
	case 8: count = len(m.udpEvts)
	case 9: count = len(m.ghlEvts)
	default: count = len(*m.activeConnEvts())
	}

	hdr := util.SectionHeader(fmt.Sprintf("%s  (%d events)", label, count))
	m.activeTable().SetHeight(height - 4)
	body := util.ApplyTableHighlights(m.activeTable().View(), util.HLPin, util.HLTimestamp, util.HLIP)
	return lipgloss.JoinVertical(lipgloss.Left, hdr, body)
}

func (m *Module) Keys() []modules.KeyBinding {
	return []modules.KeyBinding{{Key: "↑↓/jk", Help: "scroll"}}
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

// ── helpers ────────────────────────────────────────────────────────────

var tcpStateNames = [...]string{
	0: "ESTABLISHED", 1: "SYN_SENT", 2: "SYN_RECV", 3: "FIN_WAIT1",
	4: "FIN_WAIT2", 5: "TIME_WAIT", 6: "CLOSE", 7: "CLOSE_WAIT",
	8: "LAST_ACK", 9: "LISTEN", 10: "CLOSING", 11: "NEW_SYN_RECV",
}

func tcpStateName(s uint8) string {
	if int(s) < len(tcpStateNames) {
		return tcpStateNames[s]
	}
	return fmt.Sprintf("STATE_%d", s)
}

func nullStr(b []byte) string {
	for i, c := range b { if c == 0 { return string(b[:i]) } }
	return string(b)
}

func ipv4Str(n uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", n&0xFF, (n>>8)&0xFF, (n>>16)&0xFF, (n>>24)&0xFF)
}
