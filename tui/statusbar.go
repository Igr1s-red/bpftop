package tui

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bpftop/bpftop/modules"
)

type cpuStat struct {
	user, nice, system, idle, iowait, irq, softirq, steal uint64
}

func (c cpuStat) total() uint64 {
	return c.user + c.nice + c.system + c.idle + c.iowait + c.irq + c.softirq + c.steal
}

type netCounters struct{ rx, tx uint64 }
type diskCounters struct{ rbytes, wbytes uint64 }

// StatusBar holds live system stats derived from /proc.
type StatusBar struct {
	cpuPct     float64
	memUsedMB  uint64
	memTotalMB uint64
	rxBps      uint64
	txBps      uint64
	diskRBps   uint64
	diskWBps   uint64
	loadAvg    [3]float64 // 1m, 5m, 15m
	prevCPU    cpuStat
	prevNet    netCounters
	prevDisk   diskCounters
	lastUpdate time.Time
}

func NewStatusBar() StatusBar {
	sb := StatusBar{lastUpdate: time.Now()}
	sb.prevCPU, _ = readCPUStat()
	sb.prevNet, _ = readNetCounters()
	sb.prevDisk, _ = readDiskCounters()
	sb.loadAvg, _ = readLoadAvg()
	return sb
}

func (s *StatusBar) Update(msg tea.Msg) {
	switch msg.(type) {
	case modules.TickMsg:
		now := time.Now()
		if now.Sub(s.lastUpdate) >= time.Second {
			s.refresh(now.Sub(s.lastUpdate).Seconds())
			s.lastUpdate = now
		}
	}
}

func (s *StatusBar) refresh(elapsed float64) {
	curr, err := readCPUStat()
	if err == nil {
		totalDelta := float64(curr.total() - s.prevCPU.total())
		idleDelta := float64((curr.idle + curr.iowait) - (s.prevCPU.idle + s.prevCPU.iowait))
		if totalDelta > 0 {
			s.cpuPct = 100 * (1 - idleDelta/totalDelta)
		}
		s.prevCPU = curr
	}
	used, total, err := readMemInfo()
	if err == nil {
		s.memUsedMB = used
		s.memTotalMB = total
	}
	net, err := readNetCounters()
	if err == nil && elapsed > 0 {
		s.rxBps = uint64(float64(net.rx-s.prevNet.rx) / elapsed)
		s.txBps = uint64(float64(net.tx-s.prevNet.tx) / elapsed)
		s.prevNet = net
	}
	disk, err := readDiskCounters()
	if err == nil && elapsed > 0 {
		s.diskRBps = uint64(float64(disk.rbytes-s.prevDisk.rbytes) / elapsed)
		s.diskWBps = uint64(float64(disk.wbytes-s.prevDisk.wbytes) / elapsed)
		s.prevDisk = disk
	}
	s.loadAvg, _ = readLoadAvg()
}

// StatsParts returns the system-stat chunks in priority order (most
// essential first). The bottom-bar renderer drops from the tail when
// the terminal is too narrow to fit everything.
func (s StatusBar) StatsParts() []string {
	k := styleStatKey.Render
	v := styleStatVal.Render
	return []string{
		k("cpu:") + v(fmt.Sprintf("%.1f%%", s.cpuPct)),
		k("mem:") + v(fmt.Sprintf("%d/%dMB", s.memUsedMB, s.memTotalMB)),
		k("load:") + v(fmt.Sprintf("%.2f %.2f %.2f", s.loadAvg[0], s.loadAvg[1], s.loadAvg[2])),
		k("net↓:") + v(fmtBytesPS(s.rxBps)),
		k("net↑:") + v(fmtBytesPS(s.txBps)),
		k("dsk↓:") + v(fmtBytesPS(s.diskRBps)),
		k("dsk↑:") + v(fmtBytesPS(s.diskWBps)),
	}
}

func readCPUStat() (cpuStat, error) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return cpuStat{}, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fs := strings.Fields(line)
		if len(fs) < 9 {
			break
		}
		p := func(i int) uint64 { v, _ := strconv.ParseUint(fs[i], 10, 64); return v }
		return cpuStat{p(1), p(2), p(3), p(4), p(5), p(6), p(7), p(8)}, nil
	}
	return cpuStat{}, fmt.Errorf("cpu line not found")
}

func readMemInfo() (usedMB, totalMB uint64, err error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	var memTotal, memAvail uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(fs[1], 10, 64)
		switch fs[0] {
		case "MemTotal:":
			memTotal = v / 1024
		case "MemAvailable:":
			memAvail = v / 1024
		}
	}
	return memTotal - memAvail, memTotal, nil
}

func readNetCounters() (netCounters, error) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return netCounters{}, err
	}
	defer f.Close()
	var rx, tx uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		iface := strings.TrimSpace(parts[0])
		if iface == "lo" {
			continue
		}
		fs := strings.Fields(parts[1])
		if len(fs) < 9 {
			continue
		}
		r, _ := strconv.ParseUint(fs[0], 10, 64)
		t, _ := strconv.ParseUint(fs[8], 10, 64)
		rx += r
		tx += t
	}
	return netCounters{rx, tx}, nil
}

func readLoadAvg() ([3]float64, error) {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return [3]float64{}, err
	}
	var la [3]float64
	_, err = fmt.Sscanf(strings.TrimSpace(string(data)), "%f %f %f", &la[0], &la[1], &la[2])
	return la, err
}

func readDiskCounters() (diskCounters, error) {
	f, err := os.Open("/proc/diskstats")
	if err != nil {
		return diskCounters{}, err
	}
	defer f.Close()
	var rbytes, wbytes uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 14 {
			continue
		}
		// Skip partition devices (e.g. sda1, nvme0n1p1 — have >2 digit minor number or contain 'p').
		devname := fs[2]
		if strings.Contains(devname, "loop") {
			continue
		}
		// Fields[5] = sectors read, [9] = sectors written (512 bytes each).
		sr, _ := strconv.ParseUint(fs[5], 10, 64)
		sw, _ := strconv.ParseUint(fs[9], 10, 64)
		rbytes += sr * 512
		wbytes += sw * 512
	}
	return diskCounters{rbytes, wbytes}, nil
}

func fmtBytesPS(b uint64) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.1fMB/s", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1fKB/s", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%dB/s", b)
	}
}
