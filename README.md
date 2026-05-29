# bpftop

A unified terminal UI for Linux observability via eBPF. Think `htop` or `k9s`,
but spanning the entire system surface: process execution, network, files,
disk I/O, CPU scheduling, memory, and security events.

bpftop bundles 55 tools — inspired by [BCC](https://github.com/iovisor/bcc) and
[bpftrace](https://github.com/bpftrace/bpftrace) — into a single Go binary with
no runtime dependencies on `libbcc`, `libbpf`, or `clang`. Switch between tools
with one keystroke instead of opening ten terminals.

```
┌─ bpftop ── [*Exec] [Net] [Files] [Disk] [CPU] [Mem] [Security] ──────────────┐
│ *execsnoop(42)  exitsnoop(11)  syscount  killsnoop(3)  pidpersec  sigsnoop   │
├──────────────────────────────────────────────────────────────────────────────┤
│  Process Executions  (42 captured)                                           │
│                                                                              │
│  TIME      PID    PPID   UID   COMM             FILENAME                     │
│  15:42:11  8341   8201   1000  bash             /usr/bin/ls                  │
│  15:42:13  8342   8341   1000  ls               /lib/x86_64-linux-gnu/...    │
│  15:42:14  8343   1      0     systemd-tmpfile  /usr/bin/systemd-tmpfiles    │
│  …                                                                           │
└──────────────────────────────────────────────────────────────────────────────┘
 cpu:17.3%  mem:3814/15848MB  net↓:12.5KB/s  net↑:4.2KB/s  load:0.50 0.30 0.20  │  / filter  ? help  q quit
```

## Features

- **55 eBPF tools** across 7 modules, all live-tracing the running kernel.
- **Single static binary**: no `libbcc`, no `clang` at runtime, no Python.
- **Filter bar** (`/`): substring filter on any cell across streaming tables.
- **Detail panel** (`Enter`): expand a selected row to see all fields, useful
  for long file paths, SSL plaintext capture, stack traces.
- **CSV export** (`w`): write the current view to `/tmp/bpftop-<tool>-<ts>.csv`.
- **Histogram reset** (`c`): clear accumulated counts to focus on a time window.
- **Event rate** display per subtab (events/sec).
- **Per-row severity coloring**: root-spawned processes orange, dropped TCP
  packets red, slow I/O orange→red by latency band, denied capabilities red.
- **Adaptive column layout**: flex-style proportional column widths that
  respond to terminal resize via SIGWINCH — no wrapping, no dead space.
- **Friendly preflight errors**: instead of cryptic `kprobe: no such file`
  messages, bpftop checks `/proc/kallsyms` and tells you which kernel module
  is missing (e.g. "load the XFS module or mount an XFS filesystem").

## Tool inventory

### Exec (process lifecycle)

| Tool | Mechanism | Description |
|------|-----------|-------------|
| `execsnoop` | `tracepoint:sched:sched_process_exec` | Process creations with full argv |
| `exitsnoop` | `tracepoint:sched:sched_process_exit` | Process exits with code and signal |
| `syscount` | `tracepoint:raw_syscalls:sys_enter` | Per-syscall call counts |
| `killsnoop` | `tracepoint:syscalls:sys_enter_kill` | Signal delivery events |
| `pidpersec` | `tracepoint:sched:sched_process_fork` | Fork rate per second |
| `sigsnoop` | `tracepoint:signal:signal_generate` | All signals generated (PID, target, sig) |

### Network (TCP/UDP/DNS)

| Tool | Mechanism | Description |
|------|-----------|-------------|
| `tcpconnect` | `kprobe:tcp_v4_connect` | Active TCP connects |
| `tcpaccept` | `kprobe:inet_csk_accept` | Inbound TCP accepts |
| `tcpretrans` | `tracepoint:tcp:tcp_retransmit_skb` | TCP retransmits |
| `tcplife` | `kprobe:tcp_set_state` | Connection lifetime: bytes, span |
| `tcptop` | `kprobe:tcp_sendmsg/tcp_cleanup_rbuf` | Per-PID send/recv volumes |
| `tcpdrop` | `kprobe:tcp_drop_reason` | Kernel-dropped TCP packets (5.18+) |
| `tcpstates` | `tracepoint:sock:inet_sock_set_state` | TCP state transitions |
| `solisten` | `kprobe:inet_listen` | New listening sockets |
| `udpconnect` | `kprobe:udp_sendmsg/udpv6_sendmsg` | UDP destinations |
| `gethostlatency` | `uprobe:libc:getaddrinfo` | DNS resolution latency |

### Files (VFS/syscall layer)

| Tool | Mechanism | Description |
|------|-----------|-------------|
| `opensnoop` | `tracepoint:syscalls:sys_*_openat` | Every file open syscall |
| `filelife` | `kprobe:vfs_create/vfs_unlink` | Lifetimes of short-lived files |
| `filetop` | `kprobe:vfs_read/vfs_write` | Per-PID file I/O volumes |
| `cachestat` | `kprobe:add_to_page_cache_lru` etc. | Page cache hit ratio |
| `statsnoop` | `tracepoint:syscalls:sys_enter_*stat*` | stat() calls |
| `syncsnoop` | `tracepoint:syscalls:sys_enter_sync*` | Sync syscalls |
| `vfsstat` | `kprobe:vfs_read/write/fsync/open/create` | VFS operation counts |
| `mountsnoop` | `tracepoint:syscalls:sys_enter_mount/umount` | Mount events |
| `fileslower` | `kprobe:generic_file_read_iter/write_iter` | Slow VFS I/O (>10 ms) |
| `dcstat` | `kprobe:__d_lookup` | Dentry cache hit ratio |

### Disk (block layer)

| Tool | Mechanism | Description |
|------|-----------|-------------|
| `biolatency` | `kprobe:blk_mq_start/end_request` | Block I/O latency histogram |
| `biosnoop` | same | Per-IO event log with PID + latency |
| `biotop` | same | Per-PID disk read/write top |
| `mdflush` | `kprobe:md_flush_request` | MD RAID flush requests |
| `ext4dist` | `kprobe:ext4_file_*` | ext4 read/write/open/fsync histograms |
| `xfsdist` | `kprobe:xfs_file_*` | XFS read/write/open/fsync histograms |
| `bitesize` | `kprobe:blk_mq_start_request` | Block I/O size distribution |
| `writeback` | `tracepoint:writeback:writeback_*` | Page writeback events |
| `biopattern` | `kprobe:blk_mq_start_request` | Random vs sequential I/O per device |

### CPU (scheduler)

| Tool | Mechanism | Description |
|------|-----------|-------------|
| `runqlat` | `tp_btf:sched_wakeup/switch` | Run-queue latency histogram |
| `cpudist` | `tp_btf:sched_switch` | On-CPU time distribution |
| `offcpu` | `tp_btf:sched_switch` | Off-CPU (blocked) time distribution |
| `profile` | perf software clock @ 49Hz | Sampling CPU profiler |
| `hardirqs` | `tp_btf:irq_handler_entry/exit` | Hard IRQ latency |
| `softirqs` | `tp_btf:softirq_entry/exit` | Soft IRQ latency |
| `runqlen` | `tp_btf:sched_switch` | Run-queue length histogram |
| `cpufreq` | `tracepoint:power:cpu_frequency` | Per-core frequency tracking |

### Memory

| Tool | Mechanism | Description |
|------|-----------|-------------|
| `oomkill` | `kprobe:oom_kill_process` | OOM killer events |
| `memleak` | `tracepoint:kmem:kmalloc` | Top kernel kmalloc callers |
| `slabtop` | `/proc/slabinfo` | Kernel slab cache usage (non-BPF) |
| `shmsnoop` | `tracepoint:syscalls:sys_*_shm*` | Shared memory syscalls |
| `drsnoop` | `tracepoint:vmscan:mm_vmscan_direct_reclaim_*` | Direct reclaim events |
| `swapin` | `kprobe:swap_read_folio` | Per-PID swap page-in counts |

### Security

| Tool | Mechanism | Description |
|------|-----------|-------------|
| `capable` | `kprobe:cap_capable` | Capability checks (filters NOAUDIT noise) |
| `sslsniff` | `uprobe:libssl:SSL_read/write` | Plaintext SSL/TLS traffic |
| `bashreadline` | `uretprobe:bash:readline` | Bash command lines |
| `bindsnoop` | `kprobe:inet_bind/inet6_bind` | Socket bind events |
| `mprotectsnoop` | `tracepoint:syscalls:sys_enter_mprotect` | Memory protection changes |
| `socketsnoop` | `tracepoint:syscalls:sys_enter_socket` | Socket creation events |

## Requirements

| Component | Minimum |
|-----------|---------|
| Linux kernel | **5.10+** (BTF required; 5.18+ for `tcpdrop`) |
| `/sys/kernel/btf/vmlinux` | Present (any modern distro kernel) |
| `CAP_BPF` + `CAP_PERFMON` or root | bpftop currently requires root |
| Go | **1.22+** (for building from source) |
| Clang/LLVM | **10+** (for `go generate`; runtime not needed) |
| Architecture | x86_64 (ARM64 support is planned) |

Some tools require specific kernel modules to be loaded:

| Tool | Required module |
|------|-----------------|
| `mdflush` | `md_mod` (loaded when a software RAID array exists) |
| `xfsdist` | `xfs` (`modprobe xfs` or mount an XFS filesystem) |
| `ext4dist` | `ext4` (usually built in; mount any ext4 fs) |

If a module isn't loaded, the affected subtab shows a clear error with the
fix ("load the XFS module..."), and the other tools continue working.

## Installation

### Pre-built binary

```bash
# (Once releases are cut)
curl -L https://github.com/youruser/bpftop/releases/latest/download/bpftop-linux-amd64 -o bpftop
chmod +x bpftop
sudo ./bpftop
```

### From source

```bash
git clone https://github.com/youruser/bpftop.git
cd bpftop
make            # generates BPF objects + builds binary
sudo ./bpftop
```

The `make` target does two things:

1. **`go generate`** — runs `cilium/ebpf/cmd/bpf2go` for every BPF C program,
   producing `*_bpfel.go` / `*_bpfeb.go` files containing the compiled BPF
   object as a byte slice plus Go bindings. This needs `clang`/`llvm`.
2. **`go build`** — compiles the Go code into a single static binary.

The BPF objects are embedded in the binary, so the final artifact has no
runtime dependency on clang or libbpf.

### vmlinux.h

bpftop's BPF programs use [CO-RE](https://nakryiko.com/posts/bpf-portability-and-co-re/)
relocations via `bpf_core_read.h`, so they need a `vmlinux.h` matching the
kernel they were *compiled* against. The Makefile generates this from the
running kernel's BTF:

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > headers/vmlinux.h
```

Once generated, the same binary works on any kernel with BTF — CO-RE handles
struct layout differences at load time.

## Usage

```bash
sudo bpftop                                 # interactive TUI
sudo bpftop --check                          # boot every tool, print coverage matrix
sudo bpftop --json --tool exec.execsnoop     # stream one tool to stdout as JSONL
sudo bpftop --listen :7777 --tool network.tcpconnect  # fan-out the same to many clients
bpftop --replay capture.jsonl                # re-emit a saved JSONL (no root needed)
bpftop --replay capture.jsonl --replay-speed 4.0  # 4× playback
```

The TUI opens on the **Exec** tab by default. Use the keys below to navigate.

### Alert rules

Add lines to `~/.config/bpftop/config.toml`:
```toml
alert = "files.fileslower LAT_MS > 50"
alert = "network.tcpdrop DPORT > 0"
```
On every tick, bpftop walks the active module's rows and flashes the status
bar when a rule matches. Operators: `>`, `<`, `>=`, `<=`, `==`, `!=`.

### Plugin tools

Surface any line-oriented JSON producer as a native bpftop tab:
```toml
plugin = "execsnoop|/usr/sbin/execsnoop-bpfcc -j|TIME,PID,PPID,COMM,FNAME"
plugin = "tcptracer|tcptracer-bpfcc --json|TYPE,PID,COMM,IP,SADDR,DADDR,DPORT"
```
Format: `name|command args|col1,col2,...`. The command runs under `/bin/sh
-c`. Each stdout line is parsed as one JSON object; keys named in the column
list become table cells. Non-JSON lines drop into the first column verbatim
so plain-text tools still produce something visible.

### Exports

| Key | Output |
|-----|--------|
| `w` | CSV — `/tmp/bpftop-<tool>-<ts>.csv` |
| `F` | Process-tree flamegraph SVG — `./bpftop-flame-<ts>.svg`, weighted by CPU% sampled over 250ms |
| `P` | View snapshot SVG — `./bpftop-view-<ts>.svg`, current panel as text |

### Keybindings

| Key | Action |
|-----|--------|
| `tab` / `shift+tab` (or `l`/`h`) | Switch module tab |
| `]` / `[` | Cycle subtabs within the current module |
| `↑` / `↓` (or `j`/`k`) | Scroll table rows |
| `Enter` | Open the detail panel for the selected row |
| `/` | Open the filter bar (substring match across all cells) |
| `Ctrl+F` | Open the global filter — applies to every module, persists on switch |
| `Esc` | Clear the active filter |
| `g` | Pivot the selected row's PID into another module (Files/Network/Security/Exec) |
| `b` | Bookmark / unbookmark the PID under the cursor; rows render with an orange ★ |
| `c` | Reset the active histogram (accumulating views only) |
| `t` | Toggle 10s time-window mode — histograms auto-reset every 10s so the view always reflects recent activity |
| `d` | Toggle diff mode — snapshots current histograms as a baseline, then shows the delta on subsequent renders |
| `H` | Toggle heatmap view — single-line color strip instead of bar histograms |
| `X` | Process explorer overlay — full `/proc/<pid>` dump (status, cmdline, fds, cgroup, children) |
| `L` | Lineage tree overlay — ancestor chain + descendant tree for the selected PID |
| `T` | Top-N overlay — aggregated counts grouped by COMM/PID for the active view |
| `O` | Cross-module overview — one-page dashboard of every module's event rate + sparkline |
| `S` | PID slice overlay — ↑/↓ cycles the local filter through the top contributors, one at a time |
| `F` | Export process-tree flamegraph SVG (CPU%-weighted, 250ms sample) |
| `P` | Export the active view as an SVG snapshot |
| `w` | Export the current table to `/tmp/bpftop-<tool>-<ts>.csv` |
| `r` | Retry a failed BPF attach (kernel version mismatch, missing module) |
| `p` | Pause / resume data collection |
| `?` | Toggle the keybinding help overlay |
| `q` / `Ctrl+C` | Quit |

### Reading the screen

- **Top bar**: module tabs. The active module has a `*` prefix.
- **Subtab row**: tools within the active module. Each shows its event count
  in parentheses for at-a-glance activity comparison. The active subtab also
  shows its **events/sec** rate.
- **Main panel**: the current tool's view (table, histogram, or stats block).
- **Bottom bar**: system stats (CPU%, memory, network rates, disk I/O, load
  averages) + key hints.

## Architecture

```
                ┌──────────────────┐
                │   tui/app.go     │  bubbletea root model, key router,
                │                  │  overlays, status bar, CSV export
                └────────┬─────────┘
                         │ Update(msg) per active module
                         ▼
                ┌──────────────────────────────────────────┐
                │   modules/<name>/                        │
                │     gen.go              go:generate dirs │
                │     <name>.go           model + table UI │
                │     <tool>_bpf.c        BPF C programs   │
                │     <tool>_bpfel.go     generated (LE)   │
                │     <tool>_bpfeb.go     generated (BE)   │
                └──────────────────┬───────────────────────┘
                                   │ uses
                                   ▼
                ┌────────────────────────────────┐
                │ github.com/cilium/ebpf         │  CO-RE loader,
                │                                │  ringbuf, link
                └────────────────────────────────┘
```

Each module:

1. Defines its BPF C programs in `*_bpf.c` (with `//go:build ignore`).
2. Declares them in `gen.go` via `//go:generate bpf2go` directives.
3. Implements the `modules.Module` interface in `<name>.go` — `Attach()`,
   `Detach()`, `Update()`, `View()` plus subtab navigation.
4. Embeds `util.ModuleBase` for shared filter / event-rate / dirty-flag
   plumbing — every module gets `SetFilter`, `EventRate`, `ExportRows`,
   `NeedsRebuild` for free.

The `util` package contains:

- **Highlight library** (`highlight.go`): tailspin-style regex post-process
  on rendered table strings. Colorizes IPs, paths, timestamps, capabilities,
  signals after the table widget has done its layout — avoids the bubbles/
  table `runewidth` ANSI-width bug where per-cell color codes break column
  alignment.
- **Flex column helpers** (`ui.go`): `FillColumn`, `FillFlex`,
  `FillLastColumn` distribute extra panel width across selected columns
  proportionally, responding to `tea.WindowSizeMsg` so layouts adapt on
  terminal resize.
- **Throttled rebuild** (`ModuleBase`): high-frequency probes (e.g.
  `cap_capable` firing thousands of times per second) would otherwise
  flood the terminal output buffer with ANSI escape sequences and corrupt
  rendering. Every module rebuilds rows at most every 200 ms; data drain
  still runs every 100 ms tick so no channel buffer overflows.
- **kallsyms preflight** (`kallsyms.go`): `RequireKsym(sym, hint)` checks
  `/proc/kallsyms` once (cached via `sync.Once`) before attempting a
  kprobe attach, surfacing friendly errors instead of raw libbpf failures.

## Adding a new tool

1. Drop the BPF C program into `modules/<area>/<tool>_bpf.c` with a
   `//go:build ignore` header. Use existing programs as templates — they
   share `common.h` (histogram helpers, `AF_INET` constants).
2. Add a line to `modules/<area>/gen.go`:
   ```go
   //go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Mytool mytool_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
   ```
3. Run `go generate ./modules/<area>/...` to produce the `_bpfel.go` /
   `_bpfeb.go` bindings.
4. In `<area>.go`:
   - Add fields to the `Module` struct for the loaded objects, link, channel,
     event slice, and table.
   - Add `attachMytool()` / `detachMytool()` methods.
   - Append your tool to `SubTabs()`, `attachActive()`, `detachActive()`,
     and the tick-handling switch in `Update()`.
   - Add `rebuildMytoolRows()` (use `m.NeedsRebuild()` to throttle, and
     populate cells with the highlight helpers from `util`).
   - Add a `View()` case for the new subtab.
5. If your tool depends on a kernel module that might not be loaded, call
   `util.RequireKsym("symbol", "hint")` at the start of your attach
   function.
6. Run `make` and try it.

## Performance notes

- Rebuilds are dirty-flag throttled: a 200 ms minimum interval between row
  reconstructions, regardless of event arrival rate. This caps terminal
  output at ~10 KB/s for ANSI-styled tables, well below the threshold that
  causes partial-frame rendering artifacts.
- Data drain still runs on every 100 ms `TickMsg` so high-throughput
  probes (e.g. `cap_capable` at ~1000 events/sec) never overflow their
  ring buffer or channel.
- Filter changes bypass the rebuild rate-limit so typing in the filter bar
  feels instant.

## Comparison with alternatives

| | bpftop | bcc-tools | bpftrace | tetragon |
|---|---|---|---|---|
| Distribution | Single Go binary | Python scripts + libbcc | Single binary + scripts | k8s operator |
| Runtime deps | None | libbcc, libbpf, clang | libbpf | Cilium agent |
| Interface | TUI dashboard | Individual CLIs | One-liners | Kubernetes events |
| Use case | Interactive system exploration | Targeted investigations | Ad-hoc tracing | Policy enforcement |

bpftop isn't a replacement for `bpftrace` (one-shot ad-hoc traces) or
production observability stacks. It's the tool you reach for when something
is misbehaving and you want to look at the system from multiple angles at
once without juggling ten terminal windows.

## License

GPL-2.0 (matches the license declared in each BPF C program).

## Acknowledgements

- [iovisor/bcc](https://github.com/iovisor/bcc) — the original tool set whose
  designs bpftop draws from.
- [cilium/ebpf](https://github.com/cilium/ebpf) — pure-Go eBPF library and
  `bpf2go` codegen.
- [charmbracelet/bubbletea](https://github.com/charmbracelet/bubbletea) and
  [lipgloss](https://github.com/charmbracelet/lipgloss) — the TUI runtime
  and styling.
- [bensadeh/tailspin](https://github.com/bensadeh/tailspin) — inspired the
  semantic-pattern highlighting (IPs, paths, latencies, capabilities) that
  bpftop applies to every visible table.
