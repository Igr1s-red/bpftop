package main

import (
	"flag"
	"fmt"
	"os"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bpftop/bpftop/config"
	"github.com/bpftop/bpftop/modules"
	"github.com/bpftop/bpftop/modules/util"
	"github.com/bpftop/bpftop/tui"

	bpfmod "github.com/bpftop/bpftop/modules/bpfstats"
	cpumod "github.com/bpftop/bpftop/modules/cpu"
	diskmod "github.com/bpftop/bpftop/modules/disk"
	execmod "github.com/bpftop/bpftop/modules/exec"
	filesmod "github.com/bpftop/bpftop/modules/files"
	memmod "github.com/bpftop/bpftop/modules/memory"
	netmod "github.com/bpftop/bpftop/modules/network"
	secmod "github.com/bpftop/bpftop/modules/security"
)

func main() {
	check := flag.Bool("check", false, "preflight: attempt to attach every tool and print a coverage matrix")
	streamJSON := flag.Bool("json", false, "headless: stream events as JSON to stdout (use with --tool)")
	tool := flag.String("tool", "", "module.subtab to stream (e.g. exec.execsnoop)")
	replay := flag.String("replay", "", "replay a JSONL file captured via --json")
	replaySpeed := flag.Float64("replay-speed", 1.0, "replay playback speed multiplier")
	listen := flag.String("listen", "", "remote-stream: bind addr:port and serve --tool data over TCP")
	flag.Parse()

	// Replay doesn't need root — it just re-emits a saved file.
	if *replay != "" {
		if err := runReplay(*replay, *replaySpeed); err != nil {
			fmt.Fprintln(os.Stderr, "replay error:", err)
			os.Exit(1)
		}
		return
	}

	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "bpftop requires root privileges: sudo bpftop")
		os.Exit(1)
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "config error:", err)
		// continue with defaults — don't abort startup over a typo in a setting
	}
	util.SetRebuildInterval(cfg.RebuildInterval)
	util.SetMaxEvents(cfg.MaxEvents)

	if *check {
		runCheck()
		return
	}

	if *streamJSON {
		if *tool == "" {
			fmt.Fprintln(os.Stderr, "--json requires --tool MODULE.SUBTAB (e.g. --tool exec.execsnoop)")
			os.Exit(2)
		}
		runJSONStream(*tool)
		return
	}

	if *listen != "" {
		if *tool == "" {
			fmt.Fprintln(os.Stderr, "--listen requires --tool MODULE.SUBTAB")
			os.Exit(2)
		}
		if err := runListener(*listen, *tool); err != nil {
			fmt.Fprintln(os.Stderr, "listener error:", err)
			os.Exit(1)
		}
		return
	}

	p := tea.NewProgram(
		tui.NewAppWithConfig(cfg),
		tea.WithAltScreen(),
		tea.WithMouseCellMotion(),
	)
	if _, err := p.Run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// allModules constructs a fresh instance of every observability module.
// Shared between --check and --json so the build/registry stays in one place.
func allModules() []modules.Module {
	return []modules.Module{
		execmod.New(),
		netmod.New(),
		filesmod.New(),
		diskmod.New(),
		cpumod.New(),
		memmod.New(),
		secmod.New(),
		bpfmod.New(),
	}
}
