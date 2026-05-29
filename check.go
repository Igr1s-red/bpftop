package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// runCheck attempts to attach every (module, subtab) pair and prints a
// coverage matrix showing which tools work on the current kernel. Tools
// that fail are reported with the underlying error so the user knows
// whether it's a missing module, kernel version mismatch, or something else.
func runCheck() {
	fmt.Println("bpftop --check: attempting attach for every tool")
	fmt.Println()

	type result struct {
		Module string
		Subtab string
		OK     bool
		Err    string
	}
	var results []result

	for _, m := range allModules() {
		mod := m
		subtabs := mod.SubTabs()
		// Attach with subtab 0 first (Attach() implicitly attaches m.active).
		// Then walk through the rest via SelectSubTab.
		for i, st := range subtabs {
			var err error
			if i == 0 {
				err = mod.Attach()
			} else {
				err = mod.SelectSubTab(i)
			}
			r := result{Module: mod.Name(), Subtab: st.Label, OK: err == nil}
			if err != nil {
				r.Err = err.Error()
			}
			results = append(results, r)
			// Give the kernel a moment before detach — some probes need it.
			time.Sleep(20 * time.Millisecond)
		}
		_ = mod.Detach()
	}

	// Pretty-print results grouped by module.
	prevModule := ""
	ok, fail := 0, 0
	for _, r := range results {
		if r.Module != prevModule {
			if prevModule != "" {
				fmt.Println()
			}
			fmt.Printf("=== %s ===\n", r.Module)
			prevModule = r.Module
		}
		status := "ok"
		if !r.OK {
			status = "FAIL"
			fail++
		} else {
			ok++
		}
		fmt.Printf("  %-18s %s", r.Subtab, status)
		if r.Err != "" {
			// trim multi-line errors to first line for the table
			msg := strings.SplitN(r.Err, "\n", 2)[0]
			if len(msg) > 80 {
				msg = msg[:77] + "..."
			}
			fmt.Printf("   %s", msg)
		}
		fmt.Println()
	}

	fmt.Println()
	fmt.Printf("summary: %d ok, %d failed (kernel %s)\n", ok, fail, kernelRelease())
	if fail > 0 {
		os.Exit(1)
	}
}

func kernelRelease() string {
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		return strings.TrimSpace(string(b))
	}
	return "unknown"
}
