package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bpftop/bpftop/modules"
)

// runJSONStream attaches a single tool by name (e.g. "exec.execsnoop") and
// writes one JSON object per new event to stdout. Exits on SIGINT.
//
// Implementation: every 200 ms we call the module's ExportRows() and emit
// any rows that haven't been emitted yet. Each row is fingerprinted by
// joining its cells with "\x00" — the TIME column makes collisions
// essentially impossible in practice.
func runJSONStream(toolSpec string) {
	modName, sub, ok := strings.Cut(toolSpec, ".")
	if !ok {
		die("invalid --tool %q; expected MODULE.SUBTAB (e.g. exec.execsnoop)", toolSpec)
	}

	var target modules.Module
	for _, m := range allModules() {
		if m.Name() == modName {
			target = m
			break
		}
	}
	if target == nil {
		die("unknown module %q", modName)
	}

	// Pick the requested subtab.
	subIdx := -1
	for i, st := range target.SubTabs() {
		if st.Label == sub {
			subIdx = i
			break
		}
	}
	if subIdx < 0 {
		var labels []string
		for _, st := range target.SubTabs() {
			labels = append(labels, st.Label)
		}
		die("unknown subtab %q in module %s. available: %s", sub, modName, strings.Join(labels, ", "))
	}

	if err := target.Attach(); err != nil {
		die("attach %s: %v", toolSpec, err)
	}
	if subIdx != 0 {
		if err := target.SelectSubTab(subIdx); err != nil {
			die("select subtab %s: %v", sub, err)
		}
	}
	defer target.Detach()

	// Verify the tool exposes ExportRows.
	headers, _ := target.ExportRows()
	if headers == nil {
		die("tool %s does not expose JSON-streamable rows yet", toolSpec)
	}

	// Forward TickMsg into the module so it drains its channels.
	go func() {
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for range t.C {
			target.Update(modules.TickMsg{})
		}
	}()

	enc := json.NewEncoder(os.Stdout)
	seen := make(map[string]struct{}, 8192)
	pollT := time.NewTicker(200 * time.Millisecond)
	defer pollT.Stop()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	for {
		select {
		case <-sig:
			return
		case <-pollT.C:
			hdrs, rows := target.ExportRows()
			if len(rows) == 0 {
				continue
			}
			// ExportRows is newest-first. To emit in chronological order,
			// walk oldest→newest and emit any signature we haven't seen.
			for i := len(rows) - 1; i >= 0; i-- {
				row := rows[i]
				key := strings.Join(row, "\x00")
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
				obj := make(map[string]string, len(hdrs))
				for j, h := range hdrs {
					if j < len(row) {
						obj[h] = row[j]
					}
				}
				_ = enc.Encode(obj)
			}
			// Prevent unbounded growth of seen set.
			if len(seen) > 100_000 {
				seen = make(map[string]struct{}, 8192)
			}
		}
	}
}

func die(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "bpftop: "+format+"\n", args...)
	os.Exit(1)
}
