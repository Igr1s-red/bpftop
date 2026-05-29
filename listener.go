package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bpftop/bpftop/modules"
)

// runListener binds addr (host:port), attaches the named tool once, and
// fans events out as JSONL to every connected client. A single attach
// serves many subscribers — useful when several dashboards consume the
// same tool. Connections are pushed-to; slow consumers get dropped.
//
// Wire format: one JSON object per line, same schema as `--json --tool`.
// On the consumer side, `nc HOST PORT | jq .` or any line-oriented JSON
// reader works.
func runListener(addr, toolSpec string) error {
	modName, sub, ok := strings.Cut(toolSpec, ".")
	if !ok {
		return fmt.Errorf("invalid --tool %q; want MODULE.SUBTAB", toolSpec)
	}

	var target modules.Module
	for _, m := range allModules() {
		if m.Name() == modName {
			target = m
			break
		}
	}
	if target == nil {
		return fmt.Errorf("unknown module %q", modName)
	}

	subIdx := -1
	for i, st := range target.SubTabs() {
		if st.Label == sub {
			subIdx = i
			break
		}
	}
	if subIdx < 0 {
		return fmt.Errorf("unknown subtab %q in %s", sub, modName)
	}

	if err := target.Attach(); err != nil {
		return fmt.Errorf("attach %s: %w", toolSpec, err)
	}
	defer target.Detach()

	if subIdx != 0 {
		if err := target.SelectSubTab(subIdx); err != nil {
			return fmt.Errorf("select subtab: %w", err)
		}
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	defer ln.Close()
	fmt.Fprintf(os.Stderr, "bpftop: serving %s on %s\n", toolSpec, addr)

	// Pump TickMsg into the module so its channels drain.
	go func() {
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for range t.C {
			target.Update(modules.TickMsg{})
		}
	}()

	// Fan-out: a single goroutine reads new rows and writes to all clients.
	type client struct {
		conn net.Conn
		send chan []byte
	}
	var (
		mu      sync.Mutex
		clients = map[*client]struct{}{}
	)
	broadcast := func(line []byte) {
		mu.Lock()
		defer mu.Unlock()
		for c := range clients {
			select {
			case c.send <- line:
			default:
				// Slow consumer; drop.
				close(c.send)
				delete(clients, c)
				_ = c.conn.Close()
			}
		}
	}

	// Accept loop.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			c := &client{conn: conn, send: make(chan []byte, 256)}
			mu.Lock()
			clients[c] = struct{}{}
			mu.Unlock()
			go func() {
				defer conn.Close()
				for line := range c.send {
					if _, err := conn.Write(line); err != nil {
						return
					}
				}
			}()
		}
	}()

	// Row poller.
	seen := make(map[string]struct{}, 8192)
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	for range t.C {
		hdrs, rows := target.ExportRows()
		if hdrs == nil {
			continue
		}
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
			b, err := json.Marshal(obj)
			if err != nil {
				continue
			}
			b = append(b, '\n')
			broadcast(b)
		}
		if len(seen) > 100_000 {
			seen = make(map[string]struct{}, 8192)
		}
	}
	return nil
}
