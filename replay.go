package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// runReplay reads a JSONL file produced by `bpftop --json --tool ...` and
// re-emits it to stdout with timing preserved (relative to the first record).
// This is the simplest useful "replay": consumers of the JSON stream (alert
// scripts, dashboards) can be tested against a recorded trace without a
// running kernel. A future TUI-integrated replay would re-render the rows
// through a mock module.
func runReplay(path string, speed float64) error {
	if speed <= 0 {
		speed = 1.0
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("replay open: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)

	var firstTs time.Time
	var startWall time.Time
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal(line, &rec); err != nil {
			// Pass through malformed lines without timing.
			fmt.Println(string(line))
			continue
		}
		ts := parseRecordTime(rec)
		if firstTs.IsZero() {
			firstTs = ts
			startWall = time.Now()
		} else if !ts.IsZero() {
			rel := ts.Sub(firstTs)
			target := startWall.Add(time.Duration(float64(rel) / speed))
			if d := time.Until(target); d > 0 {
				time.Sleep(d)
			}
		}
		fmt.Println(string(line))
	}
	return sc.Err()
}

func parseRecordTime(rec map[string]any) time.Time {
	for _, k := range []string{"time", "Time", "TIME", "ts"} {
		if v, ok := rec[k]; ok {
			if s, ok := v.(string); ok {
				if t, err := time.Parse(time.RFC3339, s); err == nil {
					return t
				}
				if t, err := time.Parse("15:04:05", s); err == nil {
					return t
				}
			}
		}
	}
	return time.Time{}
}
