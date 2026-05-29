// Package config loads bpftop's persistent settings from
// ~/.config/bpftop/config.toml. The file is optional — missing keys fall
// back to the defaults documented below. A tiny hand-rolled key=value
// parser handles the (very small) schema we care about, so the project
// stays dependency-free.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config holds startup defaults and runtime knobs.
type Config struct {
	// StartupModule selects which tab is active on launch:
	// "exec", "network", "files", "disk", "cpu", "memory", "security".
	StartupModule string

	// StartupSubtab is the subtab label within StartupModule.
	// Empty = first subtab.
	StartupSubtab string

	// MaxEvents caps the in-memory row buffer per streaming tool.
	// Higher = more history, more memory. Default 500.
	MaxEvents int

	// RebuildInterval is the minimum time between table rebuilds.
	// Lower = snappier UI, more terminal output. Default 200ms.
	RebuildInterval time.Duration

	// PausedOnStart skips the first tick attach. Default false.
	PausedOnStart bool

	// Alerts is a list of threshold rules; each `alert = "..."` line in the
	// config file appends one entry. Format: "tool COLUMN op value".
	// Example: alert = "files.fileslower LAT_MS > 50"
	Alerts []AlertRule

	// Plugins is a list of external-tool tabs; each `plugin = "..."` line
	// in the config appends one. Format: "name|command args|col1,col2,..."
	// The command runs under /bin/sh -c and is expected to emit one JSON
	// object per line on stdout.
	Plugins []PluginSpec
}

// PluginSpec mirrors plugin.Spec without importing the plugin package
// (which would create an import cycle through main).
type PluginSpec struct {
	Name    string
	Command string
	Cols    []string
}

// AlertRule fires when a column on a row crosses a threshold. The TUI
// flashes the matched message in the status bar.
type AlertRule struct {
	Tool   string  // "module.subtab" identifier
	Column string  // header name (case-insensitive substring match)
	Op     string  // ">", "<", ">=", "<=", "==", "!="
	Value  float64 // numeric threshold (column value parsed as float)
}

// Defaults returns the built-in defaults used when no config file exists.
func Defaults() Config {
	return Config{
		StartupModule:   "exec",
		StartupSubtab:   "",
		MaxEvents:       500,
		RebuildInterval: 200 * time.Millisecond,
		PausedOnStart:   false,
	}
}

// Path returns the canonical config file path: $XDG_CONFIG_HOME or ~/.config.
func Path() string {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "bpftop", "config.toml")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "bpftop", "config.toml")
}

// Load reads the config file at Path(); returns Defaults if the file is
// missing. Returns an error only on malformed content.
func Load() (Config, error) {
	c := Defaults()
	f, err := os.Open(Path())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return c, nil
		}
		return c, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		if err := apply(&c, k, v); err != nil {
			return c, fmt.Errorf("config %s: %w", k, err)
		}
	}
	return c, sc.Err()
}

func apply(c *Config, k, v string) error {
	switch k {
	case "startup_module":
		c.StartupModule = v
	case "startup_subtab":
		c.StartupSubtab = v
	case "max_events":
		n, err := strconv.Atoi(v)
		if err != nil {
			return err
		}
		if n < 50 {
			n = 50
		}
		c.MaxEvents = n
	case "rebuild_interval":
		d, err := time.ParseDuration(v)
		if err != nil {
			return err
		}
		c.RebuildInterval = d
	case "paused_on_start":
		b, err := strconv.ParseBool(v)
		if err != nil {
			return err
		}
		c.PausedOnStart = b
	case "alert":
		rule, err := parseAlert(v)
		if err != nil {
			return err
		}
		c.Alerts = append(c.Alerts, rule)
	case "plugin":
		p, err := parsePlugin(v)
		if err != nil {
			return err
		}
		c.Plugins = append(c.Plugins, p)
	}
	return nil
}

// parsePlugin reads "name|command args|col1,col2,col3" into a PluginSpec.
// Whitespace is trimmed; empty trailing columns are dropped.
func parsePlugin(s string) (PluginSpec, error) {
	parts := strings.SplitN(s, "|", 3)
	if len(parts) != 3 {
		return PluginSpec{}, fmt.Errorf("plugin: want 'name|command|cols', got %q", s)
	}
	name := strings.TrimSpace(parts[0])
	cmd  := strings.TrimSpace(parts[1])
	colsRaw := strings.Split(parts[2], ",")
	cols := make([]string, 0, len(colsRaw))
	for _, c := range colsRaw {
		c = strings.TrimSpace(c)
		if c != "" {
			cols = append(cols, c)
		}
	}
	if name == "" || cmd == "" || len(cols) == 0 {
		return PluginSpec{}, fmt.Errorf("plugin: name/command/cols all required: %q", s)
	}
	return PluginSpec{Name: name, Command: cmd, Cols: cols}, nil
}

// parseAlert reads "tool COLUMN op value", e.g. "files.fileslower LAT_MS > 50".
// The op is any of >, <, >=, <=, ==, !=.
func parseAlert(s string) (AlertRule, error) {
	fields := strings.Fields(s)
	if len(fields) != 4 {
		return AlertRule{}, fmt.Errorf("alert: want 'tool col op value', got %q", s)
	}
	val, err := strconv.ParseFloat(fields[3], 64)
	if err != nil {
		return AlertRule{}, fmt.Errorf("alert: bad threshold %q: %w", fields[3], err)
	}
	switch fields[2] {
	case ">", "<", ">=", "<=", "==", "!=":
	default:
		return AlertRule{}, fmt.Errorf("alert: bad op %q", fields[2])
	}
	return AlertRule{Tool: fields[0], Column: fields[1], Op: fields[2], Value: val}, nil
}
