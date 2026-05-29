package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// buildProcExplorer reads /proc/<pid> and produces a human-readable
// multi-section dump. Used by the X-key overlay so users can drill into
// a process surfaced by any BPF tool.
//
// Sections (in order):
//   - status: comm, ppid, uid, state, threads
//   - cmdline: argv
//   - cwd / exe: symlink targets
//   - cgroup: full cgroup hierarchy
//   - fd: open file descriptors with their targets (capped at 32)
//   - children: PIDs whose ppid == this pid (via /proc walk)
//
// All errors are inlined as "(unreadable: ...)" so missing sections never
// abort the dump — for short-lived processes some files may already be
// gone by the time we read them.
func buildProcExplorer(pid string) string {
	if pid == "" || pid == "0" {
		return "no PID"
	}
	root := "/proc/" + pid
	if _, err := os.Stat(root); err != nil {
		return fmt.Sprintf("process %s not found (%v)", pid, err)
	}

	var sb strings.Builder
	hdr := lipgloss.NewStyle().Foreground(colorPurple).Bold(true)
	dim := lipgloss.NewStyle().Foreground(colorComment)

	sb.WriteString(hdr.Render(fmt.Sprintf(" Process %s ", pid)) + "\n\n")

	// status
	sb.WriteString(hdr.Render("STATUS") + "\n")
	if b, err := os.ReadFile(root + "/status"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			for _, want := range []string{"Name:", "State:", "PPid:", "Uid:", "Gid:", "Threads:", "VmRSS:"} {
				if strings.HasPrefix(line, want) {
					sb.WriteString("  " + line + "\n")
				}
			}
		}
	} else {
		sb.WriteString(dim.Render("  (unreadable)") + "\n")
	}
	sb.WriteString("\n")

	// cmdline
	sb.WriteString(hdr.Render("CMDLINE") + "\n")
	if b, err := os.ReadFile(root + "/cmdline"); err == nil {
		argv := strings.ReplaceAll(string(b), "\x00", " ")
		argv = strings.TrimSpace(argv)
		if argv == "" {
			argv = dim.Render("(kernel thread)")
		}
		sb.WriteString("  " + argv + "\n")
	}
	sb.WriteString("\n")

	// exe, cwd, root
	sb.WriteString(hdr.Render("LINKS") + "\n")
	for _, l := range []string{"exe", "cwd", "root"} {
		t, err := os.Readlink(root + "/" + l)
		if err != nil {
			t = dim.Render("(unreadable)")
		}
		sb.WriteString(fmt.Sprintf("  %-4s → %s\n", l, t))
	}
	sb.WriteString("\n")

	// cgroup
	sb.WriteString(hdr.Render("CGROUP") + "\n")
	if b, err := os.ReadFile(root + "/cgroup"); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			sb.WriteString("  " + line + "\n")
		}
	}
	sb.WriteString("\n")

	// fds
	sb.WriteString(hdr.Render("OPEN FDS (first 32)") + "\n")
	fds, err := os.ReadDir(root + "/fd")
	if err != nil {
		sb.WriteString(dim.Render("  (unreadable)") + "\n")
	} else {
		// numeric sort of fd names
		sort.Slice(fds, func(i, j int) bool { return fds[i].Name() < fds[j].Name() })
		for i, fd := range fds {
			if i >= 32 {
				sb.WriteString(dim.Render(fmt.Sprintf("  …and %d more", len(fds)-32)) + "\n")
				break
			}
			t, err := os.Readlink(filepath.Join(root, "fd", fd.Name()))
			if err != nil {
				continue
			}
			sb.WriteString(fmt.Sprintf("  %3s → %s\n", fd.Name(), t))
		}
	}
	sb.WriteString("\n")

	// children
	sb.WriteString(hdr.Render("CHILDREN") + "\n")
	kids := findChildren(pid)
	if len(kids) == 0 {
		sb.WriteString(dim.Render("  (none)") + "\n")
	} else {
		for _, k := range kids {
			cmd, _ := os.ReadFile("/proc/" + k + "/comm")
			sb.WriteString(fmt.Sprintf("  %s  %s", k, strings.TrimSpace(string(cmd))) + "\n")
		}
	}
	sb.WriteString("\n")

	return sb.String()
}

func findChildren(parent string) []string {
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []string
	want := "PPid:\t" + parent
	for _, d := range dirs {
		name := d.Name()
		if !d.IsDir() || !isNumeric(name) {
			continue
		}
		b, err := os.ReadFile("/proc/" + name + "/status")
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if line == want {
				out = append(out, name)
				break
			}
		}
	}
	return out
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
