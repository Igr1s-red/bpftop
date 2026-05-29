package util

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"sync"
)

// kallsymsOnce caches the symbol set; /proc/kallsyms is ~10MB and shouldn't be
// re-read on every Attach.
var (
	kallsymsOnce sync.Once
	kallsymsSet  map[string]struct{}
	kallsymsErr  error
)

func loadKallsyms() {
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		kallsymsErr = err
		return
	}
	defer f.Close()

	set := make(map[string]struct{}, 200000)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// Format: "<addr> <type> <symbol>[\t[module]]"
		// We only care about the symbol name (3rd field).
		line := sc.Text()
		fs := strings.Fields(line)
		if len(fs) < 3 {
			continue
		}
		set[fs[2]] = struct{}{}
	}
	kallsymsSet = set
}

// HasKsym returns true if the kernel symbol exists in /proc/kallsyms.
// Use this to preflight kprobe attach calls so we can surface a friendly
// error ("module foo not loaded") instead of cryptic libbpf failures.
func HasKsym(name string) bool {
	kallsymsOnce.Do(loadKallsyms)
	if kallsymsErr != nil {
		// If we couldn't read kallsyms, optimistically allow the attach;
		// libbpf will return its own error if the symbol is missing.
		return true
	}
	_, ok := kallsymsSet[name]
	return ok
}

// RequireKsym returns nil if the kernel symbol is present, otherwise a friendly
// error message naming the symbol and an optional hint about the missing module.
func RequireKsym(sym, hint string) error {
	if HasKsym(sym) {
		return nil
	}
	if hint != "" {
		return fmt.Errorf("kernel symbol %q not present — %s", sym, hint)
	}
	return fmt.Errorf("kernel symbol %q not present (kernel may have renamed or removed it)", sym)
}
