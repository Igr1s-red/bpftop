package util

import (
	"os"
	"regexp"
	"strings"
	"sync"
)

// reContainerID matches the long hex sha that cgroup paths embed for
// docker/containerd/podman containers. cgroup v2 paths look like
// /system.slice/docker-<id>.scope; v1 paths embed /docker/<id>/.
var reContainerID = regexp.MustCompile(`([a-f0-9]{12,64})`)

var (
	containerCache    = map[string]string{}
	containerCacheMu  sync.RWMutex
)

// ContainerForPID returns a short container ID (12-char prefix) for the
// given PID, or "" if the PID is not in a container. Resolution is cheap:
// one open of /proc/<pid>/cgroup per uncached PID; result is cached for the
// lifetime of the process (PIDs are recycled, so callers should accept some
// staleness — this is an observability aid, not a security boundary).
func ContainerForPID(pid string) string {
	if pid == "" || pid == "0" {
		return ""
	}
	containerCacheMu.RLock()
	if v, ok := containerCache[pid]; ok {
		containerCacheMu.RUnlock()
		return v
	}
	containerCacheMu.RUnlock()

	id := readContainerID(pid)
	containerCacheMu.Lock()
	containerCache[pid] = id
	containerCacheMu.Unlock()
	return id
}

func readContainerID(pid string) string {
	b, err := os.ReadFile("/proc/" + pid + "/cgroup")
	if err != nil {
		return ""
	}
	lines := strings.Split(string(b), "\n")
	for _, line := range lines {
		// Skip non-container cgroups (systemd user/session slices).
		if !strings.Contains(line, "docker") &&
			!strings.Contains(line, "containerd") &&
			!strings.Contains(line, "kubepods") &&
			!strings.Contains(line, "libpod") &&
			!strings.Contains(line, "cri-") {
			continue
		}
		if m := reContainerID.FindString(line); m != "" {
			if len(m) > 12 {
				m = m[:12]
			}
			return m
		}
	}
	return ""
}

// PurgeContainerCache drops cached container IDs. Tests call this; in normal
// operation the cache lives for the process lifetime.
func PurgeContainerCache() {
	containerCacheMu.Lock()
	containerCache = map[string]string{}
	containerCacheMu.Unlock()
}
