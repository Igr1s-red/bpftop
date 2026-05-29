//go:build ignore

// profile: sample which pid/comm is on-CPU at ~49 Hz using SW CPU_CLOCK.
// Each sample increments a hash map keyed by (pid, comm).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct profile_key {
	__u32 pid;
	__u8  comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key,   struct profile_key);
	__type(value, __u64);
} counts SEC(".maps");

// Force BTF type emission.
const struct profile_key *unused_profile_key __attribute__((unused));

SEC("perf_event")
int profile(struct bpf_perf_event_data *ctx)
{
	struct profile_key key = {};
	key.pid = bpf_get_current_pid_tgid() >> 32;
	bpf_get_current_comm(key.comm, sizeof(key.comm));

	__u64 *cnt = bpf_map_lookup_elem(&counts, &key);
	if (cnt) {
		__sync_fetch_and_add(cnt, 1);
	} else {
		__u64 one = 1;
		bpf_map_update_elem(&counts, &key, &one, BPF_ANY);
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
