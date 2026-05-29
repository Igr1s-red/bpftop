//go:build ignore

// swapin: count swap page-in operations per process via kprobe/swap_read_folio.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

// pid → swap-in count
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key,   __u32);
	__type(value, __u64);
} swap_counts SEC(".maps");

// pid → comm (16 bytes stored as u8 array)
struct comm_val {
	__u8 comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key,   __u32);
	__type(value, struct comm_val);
} swap_comms SEC(".maps");

SEC("kprobe/swap_read_folio")
int BPF_KPROBE(do_swapin)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;

	__u64 *cnt = bpf_map_lookup_elem(&swap_counts, &pid);
	if (cnt) {
		__sync_fetch_and_add(cnt, 1);
	} else {
		__u64 one = 1;
		bpf_map_update_elem(&swap_counts, &pid, &one, BPF_ANY);
	}

	struct comm_val cv = {};
	bpf_get_current_comm(cv.comm, sizeof(cv.comm));
	bpf_map_update_elem(&swap_comms, &pid, &cv, BPF_ANY);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
