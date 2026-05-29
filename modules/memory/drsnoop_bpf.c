//go:build ignore

// drsnoop: trace direct memory reclaim events.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct dr_event {
	__u32 pid;
	__u32 uid;
	__u64 lat_us;
	__u8  comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

const struct dr_event *unused_dr_event __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u64);
} dr_start SEC(".maps");

SEC("tracepoint/vmscan/mm_vmscan_direct_reclaim_begin")
int handle_dr_begin(void *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 ts  = bpf_ktime_get_ns();
	bpf_map_update_elem(&dr_start, &pid, &ts, BPF_ANY);
	return 0;
}

SEC("tracepoint/vmscan/mm_vmscan_direct_reclaim_end")
int handle_dr_end(void *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 *tsp = bpf_map_lookup_elem(&dr_start, &pid);
	if (!tsp) return 0;
	__u64 lat_us = (bpf_ktime_get_ns() - *tsp) / 1000;
	bpf_map_delete_elem(&dr_start, &pid);

	struct dr_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid    = pid;
	e->uid    = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->lat_us = lat_us;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
