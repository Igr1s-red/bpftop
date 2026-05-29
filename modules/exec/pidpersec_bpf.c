//go:build ignore

// pidpersec: count new processes per second (fork rate).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

// total fork count since attach; Go reads+resets it each tick
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} fork_count SEC(".maps");

// ring buffer for per-fork events (pid, ppid, comm)
struct fork_event {
	__u32 pid;
	__u32 ppid;
	__u8  comm[16];
};
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

const struct fork_event *unused_fork_event __attribute__((unused));

SEC("tracepoint/sched/sched_process_fork")
int handle_fork(struct trace_event_raw_sched_process_fork *ctx)
{
	__u32 key = 0;
	__u64 *cnt = bpf_map_lookup_elem(&fork_count, &key);
	if (cnt)
		__sync_fetch_and_add(cnt, 1);

	struct fork_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	e->pid  = ctx->child_pid;
	e->ppid = ctx->parent_pid;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
