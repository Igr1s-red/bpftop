//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

#define MAX_SYSCALLS 512

// Syscall count keyed by syscall number.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_SYSCALLS);
	__type(key, __u32);
	__type(value, __u64);
} syscall_count SEC(".maps");

// Last comm seen for each syscall number (best-effort, not atomic).
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_SYSCALLS);
	__type(key, __u32);
	__type(value, char[16]);
} syscall_comm SEC(".maps");

SEC("tracepoint/raw_syscalls/sys_enter")
int handle_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
	__u32 nr = (__u32)ctx->id;
	if (nr >= MAX_SYSCALLS)
		return 0;

	__u64 *cnt = bpf_map_lookup_elem(&syscall_count, &nr);
	if (cnt)
		__sync_fetch_and_add(cnt, 1);

	// Record the comm for the most recent caller of this syscall.
	char *comm = bpf_map_lookup_elem(&syscall_comm, &nr);
	if (comm)
		bpf_get_current_comm(comm, 16);

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
