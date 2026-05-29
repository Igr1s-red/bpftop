//go:build ignore

// mprotectsnoop: trace mprotect() syscalls - useful for detecting code injection.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct mprotect_event {
	__u32 pid;
	__u32 uid;
	__u64 addr;
	__u64 len;
	__u32 prot;
	__u8  comm[16];
	__u8  _pad[4];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

const struct mprotect_event *unused_mp_event __attribute__((unused));

SEC("tracepoint/syscalls/sys_enter_mprotect")
int handle_mprotect(struct trace_event_raw_sys_enter *ctx)
{
	struct mprotect_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid  = bpf_get_current_pid_tgid() >> 32;
	e->uid  = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->addr = ctx->args[0];
	e->len  = ctx->args[1];
	e->prot = (__u32)ctx->args[2];
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
