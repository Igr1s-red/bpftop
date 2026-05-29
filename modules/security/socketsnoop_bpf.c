//go:build ignore

// socketsnoop: trace socket() syscalls to monitor network socket creation.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct socket_event {
	__u32 pid;
	__u32 uid;
	__s32 domain;   // AF_INET, AF_INET6, AF_UNIX, etc.
	__s32 type;     // SOCK_STREAM, SOCK_DGRAM, etc.
	__s32 protocol;
	__u8  comm[16];
	__u8  _pad[3];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

const struct socket_event *unused_socket_event __attribute__((unused));

SEC("tracepoint/syscalls/sys_enter_socket")
int handle_socket(struct trace_event_raw_sys_enter *ctx)
{
	struct socket_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid      = bpf_get_current_pid_tgid() >> 32;
	e->uid      = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->domain   = (__s32)ctx->args[0];
	e->type     = (__s32)ctx->args[1];
	e->protocol = (__s32)ctx->args[2];
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
