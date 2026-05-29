//go:build ignore

// killsnoop: trace kill() syscalls.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct kill_event {
	__u32 pid;     // sender PID
	__u32 uid;
	__s32 tpid;    // target PID
	__s32 sig;
	__s32 ret;
	__u8  comm[16];
	__u8  _pad[4];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

// pid → {tpid, sig} saved at entry
struct kill_args {
	__s32 tpid;
	__s32 sig;
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct kill_args);
} active SEC(".maps");

const struct kill_event *unused_kill_event __attribute__((unused));

SEC("tracepoint/syscalls/sys_enter_kill")
int handle_kill_enter(struct trace_event_raw_sys_enter *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct kill_args args = {
		.tpid = (int)ctx->args[0],
		.sig  = (int)ctx->args[1],
	};
	bpf_map_update_elem(&active, &pid, &args, BPF_ANY);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_kill")
int handle_kill_exit(struct trace_event_raw_sys_exit *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct kill_args *ap = bpf_map_lookup_elem(&active, &pid);
	if (!ap)
		return 0;
	struct kill_args args = *ap;
	bpf_map_delete_elem(&active, &pid);

	struct kill_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid  = pid;
	e->uid  = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->tpid = args.tpid;
	e->sig  = args.sig;
	e->ret  = (int)ctx->ret;
	bpf_get_current_comm(e->comm, sizeof(e->comm));

	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
