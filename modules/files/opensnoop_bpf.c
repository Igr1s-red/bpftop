//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define MAX_FNAME 256

struct open_args {
	__u64 fname_ptr;
	__s32 flags;
};

struct open_event {
	__u32 pid;
	__u32 uid;
	__s32 ret;     // returned fd, or -errno
	__s32 flags;
	__u8  comm[16];
	__u8  fname[MAX_FNAME];
};

// tid → open_args: correlate sys_enter_openat with sys_exit_openat
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64);
	__type(value, struct open_args);
} active_opens SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} rb SEC(".maps");

const struct open_event *unused_open_event __attribute__((unused));

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat_enter(struct trace_event_raw_sys_enter *ctx)
{
	__u64 tid = bpf_get_current_pid_tgid();
	struct open_args args = {};
	args.fname_ptr = ctx->args[1];
	args.flags     = (int)ctx->args[2];
	bpf_map_update_elem(&active_opens, &tid, &args, BPF_ANY);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_openat")
int handle_openat_exit(struct trace_event_raw_sys_exit *ctx)
{
	__u64 tid = bpf_get_current_pid_tgid();
	struct open_args *ap = bpf_map_lookup_elem(&active_opens, &tid);
	if (!ap)
		return 0;

	struct open_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		bpf_map_delete_elem(&active_opens, &tid);
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));

	e->pid   = tid >> 32;
	e->uid   = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->ret   = (int)ctx->ret;
	e->flags = ap->flags;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_probe_read_user_str(e->fname, sizeof(e->fname), (void *)ap->fname_ptr);

	bpf_map_delete_elem(&active_opens, &tid);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
