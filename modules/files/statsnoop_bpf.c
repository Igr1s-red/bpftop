//go:build ignore

// statsnoop: trace stat() family syscalls.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct stat_event {
	__u32 pid;
	__u32 uid;
	__s32 ret;
	__u8  comm[16];
	__u8  fname[128];
	__u8  _pad[4];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 23);
} rb SEC(".maps");

// pid → fname pointer (saved on enter, used on exit)
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u64); // user-space pointer to filename
} active SEC(".maps");

const struct stat_event *unused_stat_event __attribute__((unused));

// sys_enter_newfstatat: dfd, filename, statbuf, flag
SEC("tracepoint/syscalls/sys_enter_newfstatat")
int handle_stat_enter(struct trace_event_raw_sys_enter *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 fname_ptr = ctx->args[1];
	bpf_map_update_elem(&active, &pid, &fname_ptr, BPF_ANY);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_newfstatat")
int handle_stat_exit(struct trace_event_raw_sys_exit *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 *fnp = bpf_map_lookup_elem(&active, &pid);
	if (!fnp)
		return 0;
	__u64 fname_ptr = *fnp;
	bpf_map_delete_elem(&active, &pid);

	struct stat_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid = pid;
	e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->ret = (int)ctx->ret;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_probe_read_user_str(e->fname, sizeof(e->fname), (void *)fname_ptr);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

// Also trace statx
SEC("tracepoint/syscalls/sys_enter_statx")
int handle_statx_enter(struct trace_event_raw_sys_enter *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 fname_ptr = ctx->args[1];
	bpf_map_update_elem(&active, &pid, &fname_ptr, BPF_ANY);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_statx")
int handle_statx_exit(struct trace_event_raw_sys_exit *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 *fnp = bpf_map_lookup_elem(&active, &pid);
	if (!fnp)
		return 0;
	__u64 fname_ptr = *fnp;
	bpf_map_delete_elem(&active, &pid);

	struct stat_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid = pid;
	e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->ret = (int)ctx->ret;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_probe_read_user_str(e->fname, sizeof(e->fname), (void *)fname_ptr);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
