//go:build ignore

// mountsnoop: trace mount/umount syscalls.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct mount_event {
	__u32 pid;
	__u32 uid;
	__u8  op;        // 0=mount, 1=umount
	__u8  comm[16];
	__u8  target[64];
	__u8  fstype[16];
	__u8  _pad[3];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

const struct mount_event *unused_mount_event __attribute__((unused));

// pid → target pointer saved at entry
struct mount_args {
	__u64 target;
	__u64 fstype;
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct mount_args);
} active SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_mount")
int handle_mount_enter(struct trace_event_raw_sys_enter *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct mount_args args = {
		.target = ctx->args[1],
		.fstype = ctx->args[2],
	};
	bpf_map_update_elem(&active, &pid, &args, BPF_ANY);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_mount")
int handle_mount_exit(struct trace_event_raw_sys_exit *ctx)
{
	if (ctx->ret != 0)
		goto cleanup;

	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct mount_args *ap = bpf_map_lookup_elem(&active, &pid);
	if (!ap)
		return 0;

	struct mount_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		goto cleanup;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid = pid;
	e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->op  = 0;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_probe_read_user_str(e->target, sizeof(e->target), (const char *)(unsigned long)ap->target);
	bpf_probe_read_user_str(e->fstype, sizeof(e->fstype), (const char *)(unsigned long)ap->fstype);
	bpf_ringbuf_submit(e, 0);

cleanup:
	bpf_map_delete_elem(&active, &pid);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_umount")
int handle_umount_enter(struct trace_event_raw_sys_enter *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct mount_args args = { .target = ctx->args[0] };
	bpf_map_update_elem(&active, &pid, &args, BPF_ANY);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_umount")
int handle_umount_exit(struct trace_event_raw_sys_exit *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct mount_args *ap = bpf_map_lookup_elem(&active, &pid);
	if (!ap)
		return 0;

	struct mount_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		goto cleanup;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid = pid;
	e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->op  = 1;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_probe_read_user_str(e->target, sizeof(e->target), (const char *)(unsigned long)ap->target);
	bpf_ringbuf_submit(e, 0);

cleanup:
	bpf_map_delete_elem(&active, &pid);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
