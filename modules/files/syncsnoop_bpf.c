//go:build ignore

// syncsnoop: trace sync/fsync/fdatasync/msync syscalls.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct sync_event {
	__u32 pid;
	__u32 uid;
	__u64 lat_us;
	__u8  comm[16];
	__u8  syscall[12]; // "sync","fsync","fdatasync","msync"
	__u8  _pad[4];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

// pid → enter timestamp
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u64);
} ts_map SEC(".maps");

const struct sync_event *unused_sync_event __attribute__((unused));

#define SYSCALL_NAME_LEN 12

static __always_inline void on_enter(__u32 pid)
{
	__u64 ts = bpf_ktime_get_ns();
	bpf_map_update_elem(&ts_map, &pid, &ts, BPF_ANY);
}

static __always_inline void on_exit(const char *name, int ret)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 *tsp = bpf_map_lookup_elem(&ts_map, &pid);
	if (!tsp)
		return;
	__u64 lat_us = (bpf_ktime_get_ns() - *tsp) / 1000;
	bpf_map_delete_elem(&ts_map, &pid);

	struct sync_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return;
	__builtin_memset(e, 0, sizeof(*e));
	e->pid    = pid;
	e->uid    = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->lat_us = lat_us;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	__builtin_memcpy(e->syscall, name, SYSCALL_NAME_LEN);
	bpf_ringbuf_submit(e, 0);
}

SEC("tracepoint/syscalls/sys_enter_sync")
int enter_sync(struct trace_event_raw_sys_enter *ctx)
{
	on_enter(bpf_get_current_pid_tgid() >> 32);
	return 0;
}
SEC("tracepoint/syscalls/sys_exit_sync")
int exit_sync(struct trace_event_raw_sys_exit *ctx)
{
	on_exit("sync\0\0\0\0\0\0\0\0", ctx->ret);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_fsync")
int enter_fsync(struct trace_event_raw_sys_enter *ctx)
{
	on_enter(bpf_get_current_pid_tgid() >> 32);
	return 0;
}
SEC("tracepoint/syscalls/sys_exit_fsync")
int exit_fsync(struct trace_event_raw_sys_exit *ctx)
{
	on_exit("fsync\0\0\0\0\0\0\0", ctx->ret);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_fdatasync")
int enter_fdatasync(struct trace_event_raw_sys_enter *ctx)
{
	on_enter(bpf_get_current_pid_tgid() >> 32);
	return 0;
}
SEC("tracepoint/syscalls/sys_exit_fdatasync")
int exit_fdatasync(struct trace_event_raw_sys_exit *ctx)
{
	on_exit("fdatasync\0\0\0", ctx->ret);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
