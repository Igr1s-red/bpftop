//go:build ignore

// shmsnoop: trace shared memory operations (shmget/shmat/shmdt/shmctl).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct shm_event {
	__u32 pid;
	__u32 uid;
	__s64 id_or_ret; // shmid or return value
	__u64 size;      // for shmget
	__u64 addr;      // for shmat
	__u32 shmflg;
	__u8  op;        // 0=get, 1=at, 2=dt, 3=ctl
	__u8  comm[16];
	__u8  _pad[3];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

const struct shm_event *unused_shm_event __attribute__((unused));

// pid → saved args for exit probes
struct shm_args {
	__u64 arg0;
	__u64 arg1;
	__u64 arg2;
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct shm_args);
} active SEC(".maps");

static __always_inline void save_args(__u64 a0, __u64 a1, __u64 a2)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct shm_args args = { .arg0 = a0, .arg1 = a1, .arg2 = a2 };
	bpf_map_update_elem(&active, &pid, &args, BPF_ANY);
}

static __always_inline void emit(__u8 op, __u64 id_or_ret,
				 __u64 size, __u64 addr, __u32 flags)
{
	struct shm_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) return;
	__builtin_memset(e, 0, sizeof(*e));
	e->pid        = bpf_get_current_pid_tgid() >> 32;
	e->uid        = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->op         = op;
	e->id_or_ret  = (__s64)id_or_ret;
	e->size       = size;
	e->addr       = addr;
	e->shmflg     = flags;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
}

SEC("tracepoint/syscalls/sys_enter_shmget")
int enter_shmget(struct trace_event_raw_sys_enter *ctx)
{
	save_args(ctx->args[0], ctx->args[1], ctx->args[2]);
	return 0;
}
SEC("tracepoint/syscalls/sys_exit_shmget")
int exit_shmget(struct trace_event_raw_sys_exit *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct shm_args *ap = bpf_map_lookup_elem(&active, &pid);
	if (!ap) return 0;
	emit(0, (long)ctx->ret, ap->arg1, 0, (unsigned)ap->arg2);
	bpf_map_delete_elem(&active, &pid);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_shmat")
int enter_shmat(struct trace_event_raw_sys_enter *ctx)
{
	save_args(ctx->args[0], ctx->args[1], ctx->args[2]);
	return 0;
}
SEC("tracepoint/syscalls/sys_exit_shmat")
int exit_shmat(struct trace_event_raw_sys_exit *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct shm_args *ap = bpf_map_lookup_elem(&active, &pid);
	if (!ap) return 0;
	emit(1, ap->arg0, 0, (long)ctx->ret, (unsigned)ap->arg2);
	bpf_map_delete_elem(&active, &pid);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_shmdt")
int enter_shmdt(struct trace_event_raw_sys_enter *ctx)
{
	emit(2, 0, 0, ctx->args[0], 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
