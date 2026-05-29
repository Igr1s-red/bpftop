//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

struct cap_event {
	__u32 pid;
	__u32 uid;
	__s32 cap;    // capability number (CAP_*)
	__s32 ret;    // 0 = allowed, -EPERM = denied
	__u8  comm[16];
};

// tid → cap: bridge kprobe → kretprobe
struct cap_args {
	__s32 cap;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, struct cap_args);
} active_caps SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} rb SEC(".maps");

const struct cap_event *unused_cap_event __attribute__((unused));

// CAP_OPT_NOAUDIT = (1<<1): internal kernel checks that aren't security-relevant.
// Filtering them drops ~95% of events, keeping only auditable checks.
#define CAP_OPT_NOAUDIT (1U << 1)

SEC("kprobe/cap_capable")
int BPF_KPROBE(cap_capable, const struct cred *cred,
	       struct user_namespace *tns, int cap, unsigned int opts)
{
	if (opts & CAP_OPT_NOAUDIT)
		return 0;
	__u64 tid = bpf_get_current_pid_tgid();
	struct cap_args args = { .cap = cap };
	bpf_map_update_elem(&active_caps, &tid, &args, BPF_ANY);
	return 0;
}

SEC("kretprobe/cap_capable")
int BPF_KRETPROBE(cap_capable_ret, int ret)
{
	__u64 tid = bpf_get_current_pid_tgid();
	struct cap_args *ap = bpf_map_lookup_elem(&active_caps, &tid);
	if (!ap)
		return 0;

	struct cap_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		bpf_map_delete_elem(&active_caps, &tid);
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));

	e->pid = tid >> 32;
	e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->cap = ap->cap;
	e->ret = ret;
	bpf_get_current_comm(e->comm, sizeof(e->comm));

	bpf_map_delete_elem(&active_caps, &tid);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
