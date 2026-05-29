//go:build ignore

// filelife: track file creation and deletion to measure file lifetimes.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct filelife_event {
	__u32 pid;
	__u32 uid;
	__u64 span_us; // 0 if this is a create-only event
	__u8  comm[16];
	__u8  fname[64];
	__u8  op;      // 0=create, 1=delete
	__u8  _pad[7];
};

// dentry pointer → create timestamp
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, __u64);
} birth SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

const struct filelife_event *unused_filelife __attribute__((unused));

static __always_inline void emit_event(__u8 op, struct dentry *dentry,
				       __u64 span_us)
{
	struct filelife_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return;
	__builtin_memset(e, 0, sizeof(*e));

	e->op      = op;
	e->pid     = bpf_get_current_pid_tgid() >> 32;
	e->uid     = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->span_us = span_us;
	bpf_get_current_comm(e->comm, sizeof(e->comm));

	struct qstr name = BPF_CORE_READ(dentry, d_name);
	bpf_probe_read_kernel_str(e->fname, sizeof(e->fname), name.name);

	bpf_ringbuf_submit(e, 0);
}

SEC("kprobe/vfs_create")
int BPF_KPROBE(vfs_create, struct user_namespace *mnt_userns,
	       struct inode *dir, struct dentry *dentry, umode_t mode,
	       bool want_excl)
{
	__u64 key = (__u64)(unsigned long)dentry;
	__u64 ts  = bpf_ktime_get_ns();
	bpf_map_update_elem(&birth, &key, &ts, BPF_ANY);
	emit_event(0, dentry, 0);
	return 0;
}

SEC("kprobe/vfs_unlink")
int BPF_KPROBE(vfs_unlink, struct user_namespace *mnt_userns,
	       struct inode *dir, struct dentry *dentry,
	       struct inode **delegated_inode)
{
	__u64 key = (__u64)(unsigned long)dentry;
	__u64 *tsp = bpf_map_lookup_elem(&birth, &key);
	__u64 span_us = 0;
	if (tsp) {
		span_us = (bpf_ktime_get_ns() - *tsp) / 1000;
		bpf_map_delete_elem(&birth, &key);
	}
	emit_event(1, dentry, span_us);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
