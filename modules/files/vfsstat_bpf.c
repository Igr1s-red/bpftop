//go:build ignore

// vfsstat: count VFS operations using kprobes.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

// Indices: 0=READ, 1=WRITE, 2=FSYNC, 3=OPEN, 4=CREATE
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 5);
	__type(key, __u32);
	__type(value, __u64);
} vfs_counts SEC(".maps");

static __always_inline void inc(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&vfs_counts, &idx);
	if (v)
		__sync_fetch_and_add(v, 1);
}

SEC("kprobe/vfs_read")
int BPF_KPROBE(vfs_read_probe) { inc(0); return 0; }

SEC("kprobe/vfs_write")
int BPF_KPROBE(vfs_write_probe) { inc(1); return 0; }

SEC("kprobe/vfs_fsync_range")
int BPF_KPROBE(vfs_fsync_probe) { inc(2); return 0; }

SEC("kprobe/vfs_open")
int BPF_KPROBE(vfs_open_probe) { inc(3); return 0; }

SEC("kprobe/vfs_create")
int BPF_KPROBE(vfs_create_probe) { inc(4); return 0; }

char LICENSE[] SEC("license") = "GPL";
