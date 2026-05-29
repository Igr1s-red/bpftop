//go:build ignore

// dcstat: count dentry cache lookups and hits via kprobe/__d_lookup.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

// index 0 = total lookups, index 1 = hits (non-NULL return)
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key,   __u32);
	__type(value, __u64);
} dc_counts SEC(".maps");

SEC("kprobe/__d_lookup")
int BPF_KPROBE(d_lookup_entry)
{
	__u32 key = 0;
	__u64 *p = bpf_map_lookup_elem(&dc_counts, &key);
	if (p)
		__sync_fetch_and_add(p, 1);
	return 0;
}

SEC("kretprobe/__d_lookup")
int BPF_KRETPROBE(d_lookup_return, struct dentry *ret)
{
	if (ret) {
		__u32 key = 1;
		__u64 *p = bpf_map_lookup_elem(&dc_counts, &key);
		if (p)
			__sync_fetch_and_add(p, 1);
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
