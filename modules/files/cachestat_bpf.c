//go:build ignore

// cachestat: page cache statistics (hits, misses, dirties, reads).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

// Global counters updated atomically, read and reset from Go on each tick.
struct cachestat_counts {
	__u64 hits;    // mark_page_accessed
	__u64 misses;  // add_to_page_cache_lru
	__u64 dirties; // mark_buffer_dirty
	__u64 reads;   // generic_file_read_iter entry
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cachestat_counts);
} counts SEC(".maps");

static __always_inline void inc_field(__u64 *base, __u64 offset)
{
	(void)base; (void)offset;
}

SEC("kprobe/mark_page_accessed")
int BPF_KPROBE(mark_page_accessed)
{
	__u32 key = 0;
	struct cachestat_counts *c = bpf_map_lookup_elem(&counts, &key);
	if (c) __sync_fetch_and_add(&c->hits, 1);
	return 0;
}

SEC("kprobe/add_to_page_cache_lru")
int BPF_KPROBE(add_to_page_cache_lru)
{
	__u32 key = 0;
	struct cachestat_counts *c = bpf_map_lookup_elem(&counts, &key);
	if (c) __sync_fetch_and_add(&c->misses, 1);
	return 0;
}

SEC("kprobe/mark_buffer_dirty")
int BPF_KPROBE(mark_buffer_dirty)
{
	__u32 key = 0;
	struct cachestat_counts *c = bpf_map_lookup_elem(&counts, &key);
	if (c) __sync_fetch_and_add(&c->dirties, 1);
	return 0;
}

SEC("kprobe/generic_file_read_iter")
int BPF_KPROBE(generic_file_read_iter)
{
	__u32 key = 0;
	struct cachestat_counts *c = bpf_map_lookup_elem(&counts, &key);
	if (c) __sync_fetch_and_add(&c->reads, 1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
