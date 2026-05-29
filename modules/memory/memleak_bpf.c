//go:build ignore

// memleak: track kernel kmalloc call sites by total bytes allocated.
// Shows top allocators (call site → cumulative bytes) to help identify
// kernel memory hot-paths and potential leak sources.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

struct alloc_site {
	__u64 total_bytes;
	__u64 count;
};

// Key: call_site address; Value: cumulative allocation stats
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64);
	__type(value, struct alloc_site);
} sites SEC(".maps");

const struct alloc_site *unused_alloc_site __attribute__((unused));

SEC("tracepoint/kmem/kmalloc")
int handle_kmalloc(struct trace_event_raw_kmalloc *ctx)
{
	__u64 cs   = ctx->call_site;
	__u64 size = ctx->bytes_alloc;
	if (size == 0) return 0;

	struct alloc_site *s = bpf_map_lookup_elem(&sites, &cs);
	if (s) {
		__sync_fetch_and_add(&s->total_bytes, size);
		__sync_fetch_and_add(&s->count, 1);
	} else {
		struct alloc_site zero = { .total_bytes = size, .count = 1 };
		bpf_map_update_elem(&sites, &cs, &zero, BPF_NOEXIST);
		s = bpf_map_lookup_elem(&sites, &cs);
		if (s) {
			__sync_fetch_and_add(&s->total_bytes, size);
			__sync_fetch_and_add(&s->count, 1);
		}
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
