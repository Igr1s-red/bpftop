//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

// request pointer → start timestamp (ns)
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64);
	__type(value, __u64);
} start SEC(".maps");

// Power-of-2 latency histogram (μs), HIST_SLOTS = 26 buckets
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, HIST_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} hist_read SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, HIST_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} hist_write SEC(".maps");

// Per-device IOPS/throughput could be added here; keep it simple for now.

SEC("kprobe/blk_mq_start_request")
int BPF_KPROBE(blk_mq_start_request, struct request *rq)
{
	__u64 key = (__u64)(unsigned long)rq;
	__u64 ts  = bpf_ktime_get_ns();
	bpf_map_update_elem(&start, &key, &ts, BPF_ANY);
	return 0;
}

SEC("kprobe/blk_mq_end_request")
int BPF_KPROBE(blk_mq_end_request, struct request *rq)
{
	__u64 key = (__u64)(unsigned long)rq;
	__u64 *tsp = bpf_map_lookup_elem(&start, &key);
	if (!tsp)
		return 0;

	__u64 delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
	bpf_map_delete_elem(&start, &key);

	// Distinguish read vs write via the request command field.
	__u32 cmd_flags = BPF_CORE_READ(rq, cmd_flags);
	int is_write = (cmd_flags & 1);  // REQ_OP_WRITE = 1

	if (is_write)
		hist_increment(&hist_write, delta_us);
	else
		hist_increment(&hist_read, delta_us);

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
