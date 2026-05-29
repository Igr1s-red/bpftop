//go:build ignore

// softirqs: software interrupt handler duration histogram.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

// per-cpu softirq entry timestamp
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} softirq_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, HIST_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} hist SEC(".maps");

// per-softirq-vector count (0=HI, 1=TIMER, 2=NET_TX, 3=NET_RX, 4=BLOCK, ...)
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 16);
	__type(key, __u32);
	__type(value, __u64);
} vec_count SEC(".maps");

SEC("tp_btf/softirq_entry")
int BPF_PROG(softirq_entry, unsigned int vec)
{
	__u32 key = 0;
	__u64 ts  = bpf_ktime_get_ns();
	bpf_map_update_elem(&softirq_start, &key, &ts, BPF_ANY);
	return 0;
}

SEC("tp_btf/softirq_exit")
int BPF_PROG(softirq_exit, unsigned int vec)
{
	__u32 key = 0;
	__u64 *tsp = bpf_map_lookup_elem(&softirq_start, &key);
	if (!tsp)
		return 0;

	__u64 delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
	hist_increment(&hist, delta_us);

	// Count per vector
	__u32 vkey = vec < 16 ? vec : 15;
	__u64 *cnt = bpf_map_lookup_elem(&vec_count, &vkey);
	if (cnt)
		__sync_fetch_and_add(cnt, 1);

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
