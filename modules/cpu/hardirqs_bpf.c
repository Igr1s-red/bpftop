//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

// IRQ number → entry timestamp (ns)
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, __u64);
} irq_start SEC(".maps");

// Power-of-2 latency histogram (μs) across all hard IRQs
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, HIST_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} hist SEC(".maps");

// Per-IRQ total count for the top-N table
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, __u64);
} irq_count SEC(".maps");

SEC("tp_btf/irq_handler_entry")
int BPF_PROG(irq_handler_entry, int irq, struct irqaction *action)
{
	__u32 key = (__u32)irq;
	__u64 ts  = bpf_ktime_get_ns();
	bpf_map_update_elem(&irq_start, &key, &ts, BPF_ANY);
	return 0;
}

SEC("tp_btf/irq_handler_exit")
int BPF_PROG(irq_handler_exit, int irq, struct irqaction *action, int ret)
{
	__u32 key = (__u32)irq;
	__u64 *tsp = bpf_map_lookup_elem(&irq_start, &key);
	if (!tsp)
		return 0;

	__u64 delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
	bpf_map_delete_elem(&irq_start, &key);

	hist_increment(&hist, delta_us);

	__u64 *cnt = bpf_map_lookup_elem(&irq_count, &key);
	if (cnt)
		__sync_fetch_and_add(cnt, 1);

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
