//go:build ignore

// cpudist: on-CPU time distribution per task.
// On sched_switch: record switch-in time for 'next', measure delta for 'prev'.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u32);   // pid
	__type(value, __u64); // switch-in timestamp (ns)
} cpu_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, HIST_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} hist SEC(".maps");

SEC("tp_btf/sched_switch")
int BPF_PROG(sched_switch, bool preempt, struct task_struct *prev,
	     struct task_struct *next)
{
	__u64 now = bpf_ktime_get_ns();

	__u32 next_pid = BPF_CORE_READ(next, pid);
	if (next_pid != 0)
		bpf_map_update_elem(&cpu_start, &next_pid, &now, BPF_ANY);

	__u32 prev_pid = BPF_CORE_READ(prev, pid);
	if (prev_pid == 0)
		return 0;

	__u64 *tsp = bpf_map_lookup_elem(&cpu_start, &prev_pid);
	if (!tsp)
		return 0;

	__u64 delta_us = (now - *tsp) / 1000;
	bpf_map_delete_elem(&cpu_start, &prev_pid);
	hist_increment(&hist, delta_us);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
