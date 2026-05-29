//go:build ignore

// runqlen: sample run-queue length on every sched_switch.
// Increments a bucket hist[len] each time a switch happens.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

#define MAX_CPUS 128

// hist[queue_len] = sample_count  (buckets 0..63)
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u64);
} rqhist SEC(".maps");

SEC("tp_btf/sched_switch")
int BPF_PROG(sched_switch, bool preempt, struct task_struct *prev,
	     struct task_struct *next)
{
	// Read the rq->nr_running from the CFS runqueue embedded in the rq struct.
	// We access it via the cpu_rq() equivalent: get cpu from task's thread_info.
	struct rq *rq = BPF_CORE_READ(next, se.cfs_rq, rq);
	if (!rq)
		return 0;

	unsigned int nr = BPF_CORE_READ(rq, nr_running);
	__u32 slot = nr < 64 ? nr : 63;
	__u64 *cnt = bpf_map_lookup_elem(&rqhist, &slot);
	if (cnt)
		__sync_fetch_and_add(cnt, 1);

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
