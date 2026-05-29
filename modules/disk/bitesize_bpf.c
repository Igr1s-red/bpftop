//go:build ignore

// bitesize: show block I/O request size distribution as histograms.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, HIST_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} read_sizes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, HIST_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} write_sizes SEC(".maps");

SEC("kprobe/blk_mq_start_request")
int BPF_KPROBE(bitesize_probe, struct request *rq)
{
	__u32 cmd_flags = BPF_CORE_READ(rq, cmd_flags);
	unsigned int data_len = BPF_CORE_READ(rq, __data_len);

	if (cmd_flags & 1)
		hist_increment(&write_sizes, (__u64)data_len);
	else
		hist_increment(&read_sizes, (__u64)data_len);

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
