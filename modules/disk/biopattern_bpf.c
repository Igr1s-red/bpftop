//go:build ignore

// biopattern: classify block I/O as random vs sequential per device.
// Tracks the previous sector per device and classifies a new request as
// sequential (next_sector == prev_sector + prev_len) or random otherwise.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

// Per-device stats: [0]=random, [1]=sequential
struct dev_stats {
	__u64 random;
	__u64 sequential;
	__u64 last_sector;
	__u32 last_len;    // sectors
	__u8  _pad[4];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key,   __u32);   // dev (major<<20 | minor)
	__type(value, struct dev_stats);
} dev_map SEC(".maps");

SEC("kprobe/blk_mq_start_request")
int BPF_KPROBE(biopattern_start, struct request *rq)
{
	__u32 dev = BPF_CORE_READ(rq, part, bd_dev);
	__u64 sector = BPF_CORE_READ(rq, __sector);
	__u32 len    = BPF_CORE_READ(rq, __data_len) / 512;

	struct dev_stats *ds = bpf_map_lookup_elem(&dev_map, &dev);
	if (!ds) {
		struct dev_stats zero = {};
		zero.last_sector = sector;
		zero.last_len    = len;
		zero.sequential  = 1;
		bpf_map_update_elem(&dev_map, &dev, &zero, BPF_ANY);
		return 0;
	}

	if (ds->last_sector + ds->last_len == sector) {
		__sync_fetch_and_add(&ds->sequential, 1);
	} else {
		__sync_fetch_and_add(&ds->random, 1);
	}
	ds->last_sector = sector;
	ds->last_len    = len;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
