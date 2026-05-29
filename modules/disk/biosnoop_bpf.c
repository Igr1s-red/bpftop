//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct bio_start {
	__u64 ts;
	__u32 pid;
	__u32 dev;
	__u64 sector;
	__u32 len;
	__u32 rwflag; // 0=read, 1=write
	__u8  comm[16];
};

struct bio_event {
	__u32 pid;
	__u32 dev;
	__u32 len;
	__u32 rwflag;
	__u8  comm[16];
	__u64 sector;
	__u64 lat_us;
};

// request pointer → start info
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64);
	__type(value, struct bio_start);
} bio_start_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} rb SEC(".maps");

const struct bio_event *unused_bio_event __attribute__((unused));

SEC("kprobe/blk_mq_start_request")
int BPF_KPROBE(blk_mq_start_request, struct request *rq)
{
	__u64 key = (__u64)(unsigned long)rq;

	struct bio_start info = {};
	info.ts      = bpf_ktime_get_ns();
	info.pid     = bpf_get_current_pid_tgid() >> 32;
	info.sector  = BPF_CORE_READ(rq, __sector);
	info.len     = BPF_CORE_READ(rq, __data_len);
	info.rwflag  = (BPF_CORE_READ(rq, cmd_flags) & 1); // REQ_OP_WRITE = 1

	// dev is encoded as (major << 20 | minor)
	struct gendisk *disk = BPF_CORE_READ(rq, q, disk);
	info.dev = disk ? BPF_CORE_READ(disk, major) << 20 | BPF_CORE_READ(disk, first_minor) : 0;

	bpf_get_current_comm(info.comm, sizeof(info.comm));
	bpf_map_update_elem(&bio_start_map, &key, &info, BPF_ANY);
	return 0;
}

SEC("kprobe/blk_mq_end_request")
int BPF_KPROBE(blk_mq_end_request, struct request *rq)
{
	__u64 key = (__u64)(unsigned long)rq;
	struct bio_start *s = bpf_map_lookup_elem(&bio_start_map, &key);
	if (!s)
		return 0;

	__u64 lat_us = (bpf_ktime_get_ns() - s->ts) / 1000;
	bpf_map_delete_elem(&bio_start_map, &key);

	struct bio_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;

	e->pid     = s->pid;
	e->dev     = s->dev;
	e->len     = s->len;
	e->rwflag  = s->rwflag;
	e->sector  = s->sector;
	e->lat_us  = lat_us;
	__builtin_memcpy(e->comm, s->comm, sizeof(e->comm));

	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
