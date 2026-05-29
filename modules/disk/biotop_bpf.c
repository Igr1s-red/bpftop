//go:build ignore

// biotop: show per-process block I/O byte totals (top-style).
// Uses blk_mq_start_request to capture pid at submission time,
// and blk_mq_end_request to accumulate completed bytes per pid.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

struct req_info {
	__u32 pid;
	__u32 nbytes;
	__u8  rw;
	__u8  comm[16];
	__u8  _pad[3];
};

struct biotop_stat {
	__u64 read_bytes;
	__u64 write_bytes;
	__u64 read_count;
	__u64 write_count;
	__u8  comm[16];
};

// Key: request pointer; Value: submitting process info
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64);
	__type(value, struct req_info);
} req_start SEC(".maps");

// Key: pid; Value: accumulated I/O stats
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u32);
	__type(value, struct biotop_stat);
} stats SEC(".maps");

const struct biotop_stat *unused_biotop_stat __attribute__((unused));

SEC("kprobe/blk_mq_start_request")
int BPF_KPROBE(biotop_start, struct request *rq)
{
	__u64 key = (__u64)rq;
	struct req_info info = {};
	info.pid    = bpf_get_current_pid_tgid() >> 32;
	info.nbytes = BPF_CORE_READ(rq, __data_len);
	info.rw     = (BPF_CORE_READ(rq, cmd_flags) & 1) ? 1 : 0;
	bpf_get_current_comm(info.comm, sizeof(info.comm));
	bpf_map_update_elem(&req_start, &key, &info, BPF_ANY);
	return 0;
}

SEC("kprobe/blk_mq_end_request")
int BPF_KPROBE(biotop_end, struct request *rq)
{
	__u64 key = (__u64)rq;
	struct req_info *info = bpf_map_lookup_elem(&req_start, &key);
	if (!info) return 0;

	__u32 pid = info->pid;
	struct biotop_stat *s = bpf_map_lookup_elem(&stats, &pid);
	if (s) {
		if (info->rw) {
			__sync_fetch_and_add(&s->write_bytes, info->nbytes);
			__sync_fetch_and_add(&s->write_count, 1);
		} else {
			__sync_fetch_and_add(&s->read_bytes, info->nbytes);
			__sync_fetch_and_add(&s->read_count, 1);
		}
	} else {
		struct biotop_stat zero = {};
		__builtin_memcpy(zero.comm, info->comm, sizeof(zero.comm));
		if (info->rw) { zero.write_bytes = info->nbytes; zero.write_count = 1; }
		else          { zero.read_bytes  = info->nbytes; zero.read_count  = 1; }
		bpf_map_update_elem(&stats, &pid, &zero, BPF_NOEXIST);
		s = bpf_map_lookup_elem(&stats, &pid);
		if (s) {
			if (info->rw) {
				__sync_fetch_and_add(&s->write_bytes, info->nbytes);
				__sync_fetch_and_add(&s->write_count, 1);
			} else {
				__sync_fetch_and_add(&s->read_bytes, info->nbytes);
				__sync_fetch_and_add(&s->read_count, 1);
			}
		}
	}
	bpf_map_delete_elem(&req_start, &key);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
