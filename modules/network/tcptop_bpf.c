//go:build ignore

// tcptop: show per-process TCP send/receive byte totals.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

struct tcptop_stat {
	__u64 send_bytes;
	__u64 recv_bytes;
	__u8  comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u32);
	__type(value, struct tcptop_stat);
} stats SEC(".maps");

const struct tcptop_stat *unused_tcptop_stat __attribute__((unused));

static __always_inline void add_bytes(__u32 pid, __u64 bytes, int is_send)
{
	struct tcptop_stat *s = bpf_map_lookup_elem(&stats, &pid);
	if (s) {
		if (is_send)
			__sync_fetch_and_add(&s->send_bytes, bytes);
		else
			__sync_fetch_and_add(&s->recv_bytes, bytes);
	} else {
		struct tcptop_stat zero = {};
		if (is_send)
			zero.send_bytes = bytes;
		else
			zero.recv_bytes = bytes;
		bpf_get_current_comm(zero.comm, sizeof(zero.comm));
		bpf_map_update_elem(&stats, &pid, &zero, BPF_NOEXIST);
		// Update again to handle race where another cpu inserted first
		s = bpf_map_lookup_elem(&stats, &pid);
		if (s) {
			if (is_send)
				__sync_fetch_and_add(&s->send_bytes, bytes);
			else
				__sync_fetch_and_add(&s->recv_bytes, bytes);
		}
	}
}

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(tcptop_send, struct sock *sk, struct msghdr *msg, size_t size)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	add_bytes(pid, (__u64)size, 1);
	return 0;
}

SEC("kprobe/tcp_cleanup_rbuf")
int BPF_KPROBE(tcptop_recv, struct sock *sk, int copied)
{
	if (copied <= 0) return 0;
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	add_bytes(pid, (__u64)(unsigned int)copied, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
