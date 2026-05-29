//go:build ignore

// tcpdrop: trace TCP packet drops via tcp_drop_reason (kernel ≥ 5.18).
// Older kernels exported tcp_drop(sk, skb); modern kernels renamed this to
// tcp_drop_reason(sk, skb, reason). We only read sk/skb, so the third arg
// is harmless when present and unused.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct drop_event {
	__u32 pid;
	__u32 saddr;
	__u32 daddr;
	__u8  saddr6[16];
	__u8  daddr6[16];
	__u16 af;
	__u16 sport;
	__u16 dport;
	__u8  state;
	__u8  comm[16];
	__u8  _pad[1];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} rb SEC(".maps");

const struct drop_event *unused_drop_event __attribute__((unused));

SEC("kprobe/tcp_drop_reason")
int BPF_KPROBE(tcp_drop_reason, struct sock *sk, struct sk_buff *skb)
{
	if (!sk)
		return 0;

	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
	__u16 proto  = BPF_CORE_READ(sk, sk_protocol);
	if (proto != IPPROTO_TCP)
		return 0;

	struct drop_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid   = bpf_get_current_pid_tgid() >> 32;
	e->af    = family;
	e->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	e->dport = __builtin_bswap16(BPF_CORE_READ(sk, __sk_common.skc_dport));
	e->state = BPF_CORE_READ(sk, __sk_common.skc_state);
	bpf_get_current_comm(e->comm, sizeof(e->comm));

	if (family == AF_INET) {
		e->saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		e->daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
	} else {
		BPF_CORE_READ_INTO(e->saddr6, sk,
			__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(e->daddr6, sk,
			__sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
