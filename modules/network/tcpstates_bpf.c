//go:build ignore

// tcpstates: trace all TCP state transitions.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct state_event {
	__u32 pid;
	__u32 saddr;
	__u32 daddr;
	__u8  saddr6[16];
	__u8  daddr6[16];
	__u16 af;
	__u16 lport;
	__u16 dport;
	__u8  oldstate;
	__u8  newstate;
	__u8  comm[16];
	__u64 delta_us; // time spent in oldstate
};

// sock pointer → state entry timestamp
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64);
	__type(value, __u64);
} state_ts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} rb SEC(".maps");

const struct state_event *unused_state_event __attribute__((unused));

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(inet_sock_set_state, struct sock *sk, int oldstate, int newstate)
{
	__u16 proto = BPF_CORE_READ(sk, sk_protocol);
	if (proto != IPPROTO_TCP)
		return 0;

	__u64 key = (__u64)(unsigned long)sk;
	__u64 now = bpf_ktime_get_ns();

	__u64 *tsp = bpf_map_lookup_elem(&state_ts, &key);
	__u64 delta_us = tsp ? (now - *tsp) / 1000 : 0;
	bpf_map_update_elem(&state_ts, &key, &now, BPF_ANY);

	struct state_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid      = bpf_get_current_pid_tgid() >> 32;
	e->af       = BPF_CORE_READ(sk, __sk_common.skc_family);
	e->lport    = BPF_CORE_READ(sk, __sk_common.skc_num);
	e->dport    = __builtin_bswap16(BPF_CORE_READ(sk, __sk_common.skc_dport));
	e->oldstate = (__u8)oldstate;
	e->newstate = (__u8)newstate;
	e->delta_us = delta_us;
	bpf_get_current_comm(e->comm, sizeof(e->comm));

	if (e->af == AF_INET) {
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
