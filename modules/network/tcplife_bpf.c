//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

#define TCP_CLOSE 7

struct conn_start {
	__u64 ts;
	__u32 pid;
	__u8  comm[16];
};

struct tcplife_event {
	__u32 pid;
	__u32 uid;
	__u32 laddr;
	__u32 raddr;
	__u8  laddr6[16];
	__u8  raddr6[16];
	__u16 af;
	__u16 lport;
	__u16 dport;
	__u8  comm[16];
	__u8  _pad[2];
	__u64 span_us;
	__u64 tx_b;
	__u64 rx_b;
};

// sock pointer → connection start info
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64);
	__type(value, struct conn_start);
} conn_start_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} rb SEC(".maps");

const struct tcplife_event *unused_tcplife_event __attribute__((unused));

// Record connection start when sock transitions into ESTABLISHED.
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(inet_sock_set_state, struct sock *sk, int oldstate, int newstate)
{
	__u16 proto = BPF_CORE_READ(sk, sk_protocol);
	if (proto != IPPROTO_TCP)
		return 0;

	__u64 key = (__u64)(unsigned long)sk;

	if (newstate == TCP_ESTABLISHED) {
		struct conn_start info = {};
		info.ts  = bpf_ktime_get_ns();
		info.pid = bpf_get_current_pid_tgid() >> 32;
		bpf_get_current_comm(info.comm, sizeof(info.comm));
		bpf_map_update_elem(&conn_start_map, &key, &info, BPF_ANY);
		return 0;
	}

	if (newstate != TCP_CLOSE)
		return 0;

	struct conn_start *s = bpf_map_lookup_elem(&conn_start_map, &key);
	__u64 span_us = 0;
	__u32 pid = 0;
	__u8  comm[16] = {};
	if (s) {
		span_us = (bpf_ktime_get_ns() - s->ts) / 1000;
		pid     = s->pid;
		__builtin_memcpy(comm, s->comm, 16);
		bpf_map_delete_elem(&conn_start_map, &key);
	} else {
		pid = bpf_get_current_pid_tgid() >> 32;
		bpf_get_current_comm(comm, sizeof(comm));
	}

	struct tcplife_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid     = pid;
	e->uid     = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->af      = BPF_CORE_READ(sk, __sk_common.skc_family);
	e->lport   = BPF_CORE_READ(sk, __sk_common.skc_num);
	e->dport   = __builtin_bswap16(BPF_CORE_READ(sk, __sk_common.skc_dport));
	e->span_us = span_us;
	__builtin_memcpy(e->comm, comm, 16);

	// TX/RX bytes from tcp_sock
	struct tcp_sock *tp = (struct tcp_sock *)sk;
	e->tx_b = BPF_CORE_READ(tp, bytes_sent);
	e->rx_b = BPF_CORE_READ(tp, bytes_received);

	if (e->af == AF_INET) {
		e->laddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		e->raddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
	} else {
		BPF_CORE_READ_INTO(e->laddr6, sk,
			__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(e->raddr6, sk,
			__sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
