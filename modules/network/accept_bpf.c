//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct accept_event {
	__u32 pid;
	__u32 uid;
	__u32 laddr;      // IPv4 local
	__u32 raddr;      // IPv4 remote
	__u8  laddr6[16]; // IPv6 local
	__u8  raddr6[16]; // IPv6 remote
	__u16 af;
	__u16 lport;      // local (listening) port
	__u16 rport;      // remote (client) port
	__u8  comm[16];
	__u8  _pad[2];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} rb SEC(".maps");

const struct accept_event *unused_accept_event __attribute__((unused));

SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(inet_csk_accept_ret, struct sock *newsk)
{
	if (!newsk)
		return 0;

	struct accept_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid  = bpf_get_current_pid_tgid() >> 32;
	e->uid  = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->af   = BPF_CORE_READ(newsk, __sk_common.skc_family);
	// lport is the listening port (skc_num is host-byte-order)
	e->lport = BPF_CORE_READ(newsk, __sk_common.skc_num);
	e->rport = __builtin_bswap16(BPF_CORE_READ(newsk, __sk_common.skc_dport));
	bpf_get_current_comm(e->comm, sizeof(e->comm));

	if (e->af == AF_INET) {
		e->laddr = BPF_CORE_READ(newsk, __sk_common.skc_rcv_saddr);
		e->raddr = BPF_CORE_READ(newsk, __sk_common.skc_daddr);
	} else {
		BPF_CORE_READ_INTO(e->laddr6, newsk,
			__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(e->raddr6, newsk,
			__sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
