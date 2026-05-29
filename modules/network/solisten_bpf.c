//go:build ignore

// solisten: trace socket listen() calls.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct listen_event {
	__u32 pid;
	__u32 uid;
	__u32 laddr;
	__u8  laddr6[16];
	__u16 af;
	__u16 lport;
	__s32 backlog;
	__u8  comm[16];
	__u8  proto[4]; // "TCP" or "UDP"
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

const struct listen_event *unused_listen_event __attribute__((unused));

SEC("kretprobe/inet_listen")
int BPF_KRETPROBE(inet_listen_ret, int ret)
{
	// ret == 0 means listen succeeded
	if (ret != 0)
		return 0;
	return 0; // need the sock from entry; use kprobe instead
}

SEC("kprobe/inet_listen")
int BPF_KPROBE(inet_listen, struct socket *sock, int backlog)
{
	struct sock *sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return 0;

	struct listen_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid     = bpf_get_current_pid_tgid() >> 32;
	e->uid     = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->af      = BPF_CORE_READ(sk, __sk_common.skc_family);
	e->lport   = BPF_CORE_READ(sk, __sk_common.skc_num);
	e->backlog = backlog;
	bpf_get_current_comm(e->comm, sizeof(e->comm));

	__u16 proto = BPF_CORE_READ(sk, sk_protocol);
	if (proto == IPPROTO_TCP)
		__builtin_memcpy(e->proto, "TCP", 4);
	else
		__builtin_memcpy(e->proto, "UDP", 4);

	if (e->af == AF_INET) {
		e->laddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
	} else {
		BPF_CORE_READ_INTO(e->laddr6, sk,
			__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
