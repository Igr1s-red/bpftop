//go:build ignore

// udpconnect: trace UDP connect() calls via kprobe on ip4_datagram_connect /
// ip6_datagram_connect. Records the remote address the socket was connected to.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct udp_event {
	__u32 pid;
	__u32 uid;
	__u32 saddr;
	__u32 daddr;
	__u8  saddr6[16];
	__u8  daddr6[16];
	__u16 af;
	__u16 sport;
	__u16 dport;
	__u8  comm[16];
	__u8  _pad[2];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key,   __u64); // tid
	__type(value, __u64); // sock pointer
} active_socks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

const struct udp_event *unused_udp_event __attribute__((unused));

static __always_inline void emit_udp(struct sock *sk)
{
	struct udp_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid   = bpf_get_current_pid_tgid() >> 32;
	e->uid   = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->af    = BPF_CORE_READ(sk, __sk_common.skc_family);
	e->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	e->dport = __builtin_bswap16(BPF_CORE_READ(sk, __sk_common.skc_dport));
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
}

SEC("kprobe/ip4_datagram_connect")
int BPF_KPROBE(ip4_datagram_connect, struct sock *sk)
{
	__u64 tid = bpf_get_current_pid_tgid();
	__u64 skp = (__u64)(unsigned long)sk;
	bpf_map_update_elem(&active_socks, &tid, &skp, BPF_ANY);
	return 0;
}

SEC("kretprobe/ip4_datagram_connect")
int BPF_KRETPROBE(ip4_datagram_connect_ret, int ret)
{
	__u64 tid = bpf_get_current_pid_tgid();
	__u64 *skpp = bpf_map_lookup_elem(&active_socks, &tid);
	if (!skpp) return 0;
	struct sock *sk = (struct sock *)(unsigned long)*skpp;
	bpf_map_delete_elem(&active_socks, &tid);
	if (ret == 0)
		emit_udp(sk);
	return 0;
}

SEC("kprobe/ip6_datagram_connect")
int BPF_KPROBE(ip6_datagram_connect, struct sock *sk)
{
	__u64 tid = bpf_get_current_pid_tgid();
	__u64 skp = (__u64)(unsigned long)sk;
	bpf_map_update_elem(&active_socks, &tid, &skp, BPF_ANY);
	return 0;
}

SEC("kretprobe/ip6_datagram_connect")
int BPF_KRETPROBE(ip6_datagram_connect_ret, int ret)
{
	__u64 tid = bpf_get_current_pid_tgid();
	__u64 *skpp = bpf_map_lookup_elem(&active_socks, &tid);
	if (!skpp) return 0;
	struct sock *sk = (struct sock *)(unsigned long)*skpp;
	bpf_map_delete_elem(&active_socks, &tid);
	if (ret == 0)
		emit_udp(sk);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
