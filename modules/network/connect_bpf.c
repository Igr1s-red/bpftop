//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct connect_event {
	__u32 pid;
	__u32 uid;
	__u32 saddr;      // IPv4 source
	__u32 daddr;      // IPv4 dest
	__u8  saddr6[16]; // IPv6 source (zero for IPv4)
	__u8  daddr6[16]; // IPv6 dest
	__u16 af;         // AF_INET or AF_INET6
	__u16 sport;
	__u16 dport;
	__u8  comm[16];
	__u8  _pad[2];    // explicit padding to 4-byte boundary
};

// Stores sock* keyed by tid between kprobe and kretprobe.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct sock *);
} active_socks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} rb SEC(".maps");

const struct connect_event *unused_connect_event __attribute__((unused));

static __always_inline int submit_connect(struct sock *sk)
{
	struct connect_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid  = bpf_get_current_pid_tgid() >> 32;
	e->uid  = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->af   = BPF_CORE_READ(sk, __sk_common.skc_family);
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
	return 0;
}

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(tcp_v4_connect, struct sock *sk)
{
	__u64 tid = bpf_get_current_pid_tgid();
	bpf_map_update_elem(&active_socks, &tid, &sk, BPF_ANY);
	return 0;
}

SEC("kretprobe/tcp_v4_connect")
int BPF_KRETPROBE(tcp_v4_connect_ret, int ret)
{
	__u64 tid = bpf_get_current_pid_tgid();
	struct sock **skp = bpf_map_lookup_elem(&active_socks, &tid);
	if (!skp)
		return 0;
	struct sock *sk = *skp;
	bpf_map_delete_elem(&active_socks, &tid);

	if (ret == 0)
		submit_connect(sk);
	return 0;
}

SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(tcp_v6_connect, struct sock *sk)
{
	__u64 tid = bpf_get_current_pid_tgid();
	bpf_map_update_elem(&active_socks, &tid, &sk, BPF_ANY);
	return 0;
}

SEC("kretprobe/tcp_v6_connect")
int BPF_KRETPROBE(tcp_v6_connect_ret, int ret)
{
	__u64 tid = bpf_get_current_pid_tgid();
	struct sock **skp = bpf_map_lookup_elem(&active_socks, &tid);
	if (!skp)
		return 0;
	struct sock *sk = *skp;
	bpf_map_delete_elem(&active_socks, &tid);

	if (ret == 0)
		submit_connect(sk);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
