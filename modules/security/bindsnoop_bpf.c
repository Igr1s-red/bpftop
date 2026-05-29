//go:build ignore

// bindsnoop: trace socket bind() calls.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct bind_event {
	__u32 pid;
	__u32 uid;
	__u32 addr;
	__u8  addr6[16];
	__u16 af;
	__u16 port;
	__s32 ret;
	__u8  proto[4]; // "TCP" or "UDP"
	__u8  comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

// pid → sock pointer saved at kprobe entry
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u64); // sock pointer
} active SEC(".maps");

const struct bind_event *unused_bind_event __attribute__((unused));

SEC("kprobe/inet_bind")
int BPF_KPROBE(inet_bind, struct socket *sock)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 sk  = (__u64)(unsigned long)BPF_CORE_READ(sock, sk);
	bpf_map_update_elem(&active, &pid, &sk, BPF_ANY);
	return 0;
}

SEC("kretprobe/inet_bind")
int BPF_KRETPROBE(inet_bind_ret, int ret)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 *skp = bpf_map_lookup_elem(&active, &pid);
	if (!skp)
		return 0;
	struct sock *sk = (struct sock *)(unsigned long)*skp;
	bpf_map_delete_elem(&active, &pid);

	struct bind_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid  = pid;
	e->uid  = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->ret  = ret;
	e->af   = BPF_CORE_READ(sk, __sk_common.skc_family);
	e->port = BPF_CORE_READ(sk, __sk_common.skc_num);
	bpf_get_current_comm(e->comm, sizeof(e->comm));

	__u16 proto = BPF_CORE_READ(sk, sk_protocol);
	if (proto == IPPROTO_TCP)
		__builtin_memcpy(e->proto, "TCP", 4);
	else
		__builtin_memcpy(e->proto, "UDP", 4);

	if (e->af == AF_INET) {
		e->addr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
	} else {
		BPF_CORE_READ_INTO(e->addr6, sk,
			__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

// Also trace IPv6 bind
SEC("kprobe/inet6_bind")
int BPF_KPROBE(inet6_bind, struct socket *sock)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 sk  = (__u64)(unsigned long)BPF_CORE_READ(sock, sk);
	bpf_map_update_elem(&active, &pid, &sk, BPF_ANY);
	return 0;
}

SEC("kretprobe/inet6_bind")
int BPF_KRETPROBE(inet6_bind_ret, int ret)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 *skp = bpf_map_lookup_elem(&active, &pid);
	if (!skp)
		return 0;
	struct sock *sk = (struct sock *)(unsigned long)*skp;
	bpf_map_delete_elem(&active, &pid);

	struct bind_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid  = pid;
	e->uid  = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->ret  = ret;
	e->af   = BPF_CORE_READ(sk, __sk_common.skc_family);
	e->port = BPF_CORE_READ(sk, __sk_common.skc_num);
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	__builtin_memcpy(e->proto, "TCP", 4);

	BPF_CORE_READ_INTO(e->addr6, sk,
		__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
