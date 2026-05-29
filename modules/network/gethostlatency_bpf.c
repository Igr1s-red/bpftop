//go:build ignore

// gethostlatency: measure DNS / hostname lookup latency via uprobes on
// libc's getaddrinfo(). Records the hostname and elapsed time.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

#define MAX_HOSTNAME 80

struct dns_start {
	__u64 ts;
	__u8  host[MAX_HOSTNAME];
};

struct dns_event {
	__u32 pid;
	__u32 uid;
	__u8  comm[16];
	__u8  host[MAX_HOSTNAME];
	__u64 delta_us;
};

// tid → start info
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key,   __u32);
	__type(value, struct dns_start);
} starts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

const struct dns_event *unused_dns_event __attribute__((unused));

SEC("uprobe")
int BPF_UPROBE(getaddrinfo_enter, const char *name)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	struct dns_start s = {};
	s.ts = bpf_ktime_get_ns();
	if (name)
		bpf_probe_read_user_str(s.host, sizeof(s.host), name);
	bpf_map_update_elem(&starts, &tid, &s, BPF_ANY);
	return 0;
}

SEC("uretprobe")
int BPF_URETPROBE(getaddrinfo_exit)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	struct dns_start *sp = bpf_map_lookup_elem(&starts, &tid);
	if (!sp) return 0;

	struct dns_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		bpf_map_delete_elem(&starts, &tid);
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));

	e->pid      = bpf_get_current_pid_tgid() >> 32;
	e->uid      = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->delta_us = (bpf_ktime_get_ns() - sp->ts) / 1000;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	__builtin_memcpy(e->host, sp->host, MAX_HOSTNAME);

	bpf_map_delete_elem(&starts, &tid);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
