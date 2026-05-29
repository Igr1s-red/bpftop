//go:build ignore

// mdflush: trace MD RAID flush requests.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct mdflush_event {
	__u32 pid;
	__u32 uid;
	__u8  comm[16];
	__u8  devname[32];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 21);
} rb SEC(".maps");

const struct mdflush_event *unused_mdflush_event __attribute__((unused));

SEC("kprobe/md_flush_request")
int BPF_KPROBE(md_flush_request, void *mddev)
{
	struct mdflush_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	// devname not available without mddev BTF; left empty
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
