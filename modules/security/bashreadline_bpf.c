//go:build ignore

// bashreadline: capture commands entered in bash via uretprobe on readline.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct readline_event {
	__u32 pid;
	__u32 uid;
	__u8  comm[16];
	__u8  line[80];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

const struct readline_event *unused_readline_event __attribute__((unused));

SEC("uretprobe//bin/bash:readline")
int BPF_URETPROBE(capture_readline, const char *str)
{
	if (!str) return 0;

	struct readline_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_probe_read_user_str(e->line, sizeof(e->line), str);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
