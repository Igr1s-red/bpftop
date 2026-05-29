//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

struct exit_event {
	__u32 pid;
	__u32 ppid;
	__u32 exit_code; // high byte of wait status
	__u32 sig;       // signal that killed the process (0 if clean exit)
	__u8  comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} rb SEC(".maps");

const struct exit_event *unused_exit_event __attribute__((unused));

SEC("tracepoint/sched/sched_process_exit")
int handle_exit(void *ctx)
{
	struct task_struct *task;
	struct exit_event *e;
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u32 tid = bpf_get_current_pid_tgid() & 0xFFFFFFFF;

	// Only trace the main thread (tid == pid) to avoid duplicate events.
	if (pid != tid)
		return 0;

	e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));

	e->pid = pid;
	bpf_get_current_comm(e->comm, sizeof(e->comm));

	task = (struct task_struct *)bpf_get_current_task();
	e->ppid = BPF_CORE_READ(task, real_parent, tgid);

	int exit_code = BPF_CORE_READ(task, exit_code);
	e->exit_code = (exit_code >> 8) & 0xFF;
	e->sig = exit_code & 0x7F;

	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
