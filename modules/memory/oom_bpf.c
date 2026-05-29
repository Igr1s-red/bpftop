//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

struct oom_event {
	__u32 fpid;   // process that invoked the OOM killer
	__u32 vpid;   // victim being killed
	__u8  fcomm[16];
	__u8  vcomm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} rb SEC(".maps");

const struct oom_event *unused_oom_event __attribute__((unused));

SEC("kprobe/oom_kill_process")
int BPF_KPROBE(oom_kill_process, struct oom_control *oc)
{
	struct oom_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->fpid = bpf_get_current_pid_tgid() >> 32;
	bpf_get_current_comm(e->fcomm, sizeof(e->fcomm));

	struct task_struct *victim = BPF_CORE_READ(oc, chosen);
	if (victim) {
		e->vpid = BPF_CORE_READ(victim, pid);
		bpf_probe_read_kernel_str(e->vcomm, sizeof(e->vcomm),
			BPF_CORE_READ(victim, comm));
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
