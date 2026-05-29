//go:build ignore

// sigsnoop: trace signal generation via tracepoint/signal/signal_generate.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct sig_event {
	__u32 spid;      // sender pid
	__u32 tpid;      // target pid (from tracepoint)
	__s32 sig;
	__s32 result;    // 0=sent, >0=errno
	__u8  scomm[16]; // sender comm
	__u8  tcomm[16]; // target comm (from tracepoint)
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

const struct sig_event *unused_sig_event __attribute__((unused));

SEC("tracepoint/signal/signal_generate")
int on_signal_generate(struct trace_event_raw_signal_generate *ctx)
{
	struct sig_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));

	e->spid   = bpf_get_current_pid_tgid() >> 32;
	e->tpid   = ctx->pid;
	e->sig    = ctx->sig;
	e->result = ctx->result;
	bpf_get_current_comm(e->scomm, sizeof(e->scomm));
	bpf_probe_read_kernel_str(e->tcomm, sizeof(e->tcomm), ctx->comm);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
