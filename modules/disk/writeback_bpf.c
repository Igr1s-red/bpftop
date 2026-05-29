//go:build ignore

// writeback: trace page writeback events (writeback_start / writeback_written).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct writeback_event {
	__u8  name[32];   // backing device name
	long  nr_pages;
	__u8  type;       // 0=start, 1=written
	__u8  _pad[7];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 21);
} rb SEC(".maps");

const struct writeback_event *unused_writeback_event __attribute__((unused));

static __always_inline void emit(struct trace_event_raw_writeback_work_class *ctx, __u8 type)
{
	struct writeback_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return;
	__builtin_memset(e, 0, sizeof(*e));
	bpf_probe_read_kernel_str(e->name, sizeof(e->name), ctx->name);
	e->nr_pages = ctx->nr_pages;
	e->type     = type;
	bpf_ringbuf_submit(e, 0);
}

SEC("tracepoint/writeback/writeback_start")
int on_wb_start(struct trace_event_raw_writeback_work_class *ctx)
{
	emit(ctx, 0);
	return 0;
}

SEC("tracepoint/writeback/writeback_written")
int on_wb_written(struct trace_event_raw_writeback_work_class *ctx)
{
	emit(ctx, 1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
