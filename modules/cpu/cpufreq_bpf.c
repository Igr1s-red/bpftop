//go:build ignore

// cpufreq: track CPU frequency transitions per core.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

// cpu_id → current frequency in kHz
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key,   __u32);
	__type(value, __u32);
} cpu_freqs SEC(".maps");

struct cpufreq_event {
	__u32 cpu_id;
	__u32 freq_khz;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} rb SEC(".maps");

const struct cpufreq_event *unused_cpufreq_event __attribute__((unused));

SEC("tracepoint/power/cpu_frequency")
int on_cpu_freq(struct trace_event_raw_cpu *ctx)
{
	__u32 cpu  = ctx->cpu_id;
	__u32 freq = ctx->state;
	bpf_map_update_elem(&cpu_freqs, &cpu, &freq, BPF_ANY);

	struct cpufreq_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;
	e->cpu_id   = cpu;
	e->freq_khz = freq;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
