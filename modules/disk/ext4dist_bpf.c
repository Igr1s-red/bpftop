//go:build ignore

// ext4dist: measure ext4 operation latency as power-of-2 histograms.
// Operations: READ, WRITE, OPEN, FSYNC

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

// Per-op start-time hash maps (keyed by pid_tgid)
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096);
         __type(key, __u64); __type(value, __u64); } read_start  SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096);
         __type(key, __u64); __type(value, __u64); } write_start SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096);
         __type(key, __u64); __type(value, __u64); } open_start  SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096);
         __type(key, __u64); __type(value, __u64); } fsync_start SEC(".maps");

// Per-op latency histograms (μs)
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, HIST_SLOTS);
         __type(key, __u32); __type(value, __u64); } read_hist  SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, HIST_SLOTS);
         __type(key, __u32); __type(value, __u64); } write_hist SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, HIST_SLOTS);
         __type(key, __u32); __type(value, __u64); } open_hist  SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, HIST_SLOTS);
         __type(key, __u32); __type(value, __u64); } fsync_hist SEC(".maps");

SEC("kprobe/ext4_file_read_iter")
int BPF_KPROBE(ext4_read_entry)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 ts  = bpf_ktime_get_ns();
	bpf_map_update_elem(&read_start, &key, &ts, BPF_ANY);
	return 0;
}

SEC("kretprobe/ext4_file_read_iter")
int BPF_KRETPROBE(ext4_read_exit)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 *tsp = bpf_map_lookup_elem(&read_start, &key);
	if (!tsp) return 0;
	__u64 delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
	bpf_map_delete_elem(&read_start, &key);
	hist_increment(&read_hist, delta_us);
	return 0;
}

SEC("kprobe/ext4_file_write_iter")
int BPF_KPROBE(ext4_write_entry)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 ts  = bpf_ktime_get_ns();
	bpf_map_update_elem(&write_start, &key, &ts, BPF_ANY);
	return 0;
}

SEC("kretprobe/ext4_file_write_iter")
int BPF_KRETPROBE(ext4_write_exit)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 *tsp = bpf_map_lookup_elem(&write_start, &key);
	if (!tsp) return 0;
	__u64 delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
	bpf_map_delete_elem(&write_start, &key);
	hist_increment(&write_hist, delta_us);
	return 0;
}

SEC("kprobe/ext4_file_open")
int BPF_KPROBE(ext4_open_entry)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 ts  = bpf_ktime_get_ns();
	bpf_map_update_elem(&open_start, &key, &ts, BPF_ANY);
	return 0;
}

SEC("kretprobe/ext4_file_open")
int BPF_KRETPROBE(ext4_open_exit)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 *tsp = bpf_map_lookup_elem(&open_start, &key);
	if (!tsp) return 0;
	__u64 delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
	bpf_map_delete_elem(&open_start, &key);
	hist_increment(&open_hist, delta_us);
	return 0;
}

SEC("kprobe/ext4_sync_file")
int BPF_KPROBE(ext4_fsync_entry)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 ts  = bpf_ktime_get_ns();
	bpf_map_update_elem(&fsync_start, &key, &ts, BPF_ANY);
	return 0;
}

SEC("kretprobe/ext4_sync_file")
int BPF_KRETPROBE(ext4_fsync_exit)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 *tsp = bpf_map_lookup_elem(&fsync_start, &key);
	if (!tsp) return 0;
	__u64 delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
	bpf_map_delete_elem(&fsync_start, &key);
	hist_increment(&fsync_hist, delta_us);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
