//go:build ignore

// xfsdist: measure XFS operation latency as power-of-2 histograms.
// Operations: READ, WRITE, OPEN, FSYNC

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

// Per-op start-time hash maps (keyed by pid_tgid)
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096);
         __type(key, __u64); __type(value, __u64); } xfs_read_start  SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096);
         __type(key, __u64); __type(value, __u64); } xfs_write_start SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096);
         __type(key, __u64); __type(value, __u64); } xfs_open_start  SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096);
         __type(key, __u64); __type(value, __u64); } xfs_fsync_start SEC(".maps");

// Per-op latency histograms (μs)
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, HIST_SLOTS);
         __type(key, __u32); __type(value, __u64); } xfs_read_hist  SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, HIST_SLOTS);
         __type(key, __u32); __type(value, __u64); } xfs_write_hist SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, HIST_SLOTS);
         __type(key, __u32); __type(value, __u64); } xfs_open_hist  SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, HIST_SLOTS);
         __type(key, __u32); __type(value, __u64); } xfs_fsync_hist SEC(".maps");

SEC("kprobe/xfs_file_read_iter")
int BPF_KPROBE(xfs_read_entry)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 ts  = bpf_ktime_get_ns();
	bpf_map_update_elem(&xfs_read_start, &key, &ts, BPF_ANY);
	return 0;
}

SEC("kretprobe/xfs_file_read_iter")
int BPF_KRETPROBE(xfs_read_exit)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 *tsp = bpf_map_lookup_elem(&xfs_read_start, &key);
	if (!tsp) return 0;
	__u64 delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
	bpf_map_delete_elem(&xfs_read_start, &key);
	hist_increment(&xfs_read_hist, delta_us);
	return 0;
}

SEC("kprobe/xfs_file_write_iter")
int BPF_KPROBE(xfs_write_entry)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 ts  = bpf_ktime_get_ns();
	bpf_map_update_elem(&xfs_write_start, &key, &ts, BPF_ANY);
	return 0;
}

SEC("kretprobe/xfs_file_write_iter")
int BPF_KRETPROBE(xfs_write_exit)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 *tsp = bpf_map_lookup_elem(&xfs_write_start, &key);
	if (!tsp) return 0;
	__u64 delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
	bpf_map_delete_elem(&xfs_write_start, &key);
	hist_increment(&xfs_write_hist, delta_us);
	return 0;
}

SEC("kprobe/xfs_file_open")
int BPF_KPROBE(xfs_open_entry)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 ts  = bpf_ktime_get_ns();
	bpf_map_update_elem(&xfs_open_start, &key, &ts, BPF_ANY);
	return 0;
}

SEC("kretprobe/xfs_file_open")
int BPF_KRETPROBE(xfs_open_exit)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 *tsp = bpf_map_lookup_elem(&xfs_open_start, &key);
	if (!tsp) return 0;
	__u64 delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
	bpf_map_delete_elem(&xfs_open_start, &key);
	hist_increment(&xfs_open_hist, delta_us);
	return 0;
}

SEC("kprobe/xfs_file_fsync")
int BPF_KPROBE(xfs_fsync_entry)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 ts  = bpf_ktime_get_ns();
	bpf_map_update_elem(&xfs_fsync_start, &key, &ts, BPF_ANY);
	return 0;
}

SEC("kretprobe/xfs_file_fsync")
int BPF_KRETPROBE(xfs_fsync_exit)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 *tsp = bpf_map_lookup_elem(&xfs_fsync_start, &key);
	if (!tsp) return 0;
	__u64 delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
	bpf_map_delete_elem(&xfs_fsync_start, &key);
	hist_increment(&xfs_fsync_hist, delta_us);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
