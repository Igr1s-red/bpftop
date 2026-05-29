//go:build ignore

// fileslower: trace slow file reads and writes above a latency threshold.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

// Latency threshold in microseconds (10 ms default, overridable from Go)
volatile const __u64 min_lat_us = 10000;

struct slow_event {
	__u32 pid;
	__u32 uid;
	__u64 lat_us;
	__u8  rw;        // 0=read 1=write
	__u8  comm[16];
	__u8  fname[64];
	__u8  _pad[7];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} rb SEC(".maps");

const struct slow_event *unused_slow_event __attribute__((unused));

struct entry_state {
	__u64 ts;
	__u64 kiocb_ptr;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct entry_state);
} read_state SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct entry_state);
} write_state SEC(".maps");

static __always_inline void emit(void *state_map, __u8 rw)
{
	__u64 key = bpf_get_current_pid_tgid();
	struct entry_state *es = bpf_map_lookup_elem(state_map, &key);
	if (!es) return;

	__u64 delta_us = (bpf_ktime_get_ns() - es->ts) / 1000;
	__u64 kiocb_ptr = es->kiocb_ptr;
	bpf_map_delete_elem(state_map, &key);

	if (delta_us < min_lat_us) return;

	struct slow_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) return;
	__builtin_memset(e, 0, sizeof(*e));

	e->pid    = key >> 32;
	e->uid    = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->lat_us = delta_us;
	e->rw     = rw;
	bpf_get_current_comm(e->comm, sizeof(e->comm));

	// read filename from kiocb → ki_filp → f_path.dentry → d_name.name
	struct file *filp = NULL;
	bpf_core_read(&filp, sizeof(filp), (void *)kiocb_ptr);
	if (filp) {
		struct dentry *dentry = NULL;
		bpf_core_read(&dentry, sizeof(dentry), &filp->f_path.dentry);
		if (dentry) {
			const unsigned char *name = NULL;
			bpf_core_read(&name, sizeof(name), &dentry->d_name.name);
			if (name)
				bpf_probe_read_kernel_str(e->fname, sizeof(e->fname), name);
		}
	}

	bpf_ringbuf_submit(e, 0);
}

SEC("kprobe/generic_file_read_iter")
int BPF_KPROBE(fslow_read_entry, struct kiocb *iocb)
{
	__u64 key = bpf_get_current_pid_tgid();
	struct entry_state es = { .ts = bpf_ktime_get_ns(), .kiocb_ptr = (__u64)(unsigned long)iocb };
	bpf_map_update_elem(&read_state, &key, &es, BPF_ANY);
	return 0;
}

SEC("kretprobe/generic_file_read_iter")
int BPF_KRETPROBE(fslow_read_exit) { emit(&read_state, 0); return 0; }

SEC("kprobe/generic_file_write_iter")
int BPF_KPROBE(fslow_write_entry, struct kiocb *iocb)
{
	__u64 key = bpf_get_current_pid_tgid();
	struct entry_state es = { .ts = bpf_ktime_get_ns(), .kiocb_ptr = (__u64)(unsigned long)iocb };
	bpf_map_update_elem(&write_state, &key, &es, BPF_ANY);
	return 0;
}

SEC("kretprobe/generic_file_write_iter")
int BPF_KRETPROBE(fslow_write_exit) { emit(&write_state, 1); return 0; }

char LICENSE[] SEC("license") = "GPL";
