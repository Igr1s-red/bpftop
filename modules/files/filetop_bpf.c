//go:build ignore

// filetop: show per-process VFS read/write byte totals (top-style).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct filetop_stat {
	__u64 read_bytes;
	__u64 write_bytes;
	__u64 read_count;
	__u64 write_count;
	__u8  comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u32);
	__type(value, struct filetop_stat);
} stats SEC(".maps");

const struct filetop_stat *unused_filetop_stat __attribute__((unused));

static __always_inline void add_io(__u32 pid, __u64 bytes, int is_write)
{
	struct filetop_stat *s = bpf_map_lookup_elem(&stats, &pid);
	if (s) {
		if (is_write) {
			__sync_fetch_and_add(&s->write_bytes, bytes);
			__sync_fetch_and_add(&s->write_count, 1);
		} else {
			__sync_fetch_and_add(&s->read_bytes, bytes);
			__sync_fetch_and_add(&s->read_count, 1);
		}
	} else {
		struct filetop_stat zero = {};
		if (is_write) { zero.write_bytes = bytes; zero.write_count = 1; }
		else          { zero.read_bytes  = bytes; zero.read_count  = 1; }
		bpf_get_current_comm(zero.comm, sizeof(zero.comm));
		bpf_map_update_elem(&stats, &pid, &zero, BPF_NOEXIST);
		s = bpf_map_lookup_elem(&stats, &pid);
		if (s) {
			if (is_write) {
				__sync_fetch_and_add(&s->write_bytes, bytes);
				__sync_fetch_and_add(&s->write_count, 1);
			} else {
				__sync_fetch_and_add(&s->read_bytes, bytes);
				__sync_fetch_and_add(&s->read_count, 1);
			}
		}
	}
}

SEC("kretprobe/vfs_read")
int BPF_KRETPROBE(filetop_read, ssize_t ret)
{
	if (ret <= 0) return 0;
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	add_io(pid, (__u64)ret, 0);
	return 0;
}

SEC("kretprobe/vfs_write")
int BPF_KRETPROBE(filetop_write, ssize_t ret)
{
	if (ret <= 0) return 0;
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	add_io(pid, (__u64)ret, 1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
