//go:build ignore

// sslsniff: capture SSL_write data before encryption using uprobes on libssl.
// Traces SSL_write and SSL_read in OpenSSL to show plaintext traffic.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

#define MAX_BUF 128

struct ssl_event {
	__u32 pid;
	__u32 uid;
	__u32 len;
	__u8  rw;    // 0=read, 1=write
	__u8  comm[16];
	__u8  data[MAX_BUF];
	__u8  _pad[3];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 23);
} rb SEC(".maps");

// Entry map: pid_tgid → buf pointer (to read at return)
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u64);
} buf_args SEC(".maps");

const struct ssl_event *unused_ssl_event __attribute__((unused));

// Capture buffer pointer at SSL_write entry
SEC("uprobe//usr/lib/x86_64-linux-gnu/libssl.so.3:SSL_write")
int BPF_UPROBE(ssl_write_entry, void *ssl, const void *buf, int num)
{
	__u64 tid = bpf_get_current_pid_tgid();
	__u64 bufp = (__u64)buf;
	bpf_map_update_elem(&buf_args, &tid, &bufp, BPF_ANY);
	return 0;
}

// At SSL_write return, emit the plaintext data
SEC("uretprobe//usr/lib/x86_64-linux-gnu/libssl.so.3:SSL_write")
int BPF_URETPROBE(ssl_write_exit, int ret)
{
	if (ret <= 0) return 0;
	__u64 tid = bpf_get_current_pid_tgid();
	__u64 *bufp = bpf_map_lookup_elem(&buf_args, &tid);
	if (!bufp) return 0;

	struct ssl_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) { bpf_map_delete_elem(&buf_args, &tid); return 0; }
	__builtin_memset(e, 0, sizeof(*e));

	e->pid = tid >> 32;
	e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->rw  = 1;
	e->len = (__u32)ret;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	__u32 n = ret < MAX_BUF ? (__u32)ret : MAX_BUF;
	bpf_probe_read_user(e->data, n, (void *)*bufp);

	bpf_map_delete_elem(&buf_args, &tid);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// Capture at SSL_read return (ret = bytes read, ctx arg[1] = output buffer)
SEC("uprobe//usr/lib/x86_64-linux-gnu/libssl.so.3:SSL_read")
int BPF_UPROBE(ssl_read_entry, void *ssl, void *buf, int num)
{
	__u64 tid = bpf_get_current_pid_tgid();
	__u64 bufp = (__u64)buf;
	bpf_map_update_elem(&buf_args, &tid, &bufp, BPF_ANY);
	return 0;
}

SEC("uretprobe//usr/lib/x86_64-linux-gnu/libssl.so.3:SSL_read")
int BPF_URETPROBE(ssl_read_exit, int ret)
{
	if (ret <= 0) return 0;
	__u64 tid = bpf_get_current_pid_tgid();
	__u64 *bufp = bpf_map_lookup_elem(&buf_args, &tid);
	if (!bufp) return 0;

	struct ssl_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) { bpf_map_delete_elem(&buf_args, &tid); return 0; }
	__builtin_memset(e, 0, sizeof(*e));

	e->pid = tid >> 32;
	e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->rw  = 0;
	e->len = (__u32)ret;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	__u32 n = ret < MAX_BUF ? (__u32)ret : MAX_BUF;
	bpf_probe_read_user(e->data, n, (void *)*bufp);

	bpf_map_delete_elem(&buf_args, &tid);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
