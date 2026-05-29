package memory

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Oom oom_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Shmsnoop shmsnoop_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Drsnoop drsnoop_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Memleak memleak_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Swapin swapin_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
