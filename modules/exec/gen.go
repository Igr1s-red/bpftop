package exec

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Exec exec_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Exit exit_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Syscount syscount_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Killsnoop killsnoop_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Pidpersec pidpersec_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Sigsnoop sigsnoop_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
