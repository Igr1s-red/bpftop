package files

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Opensnoop opensnoop_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Filelife filelife_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Statsnoop statsnoop_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Syncsnoop syncsnoop_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Cachestat cachestat_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Vfsstat vfsstat_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Mountsnoop mountsnoop_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Fileslower fileslower_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Filetop filetop_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Dcstat dcstat_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
