package disk

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Bio bio_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Biosnoop biosnoop_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Mdflush mdflush_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Ext4dist ext4dist_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Xfsdist xfsdist_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Bitesize bitesize_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Biotop biotop_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Writeback writeback_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Biopattern biopattern_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
