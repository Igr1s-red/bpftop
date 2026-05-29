package cpu

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Runqlat runqlat_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Hardirqs hardirqs_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Cpudist cpudist_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Softirqs softirqs_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Runqlen runqlen_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Offcpu offcpu_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Profile profile_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang Cpufreq cpufreq_bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -I../../headers
