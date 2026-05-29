#pragma once

#define AF_INET  2
#define AF_INET6 10

// Power-of-2 floor log2. Returns 0 for v==0.
static __always_inline __u32 log2_of(__u64 v)
{
	__u32 r = 0;
	if (v >= (1ULL << 32)) { v >>= 32; r += 32; }
	if (v >= (1ULL << 16)) { v >>= 16; r += 16; }
	if (v >= (1ULL <<  8)) { v >>= 8;  r += 8; }
	if (v >= (1ULL <<  4)) { v >>= 4;  r += 4; }
	if (v >= (1ULL <<  2)) { v >>= 2;  r += 2; }
	if (v >= (1ULL <<  1)) { v >>= 1;  r += 1; }
	return r;
}

#define HIST_SLOTS 26

// Update a BPF_MAP_TYPE_ARRAY power-of-2 histogram keyed 0..HIST_SLOTS-1.
// val should be in microseconds.
#define hist_increment(map, val_us)                                \
	do {                                                           \
		__u32 _slot = log2_of((val_us) + 1);                      \
		if (_slot >= HIST_SLOTS) _slot = HIST_SLOTS - 1;          \
		__u64 *_p = bpf_map_lookup_elem((map), &_slot);            \
		if (_p) __sync_fetch_and_add(_p, 1);                       \
	} while (0)
