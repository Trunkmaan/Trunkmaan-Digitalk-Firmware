// SPDX-License-Identifier: MIT
// Copyright (c) 2026 The RadioFoundry Authors
// Copyright (c) 2026 Trunkmaan
// The 64-bit message indicator LFSR of P25 and NXDN voice encryption: characteristic polynomial
// 1 + x^15 + x^27 + x^38 + x^46 + x^62 + x^64 (TIA-102.AAAD-B 3, NXDN TS 1-D 5.3.3.2). The register shifts toward
// its most significant bit, which is the first bit sent; the feedback, the sum of the stages at x^15, x^27, x^38,
// x^46, x^62 and x^64, enters at the least significant bit. The next message indicator is the register after 64
// shifts. Header only: both modes' encryption use it, under their own switches.
#ifndef RFOUNDRY_MI_LFSR_H
#define RFOUNDRY_MI_LFSR_H

#include <stdint.h>

// The register bits that hold x^64, x^62, x^46, x^38, x^27 and x^15
#define MI_LFSR_TAPS	((1ull << 63) | (1ull << 61) | (1ull << 45) | (1ull << 37) | (1ull << 26) | (1ull << 14))

static inline uint64_t mi_lfsr_parity(uint64_t v)
{
	v ^= v >> 32;
	v ^= v >> 16;
	v ^= v >> 8;
	v ^= v >> 4;
	v ^= v >> 2;
	v ^= v >> 1;
	return v & 1u;
}

// The message indicator after mi: 64 shifts
static inline uint64_t mi_lfsr_next(uint64_t mi)
{
	for (int i = 0; i < 64; i++)
		mi = (mi << 1) | mi_lfsr_parity(mi & MI_LFSR_TAPS);
	return mi;
}

// The message indicator before mi, 64 shifts back. Each shift is undone from the bit it brought in: that bit is
// the sum of the taps, so the bit shifted out is the new bit plus the other taps
static inline uint64_t mi_lfsr_prev(uint64_t mi)
{
	for (int i = 0; i < 64; i++) {
		uint64_t old = mi >> 1;
		uint64_t out = (mi & 1u) ^ mi_lfsr_parity(old & (MI_LFSR_TAPS & ~(1ull << 63)));

		mi = old | (out << 63);
	}
	return mi;
}

#endif
