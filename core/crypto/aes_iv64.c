// SPDX-License-Identifier: MIT
// Copyright (c) 2026 The RadioFoundry Authors
#include "aes_iv64.h"

static uint64_t lfsr_step(uint64_t seed)
{
	uint64_t feedback = (seed >> 63) ^ (seed >> 61) ^ (seed >> 45) ^
			    (seed >> 37) ^ (seed >> 26) ^ (seed >> 14);
	return (seed << 1) | (feedback & 1u);
}

// One step undone: the bit a step brought in (bit 0) is the sum of the taps, so the bit it shifted out (the old bit
// 63) is that bit plus the other five taps, read from the register shifted back
static uint64_t lfsr_unstep(uint64_t seed)
{
	uint64_t old = seed >> 1;
	uint64_t out = (seed ^ (old >> 61) ^ (old >> 45) ^ (old >> 37) ^ (old >> 26) ^ (old >> 14)) & 1u;
	return old | (out << 63);
}

uint64_t aes_iv64_next_seed(uint64_t seed)
{
	for (unsigned bit = 0; bit < 64; bit++)
		seed = lfsr_step(seed);
	return seed;
}

uint64_t aes_iv64_prev_seed(uint64_t seed)
{
	for (unsigned bit = 0; bit < 64; bit++)
		seed = lfsr_unstep(seed);
	return seed;
}

uint64_t aes_iv64_next_reservation(uint64_t seed)
{
	// Reduce x^(64 * 1024) modulo the shared LFSR's characteristic polynomial.
	_Static_assert(AES_IV64_RESERVATION_STEPS == 1024, "update the LFSR jump when changing the reservation");
	uint64_t polynomial = UINT64_C(0xa2c911df17d89fe4);
	uint64_t result = 0;

	for (; polynomial; polynomial >>= 1) {
		if (polynomial & 1u)
			result ^= seed;
		seed = lfsr_step(seed);
	}
	return result;
}
