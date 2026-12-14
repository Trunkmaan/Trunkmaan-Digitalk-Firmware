// SPDX-License-Identifier: MIT
// Copyright (c) 2026 The RadioFoundry Authors
// NXDN AES-256 voice encryption, written from NXDN TS 1-D v1.3 (5.3.3, 5.4.4.2) and checked against its test vectors
#include "config.h"
#if CONFIG_NXDN_AES
#include <string.h>
#include "nxdn/nxdn_aes.h"
#include "dmr/ambe/ambeFec.h"

// The LFSR's feedback taps: the register bits that hold X^64, X^62, X^46, X^38, X^27 and X^15 (TS 1-D figure 5.3-5).
// The register shifts toward b63, which is the output; the feedback enters at b0
#define TAPS	((1ull << 63) | (1ull << 61) | (1ull << 45) | (1ull << 37) | (1ull << 26) | (1ull << 14))

static uint64_t lfsr64(uint64_t r, uint64_t *out)
{
	uint64_t o = 0;

	for (int i = 0; i < 64; i++) {
		uint64_t t = r & TAPS;

		t ^= t >> 32;
		t ^= t >> 16;
		t ^= t >> 8;
		t ^= t >> 4;
		t ^= t >> 2;
		t ^= t >> 1;
		o = (o << 1) | (r >> 63);
		r = (r << 1) | (t & 1u);
	}
	if (out)
		*out = o;
	return r;
}

uint64_t nxdn_aes_seed_next(uint64_t seed)
{
	return lfsr64(seed, NULL);
}

static void put64(uint8_t *p, uint64_t v)
{
	for (int i = 7; i >= 0; i--) {
		p[i] = (uint8_t)v;
		v >>= 8;
	}
}

void nxdn_aes_iv(uint64_t seed, uint8_t iv[AES_BLOCK_BYTES])
{
	put64(iv, seed);
	put64(iv + 8, nxdn_aes_seed_next(seed));
}

void nxdn_aes_session(nxdn_aes_session_t *s, const aes256_ctx_t *aes, uint64_t seed)
{
	uint8_t block[AES_BLOCK_BYTES];

	nxdn_aes_iv(seed, block);
	for (unsigned i = 0; i < NXDN_AES_SESSION_BLOCKS; i++) {
		aes256Encrypt(aes, block, block);	// OFB: each block is the encryption of the one before
		memcpy(&s->ks[i * AES_BLOCK_BYTES], block, AES_BLOCK_BYTES);
	}
	memset(block, 0, sizeof block);
	s->seed = seed;
	s->ready = true;
}

void nxdn_aes_session_clear(nxdn_aes_session_t *s)
{
	volatile uint8_t *p = (volatile uint8_t *)s;

	for (unsigned i = 0; i < sizeof(*s); i++)
		p[i] = 0;
}

bool nxdn_aes_ehr(const nxdn_aes_session_t *s, uint8_t sf, uint8_t frame, uint8_t vch, uint8_t bits[49])
{
	if (!s || !s->ready || !bits || sf > 1 || frame > 3 || vch > 3)
		return false;
	unsigned pos = NXDN_AES_SKIP_BITS + (unsigned)(sf * 16u + frame * 4u + vch) * NXDN_AES_VCH_BITS;
	for (unsigned i = 0; i < NXDN_AES_VCH_BITS; i++, pos++)
		bits[i] ^= (uint8_t)((s->ks[pos / 8] >> (7 - pos % 8)) & 1u);
	return true;
}

bool nxdn_aes_vch(const nxdn_aes_session_t *s, uint8_t sf, uint8_t frame, uint8_t vch, uint8_t ehr[9])
{
	uint8_t bits[AMBE_PARAM_BITS];
	ambe_fec_result_t result;

	if (!ehr || !s || !s->ready || sf > 1 || frame > 3 || vch > 3)
		return false;
	ambeFecDecode(ehr, bits, &result);
	if (result.c0_failed || !nxdn_aes_ehr(s, sf, frame, vch, bits))
		return false;
	ambeFecEncode(bits, ehr);
	memset(bits, 0, sizeof bits);
	return true;
}
#endif
