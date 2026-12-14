// SPDX-License-Identifier: MIT
// Copyright (c) 2026 The RadioFoundry Authors
/*
 * NXDN AES-256 voice encryption (NXDN TS 1-D 5.3.3 and 5.4.4.2, docs/spec/nxdn.md 10), the keystream layer.
 *
 * An encryption session is two superframes (8 frames, 32 VCH positions). Its IV comes from a 64-bit seed sent in a
 * VCALL_IV message: the 64-stage LFSR of 1 + X^15 + X^27 + X^38 + X^46 + X^62 + X^64 is loaded with the seed and
 * shifted 64 times; the seed followed by the 64 bits shifted out is the 128-bit IV, and the register after the shifts
 * is the seed of the next session. AES-256 in OFB mode from that IV gives the session's keystream, whose bits are
 * XORed onto the 49 vocoder bits of each VCH in order. At 9600 bit/s the FACCH1 positions keep their share of the
 * keystream unused, so every position has the same bits at both rates.
 *
 * No RTOS calls, no allocation.
 */
#ifndef RFOUNDRY_NXDN_AES_H
#define RFOUNDRY_NXDN_AES_H

#include <stdbool.h>
#include <stdint.h>
#include "crypto/aes256.h"

#define NXDN_AES_KEY_BYTES	AES256_KEY_BYTES
#define NXDN_AES_SESSION_VCH	32u	// 2 superframes x 4 frames x 4 VCH positions
#define NXDN_AES_VCH_BITS	49u
// The keystream bits a session uses, after the OFB block it skips (TS 1-D 7.2: the first output block is not applied)
#define NXDN_AES_SKIP_BITS	128u
#define NXDN_AES_SESSION_BLOCKS	((NXDN_AES_SKIP_BITS + NXDN_AES_SESSION_VCH * NXDN_AES_VCH_BITS + 127u) / 128u)

// The next session's seed: the LFSR loaded with seed after 64 shifts (TS 1-D 5.3.3.2)
uint64_t nxdn_aes_seed_next(uint64_t seed);
// The 128-bit IV of the session with this seed: the seed, then nxdn_aes_seed_next(seed), most significant bit first
void nxdn_aes_iv(uint64_t seed, uint8_t iv[AES_BLOCK_BYTES]);

// One session's keystream, made once when its seed is known
typedef struct {
	uint8_t ks[NXDN_AES_SESSION_BLOCKS * AES_BLOCK_BYTES];
	uint64_t seed;
	bool ready;
} nxdn_aes_session_t;

void nxdn_aes_session(nxdn_aes_session_t *s, const aes256_ctx_t *aes, uint64_t seed);
void nxdn_aes_session_clear(nxdn_aes_session_t *s);

// XOR the session's keystream onto the 49 vocoder bits (unpacked, vocoder order) of VCH vch of frame frame in
// superframe sf of the session (sf 0..1, frame 0..3 counting FACCH1 frames, vch 0..3). Encrypts and decrypts.
// False, bits untouched: no session or a position out of range
bool nxdn_aes_ehr(const nxdn_aes_session_t *s, uint8_t sf, uint8_t frame, uint8_t vch, uint8_t bits[49]);
// The same around the frame's FEC (9 bytes as on air, descrambled). False: an uncorrectable frame, no session or a
// position out of range
bool nxdn_aes_vch(const nxdn_aes_session_t *s, uint8_t sf, uint8_t frame, uint8_t vch, uint8_t ehr[9]);

#endif
