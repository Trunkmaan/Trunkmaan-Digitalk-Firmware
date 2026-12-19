// SPDX-License-Identifier: MIT
// Copyright (c) 2026 The RadioFoundry Authors
// Copyright (c) 2026 Trunkmaan
// The AES calls' blocks of NXDN and P25 (radio_air_aes.h)
#include "radio/radio_air_aes.h"

#if CONFIG_NXDN_AES || CONFIG_P25_AES
#include <stddef.h>
#include <string.h>
#include "board.h"
#include "settings/settings.h"

static struct {
	uint32_t epoch;		// 0: none saved yet, PTT refused
	uint32_t pending;	// an epoch the settings store is saving
	uint32_t calls;
	uint32_t now_ms;	// the last poll's time: just before the call
} iv;

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

bool radio_air_aes_ready(void)
{
	return iv.epoch != 0 && iv.calls != UINT32_MAX;
}

bool radio_air_aes_nonce(uint8_t block[16], uint32_t unit_id)
{
	hal_chip_t chip;

	if (!radio_air_aes_ready())
		return false;
	memset(&chip, 0, sizeof(chip));
	if (board.system == NULL || board.system->chip == NULL || !board.system->chip(&chip))
		memset(chip.uid, 0, sizeof(chip.uid));
	// With the chip's UID and the unit ID radios on one key give different blocks; with the time even a factory reset
	// (the epochs start again) is unlikely to give one twice
	put32(block, iv.epoch);
	put32(block + 4, iv.calls++);
	put32(block + 8, chip.uid[0] ^ chip.uid[1] ^ chip.uid[2]);
	put32(block + 12, unit_id << 16 | (iv.now_ms & 0xFFFFu));
	return true;
}

void radio_air_aes_poll(uint32_t now_ms, bool wanted)
{
	uint32_t stored = SETTINGS_FIELD(air_aes_epoch);

	iv.now_ms = now_ms;
	if (radio_air_aes_ready()) {
		// A restore put an older epoch back: ours again, so the next power-up's is past it
		if (iv.pending == 0 && stored < iv.epoch) {
			settings_begin()->air_aes_epoch = iv.epoch;
			settings_end(now_ms);
		}
		return;
	}

	if (iv.pending != 0) {
		if (stored != iv.pending) {
			iv.pending = 0;		// overwritten by a restore: ask again
		} else if (settings_u32_is_saved(offsetof(settings_t, air_aes_epoch), stored)) {
			iv.epoch = stored;
			iv.calls = 0;
			iv.pending = 0;
		}
		return;
	}
	// Only a radio that may send AES spends a settings write on it
	if (!wanted)
		return;
	settings_t *st = settings_begin();
	uint32_t next = (iv.epoch > stored ? iv.epoch : stored) + 1u;
	iv.pending = st->air_aes_epoch = next ? next : 1u;
	settings_end(now_ms);
}
#endif
