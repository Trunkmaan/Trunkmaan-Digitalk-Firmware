// SPDX-License-Identifier: MIT
// Copyright (c) 2026 The RadioFoundry Authors
// Copyright (c) 2026 Trunkmaan
// The blocks NXDN AES and P25 AES calls take their first IV or MI from (docs/spec/nxdn.md 5.1, docs/spec/p25-aes.md
// 4): this power-up's epoch, saved before the first AES call, a count of the calls in it, the chip's UID, the unit
// ID and the time. Encrypted with the call's key, a block gives an IV nobody without the key can tell in advance, and
// no two calls give the same block. Shared by both modes, so a radio that sends both keeps one count
#ifndef RFOUNDRY_RADIO_AIR_AES_H
#define RFOUNDRY_RADIO_AIR_AES_H

#include "config.h"

#if CONFIG_NXDN_AES || CONFIG_P25_AES
#include <stdbool.h>
#include <stdint.h>

// The next block (from the radio task, at an AES call's start); false while the epoch is not saved yet
bool radio_air_aes_nonce(uint8_t block[16], uint32_t unit_id);
// Whether a block is there to give: false until this power-up's epoch is saved (AES PTT refused meanwhile)
bool radio_air_aes_ready(void);
// Between calls, radio task: once a channel that sends AES is up (wanted), saves this power-up's epoch
void radio_air_aes_poll(uint32_t now_ms, bool wanted);
#endif

#endif
