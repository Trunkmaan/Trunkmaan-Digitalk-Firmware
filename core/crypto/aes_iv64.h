// SPDX-License-Identifier: MIT
// Copyright (c) 2026 The RadioFoundry Authors
#ifndef RFOUNDRY_AES_IV64_H
#define RFOUNDRY_AES_IV64_H

#include <stdint.h>

// NXDN and P25 AES use the same 64-bit IV sequence. The reservation jump is
// shared for callers that allocate this many consecutive seed positions.
#define AES_IV64_RESERVATION_STEPS 1024u

uint64_t aes_iv64_next_seed(uint64_t seed);
// The seed before this one (64 shifts back): a P25 receiver that joins at an LDU2 gets the next superframe's MI
// there, and this gives the current one
uint64_t aes_iv64_prev_seed(uint64_t seed);
uint64_t aes_iv64_next_reservation(uint64_t seed);

#endif
