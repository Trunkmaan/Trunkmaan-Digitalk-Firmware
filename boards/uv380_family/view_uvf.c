// SPDX-License-Identifier: MIT
// Copyright (c) 2026 The RadioFoundry Authors
// The UV380 family's debug link view keys (the `board` section, docs/spec/debuglink.md 3.7; key list in
// docs/spec/hardware-dm1701.md, Debug link keys): the AT1846S bus's failures and the per-burst RF switch's skips, which
// the diagnostics screen shows and a test over USB could not read
#include "config.h"
#if CONFIG_DEBUGLINK	// the whole file
#include "uvf.h"
#if CONFIG_DMR
#include "dmr_uvf.h"
#endif
#include "debuglink/dl_fmt.h"

bool uvf_view_line(uint8_t i, char *buf, uint8_t len)
{
	uvf_radio_diag_t d;

	switch (i) {
	case 0:
		uvf_radio_diag(&d);
		dl_fmt(buf, len, "i2c_errors=%u", (unsigned)d.bus_errors);
		return true;
	case 1:
		uvf_radio_diag(&d);
		dl_fmt(buf, len, "i2c_clears=%u", (unsigned)d.bus_clears);
		return true;
	case 2:
		dl_fmt(buf, len, "i2c_isr_busy=%u", (unsigned)uvf_i2c_isr_busy());
		return true;
#if CONFIG_DMR
	case 3:
	case 4:
	case 5: {
		uint32_t skipped = 0, unarmed = 0, retries = 0;

		uvf_rf_dmr_counters(&skipped, &unarmed, &retries);
		if (i == 3) {
			dl_fmt(buf, len, "rf_skipped=%u", (unsigned)skipped);	// an interrupt's RF switch found I2C3 busy
		} else if (i == 4) {
			dl_fmt(buf, len, "rf_unarmed=%u", (unsigned)unarmed);
		} else {
			dl_fmt(buf, len, "rf_rx_retries=%u", (unsigned)retries);
		}
		return true;
	}
#endif
	default:
		return false;
	}
}

#endif
