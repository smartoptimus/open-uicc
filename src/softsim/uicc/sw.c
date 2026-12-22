/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#include "sw.h"

bool ss_sw_is_successful(uint16_t sw)
{
	switch (sw >> 8) {
	case 0x90:
		return sw == SS_SW_OK;
	case 0x91: /* normal ending, proactive command pending */
	case 0x61: /* response bytes available (T=0) */
	case 0x62: /* warning, data unchanged */
	case 0x63: /* warning, data changed */
		return true;
	default:
		return false;
	}
}
