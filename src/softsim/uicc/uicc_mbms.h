/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * MBMS security context of the USIM (3GPP TS 31.102 7.1.1.6 to 7.1.1.10,
 * 7.1.2.5; TS 33.246).
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

struct ss_lchan;

/* The value of the data object '53' of the command: the mode and its
 * data; the value of the response's '53' to out; a status word */
uint16_t ss_uicc_mbms_run(const struct ss_lchan *lchan, const uint8_t *in, size_t in_len, uint8_t *out,
			  size_t *out_len);
