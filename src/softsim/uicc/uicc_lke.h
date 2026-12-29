/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * GBA-based Local Key Establishment of the USIM and the ISIM (3GPP TS
 * 31.102 7.1.2.6, TS 31.103 7.1.2.5, TS 33.110).
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

struct ss_lchan;

/* The value of the data object '73' of the command: Key Derivation or Key
 * Availability Check; the value of the response's '73' to out; a status
 * word */
uint16_t ss_uicc_lke_run(const struct ss_lchan *lchan, int app, const uint8_t *in, size_t in_len, uint8_t *out,
			 size_t *out_len);
