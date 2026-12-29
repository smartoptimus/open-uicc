/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * VGCS/VBS security context of the USIM (3GPP TS 31.102 7.1.1.3, 7.1.2.2;
 * TS 43.020 annex F).
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

struct ss_apdu;

/* A8_V (TS 43.020 F.4.4.1): the 128-bit VSTK from the 128-bit V_Ki and the
 * 36-bit VSTK_RAND (left-aligned in 5 bytes, the last four bits zero).
 * 0, or a negative value when the key cannot be derived. */
typedef int (*ss_uicc_vgcs_a8v_fn)(const uint8_t v_ki[16], const uint8_t vstk_rand[5], uint8_t vstk[16]);

/* The A8_V of the operator; NULL restores the test algorithm of TS 34.108
 * 8.1.3 (the default, for test USIMs) */
void ss_uicc_vgcs_a8v_set(ss_uicc_vgcs_a8v_fn fn);

/* The test algorithm of TS 34.108 8.1.3.1: V_Ki XOR (EXPAND || EXPAND ||
 * EXPAND || 'FF'), EXPAND = '1111' || VSTK_RAND */
int ss_uicc_vgcs_a8v_test(const uint8_t v_ki[16], const uint8_t vstk_rand[5], uint8_t vstk[16]);

/* AUTHENTICATE in the VGCS/VBS security context (the USIM active, PIN1
 * verified): 0 with the response or apdu->sw set, -1 on an error */
int ss_uicc_vgcs_authenticate(struct ss_apdu *apdu);
