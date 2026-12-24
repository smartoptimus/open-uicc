/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The GSM interface (class 'A0', TS 51.011 9) for the R-UIM of 3GPP2
 * C.S0023-D, see uicc_2g.c.
 */

#pragma once

#include <stdint.h>

struct ss_apdu;
struct ss_command;

/* The command of an APDU of class 'A0'; NULL with apdu->sw set */
const struct ss_command *ss_uicc_2g_match(struct ss_apdu *apdu);

/* The status word of a command of class 'A0' as the GSM interface answers
 * it ('9FXX' for response data, C.S0023 2.6.4) */
uint16_t ss_uicc_2g_sw(const struct ss_apdu *apdu, uint16_t sw);
