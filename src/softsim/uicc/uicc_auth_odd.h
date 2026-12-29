/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * AUTHENTICATE with the ODD instruction code (ETSI TS 102 221 11.1.16, 3GPP
 * TS 31.102 7.1.2, TS 31.103 7.1.2).
 */

#pragma once

#include <stddef.h>
#include <stdint.h>
#include "command.h"

struct ss_apdu;
struct ss_lchan;

int ss_uicc_auth_cmd_authenticate_odd(struct ss_apdu *apdu);
enum ss_command_case ss_uicc_auth_odd_case(const struct ss_apdu *apdu);
/* The transfer of the channel ends (application selected, channel closed) */
void ss_uicc_auth_odd_free(struct ss_lchan *lchan);

/* uicc_auth.c: the tag of the data object of a context of the ODD code in
 * the application ('73' or '53'), 0 with *sw when the context is not
 * supported or not available */
uint8_t ss_uicc_auth_odd_context(const struct ss_lchan *lchan, int app, uint8_t context, uint16_t *sw);

/* Run the command of a context on the value of its data object: the value
 * of the response's data object to out (*out_len bytes at most, then its
 * length); a status word */
uint16_t ss_uicc_auth_odd_run(const struct ss_lchan *lchan, int app, uint8_t context, const uint8_t *in, size_t in_len,
			      uint8_t *out, size_t *out_len);
