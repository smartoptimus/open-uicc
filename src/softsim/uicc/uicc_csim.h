/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The CSIM application (3GPP2 C.S0065), uicc_csim.c.
 */

#pragma once

#include <stdbool.h>

struct ss_apdu;
struct ss_command;
struct ss_context;
struct ss_lchan;

/* State of the CSIM of a card (SSD update, saved CAVE registers) */
struct ss_csim;

/* Whether the CSIM is the application of the channel */
bool ss_csim_active(const struct ss_lchan *lchan);

/* A command of the CSIM when it is the application of the channel, else
 * NULL (the commands of the file system apply) */
const struct ss_command *ss_csim_command_match(const struct ss_apdu *apdu);

/* UPDATE BINARY of EF.NAMLOCK of the CSIM by the ME: the bits it may
 * change, the start of an OTASP session (C.S0065 5.2.21); 0 or a status
 * word when done, -1 for any other EF */
int ss_csim_namlock_update(struct ss_apdu *apdu);

/* Forget the temporary state (card reset) */
void ss_csim_free(struct ss_context *ctx);
