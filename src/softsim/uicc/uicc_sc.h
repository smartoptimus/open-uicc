/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * APDU secure channels between the UICC and a terminal (ETSI TS 102 484
 * 7, 9.1, 10, 11; TS 102 221 8.9, 11.1.20 MANAGE SECURE CHANNEL, 11.1.21
 * TRANSACT DATA).
 */

#pragma once

#include <stddef.h>
#include <stdint.h>
#include "command.h"

struct ss_apdu;
struct ss_context;

/* MANAGE SECURE CHANNEL ('73') and TRANSACT DATA ('75') */
int ss_uicc_sc_cmd_manage(struct ss_apdu *apdu);
enum ss_command_case ss_uicc_sc_manage_case(const struct ss_apdu *apdu);
int ss_uicc_sc_cmd_transact(struct ss_apdu *apdu);
enum ss_command_case ss_uicc_sc_transact_case(const struct ss_apdu *apdu);

/* 0, or the status word that refuses an APDU outside a secure channel
 * that requires it (TS 102 484 5.3, 9.1): with a Platform to Platform
 * channel only MANAGE SECURE CHANNEL, TRANSACT DATA and GET RESPONSE on
 * the basic channel, with an application to application channel only these
 * on its logical channel */
uint16_t ss_uicc_sc_gate(struct ss_context *ctx, const struct ss_apdu *apdu);

/* The Connection SAs end: all of them (a reset), or those of a logical
 * channel that is closed */
void ss_uicc_sc_free(struct ss_context *ctx);
void ss_uicc_sc_channel_closed(struct ss_context *ctx, uint8_t channel);

/* Where the pre-shared key of a Master SA comes from */
#define SS_UICC_SC_KEY_GBA 0x01
#define SS_UICC_SC_KEY_PROPRIETARY 0x02

/* The SHA-256 of a Ks_Local_Ref: Terminal_ID || Terminal_appli_ID ||
 * UICC_ID || UICC_appli_ID (TS 102 484 5.1.4) */
void ss_uicc_sc_ref_digest(const uint8_t *terminal_id, size_t terminal_id_len, const uint8_t *terminal_appli,
			   size_t terminal_appli_len, const uint8_t *uicc_id, size_t uicc_id_len,
			   const uint8_t *uicc_appli, size_t uicc_appli_len, uint8_t out[32]);

/* An APDU in a secure channel (softsim.c): the command run as one that
 * came from the terminal, the response with its status word in out; its
 * length */
size_t ss_uicc_sc_inner(struct ss_context *ctx, const uint8_t *capdu, size_t len, uint8_t *out, size_t max);
