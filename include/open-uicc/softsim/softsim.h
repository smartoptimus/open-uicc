/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The card: create a context, reset it, get the ATR and exchange APDUs.
 * Details and the port interface: docs/integration.md.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <open-uicc/softsim/config.h>

struct ss_context;

/* A new card; NULL when the heap is exhausted. ss_reset() before use. */
struct ss_context *ss_new_ctx(void);
void ss_free_ctx(struct ss_context *ctx);

/* Cold or warm reset: channels closed, security status cleared, the MF
 * selected; a state stored by SUSPEND UICC is kept for RESUME */
void ss_reset(struct ss_context *ctx);

/* Let the proactive tasks run (SMS queue, REFRESH); call every few
 * seconds */
void ss_poll(struct ss_context *ctx);

/* The ATR into atr_buf (at least 33 bytes); its length */
size_t ss_atr(struct ss_context *ctx, uint8_t *atr_buf, size_t atr_buf_len);

/* A command TPDU of T=0 (header with P3, then data). response_buf takes
 * at least 258 bytes. *request_len: on entry the length of the request, on
 * return the bytes the command took. Returns the response length (data
 * and SW; case 4 commands answer '61xx'), 0 if response_buf is too
 * small. */
size_t ss_transact(struct ss_context *ctx, uint8_t *response_buf, size_t response_buf_len, uint8_t *request_buf,
		   size_t *request_len);

/* A complete command APDU (any case, short or extended length fields):
 * the response comes back with its data, fetched and repeated as T=0
 * would need. Same buffers as ss_transact(). */
size_t ss_application_apdu_transact(struct ss_context *ctx, uint8_t *response_buf, size_t response_buf_len,
				    uint8_t *request_buf, size_t *request_len);

/* Whether a state stored by SUSPEND UICC waits for RESUME */
uint8_t ss_is_suspended(struct ss_context *ctx);
