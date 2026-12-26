/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SCP81: remote application management over HTTP with PSK TLS by the
 * Issuer Security Domain (GlobalPlatform Card Specification Amendment B,
 * ETSI TS 102 226 8.3, TS 102 225 8). An administration session is
 * triggered by the administration session triggering parameters (tag '81')
 * of a secured packet to the ISD's TAR (Amendment B 3.7, TS 102 226 5.3);
 * the card opens a TCP connection on its BIP channel (connection
 * parameters), runs TLS with the PSK of the security parameters, sends
 * HTTP POST requests and runs the remote APDU strings of the responses
 * (expanded format), whose response strings go with the next request.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct ss_context;

/* The administration session triggering parameters (the value of tag
 * '81'): 0 when the session starts or waits for the current one, else a
 * status word */
uint16_t ss_scp81_trigger(struct ss_context *ctx, const uint8_t *params, size_t len);
/* From the BIP channel of the session: opened (or not), data, closed */
void ss_scp81_opened(struct ss_context *ctx, bool ok);
void ss_scp81_data(struct ss_context *ctx, const uint8_t *data, size_t len);
void ss_scp81_closed(struct ss_context *ctx);
/* Drop the session (card reset) */
void ss_scp81_free(struct ss_context *ctx);
