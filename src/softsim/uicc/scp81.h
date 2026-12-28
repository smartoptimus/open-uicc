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

/* The application that asked for a session (GP Amendment B 4): its AID,
 * how it hears of the outcome (SS_SCP81_REPORT_*) */
#define SS_SCP81_REPORT_NONE 0
/* HTTPAdministration: HTTPReportListener */
#define SS_SCP81_REPORT_HTTP 1
/* AdministrationSession: AdminSessionListener */
#define SS_SCP81_REPORT_ADMIN 2
struct ss_scp81_req {
	uint8_t aid[16];
	uint8_t aid_len;
	uint8_t kind;
};

/* The administration session triggering parameters (the value of tag
 * '81') of the security domain of registry record sd_rec (-1 the ISD),
 * req the application that asked for it or NULL: 0 when the session
 * starts or waits for the current one, else a status word */
uint16_t ss_scp81_trigger(struct ss_context *ctx, int sd_rec, const uint8_t *params, size_t len,
			  const struct ss_scp81_req *req);
/* A session that an application asks for (GP Card API HTTPAdministration,
 * AdministrationSession): handled by its security domain (by itself for a
 * security domain), the parameters with or without their tag '81';
 * reported to it by its listener of kind. 0, SS_SW_ERR_DATA for wrong
 * parameters, else another status word. */
uint16_t ss_scp81_request(const uint8_t *aid, size_t aid_len, uint8_t kind, const uint8_t *params, size_t len);
/* From the BIP channel of the session: opened (or not), data, closed */
void ss_scp81_opened(struct ss_context *ctx, bool ok);
void ss_scp81_data(struct ss_context *ctx, const uint8_t *data, size_t len);
void ss_scp81_closed(struct ss_context *ctx);
/* Drop the session (card reset) */
void ss_scp81_free(struct ss_context *ctx);
