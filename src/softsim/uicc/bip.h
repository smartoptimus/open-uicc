/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The card's own use of the Bearer Independent Protocol (ETSI TS 102 223
 * 6.4.27 to 6.4.31) for remote management, two channels at a time (one for
 * the remote commands, one for SCP81): the PUSH command of TS 102 226
 * 9 opens a channel, a CAT_TP link (TS 102 127) on it or a TCP connection,
 * or sends an identification packet; command packets that come on the link
 * or the connection (TS 102 225 6, 7) are run as those of an SM and their
 * response packets go back the same way.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct ss_context;

/* the owner of a channel of the card itself, in ss_cat_re.channel_owner[] */
#define SS_BIP_CHANNEL_OWNER 0xFF

/* PUSH P2 (TS 102 226 9.2) */
#define SS_BIP_PUSH_OPEN 0x01
#define SS_BIP_PUSH_CATTP 0x02
#define SS_BIP_PUSH_TCP 0x03
#define SS_BIP_PUSH_ID 0x04

/* A PUSH command with its data, sent to the application of TAR tar: 0 when
 * it goes on, its result then by
 * ss_uicc_remote_cmd_push_done(); else the status word to answer now with
 * the additional response data in rsp (*rsp_len bytes, at most 2) */
uint16_t ss_bip_push(struct ss_context *ctx, const uint8_t *tar, uint8_t p2, const uint8_t *data, size_t len,
		     uint8_t *rsp, size_t *rsp_len);
/* The PUSH waited for is not wanted any more */
void ss_bip_cancel(struct ss_context *ctx);
/* EVENT DOWNLOAD Data available or Channel status (TS 102 223 7.5.10,
 * 7.5.11) for a channel of the card; true when it was one */
bool ss_bip_channel_event(struct ss_context *ctx, int event, const uint8_t *env, size_t len);
/* TIMER EXPIRATION (TS 102 223 7.4) of the card's timer; true when it was */
bool ss_bip_timer(struct ss_context *ctx, uint8_t timer);
/* The TCP connection of an SCP81 administration session (scp81.c): OPEN
 * CHANNEL of the connection parameters (0 or a status word), after the
 * card's timer with the value delay (3 bytes of TS 102 223 8.38) unless
 * it is NULL or zero; data to send (false when the queue has no room),
 * the end; the session hears of the channel by ss_scp81_opened(),
 * ss_scp81_data(), ss_scp81_closed() */
uint16_t ss_bip_agent_open(struct ss_context *ctx, const uint8_t *tlvs, size_t len, const uint8_t *delay);
bool ss_bip_agent_send(struct ss_context *ctx, const uint8_t *data, size_t len);
void ss_bip_agent_close(struct ss_context *ctx);
/* The timers of the card's sessions, bit t - 1 for timer t */
uint8_t ss_bip_timers(const struct ss_context *ctx);
/* The next proactive command of the card's BIP session, if there is room */
void ss_bip_poll(struct ss_context *ctx);
/* Drop the session (card reset); the terminal closes its channels itself */
void ss_bip_free(struct ss_context *ctx);
