/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Command packets of ETSI TS 102 225 / 3GPP TS 31.115 with remote APDUs of
 * ETSI TS 102 226 (compact format).
 */

#pragma once

#include "ota_keyset.h"

#include <stddef.h>
#include <stdint.h>
#include <open-uicc/softsim/utils.h>

struct ss_context;
struct ss_sms_addr;

/* Verify and run a command packet: the user data (without its header) of
 * an SM whose header has the command packet identifier. The packet is
 * deciphered in place.
 * response, *response_len: on entry the room for the response packet that
 * goes back with the envelope's response, on return its length (0: none).
 * *sms_response: set to a response packet that has to be sent by
 * SMS-SUBMIT (user data header length, header, data), else left alone.
 * main_ctx: the context of the card, whose REFRESH file list learns the
 * files the commands changed, which issues the proactive commands of
 * actions, and which keeps the context of a script chain.
 * Returns 0 or the status word for the envelope. */
/* The key version of the keys of the command packet that carries the
 * remote commands being run, 0 if none */
uint8_t ss_ota_packet_kvn(void);

int ss_uicc_remote_cmd_receive(size_t cmd_packet_len, uint8_t *cmd_packet, size_t *response_len, uint8_t *response,
			       struct ss_buf **sms_response, struct ss_context *main_ctx,
			       const struct ss_sms_addr *originator);
/* A command packet in the UM of a USSD string (TS 31.115 6.1: the CPI
 * '03' first, deciphered in place): the answer (PFI and response packet,
 * TS 31.115 6.3) in response as for ss_uicc_remote_cmd_receive(); a
 * response packet longer than 159 bytes goes to *ussd_response for SEND
 * USSD (6.4), the answer is then the notice with RSC '0C' */
int ss_uicc_remote_cmd_receive_ussd(size_t um_len, uint8_t *um, size_t *response_len, uint8_t *response,
				    struct ss_buf **ussd_response, struct ss_context *main_ctx);
/* A command packet of a Cell Broadcast message (TS 31.115 5.2): no
 * response packet (5.3) */
void ss_uicc_remote_cmd_receive_cb(size_t cmd_packet_len, uint8_t *cmd_packet, struct ss_context *main_ctx);
/* A command packet of a short message stored by UPDATE RECORD of EF.SMS
 * (TS 31.130 6.2): for toolkit applications only, no response packet */
void ss_uicc_remote_cmd_receive_upd(size_t cmd_packet_len, uint8_t *cmd_packet, struct ss_context *main_ctx);

/* A command packet on the card's own CAT_TP link or TCP connection (TS 102
 * 225 6, 7: CPI '01' and CPL as a BER length): the response packet (RPI
 * '02') in rsp, its length, 0 for none. tar: the application the link's
 * CAT_TP port addresses (only packets for its TAR), NULL for addressing
 * by TAR */
size_t ss_uicc_remote_cmd_receive_bip(struct ss_context *main_ctx, const uint8_t *pkt, size_t len, uint8_t *rsp,
				      size_t rsp_max, const uint8_t *tar);
/* The remote APDU string of an SCP81 administration session (expanded
 * format, GP Amendment B 4.2) under the PSK TLS key set kvn: on the ISD
 * (sd_ctx NULL), or in the command session of another security domain,
 * sd_ctx from ss_uicc_remote_cmd_sd_ctx() (3.6); the response string to
 * out, its length or 0 */
size_t ss_uicc_remote_cmd_run_http(struct ss_context *main_ctx, uint8_t kvn, struct ss_context *sd_ctx,
				   const uint8_t *script, size_t script_len, uint8_t *out, size_t out_size);
/* The context of a command session of the security domain aid (GP
 * Amendment B 3.3.3.2, 3.6; TS 102 226 10.2), the security domain selected
 * in it, which ss_gp_scp81_target() says how to treat, the security domain
 * of registry record unwrap_rec (-1 the ISD) having unwrapped the session
 * or packet: trusted (that one itself, rule 1a), or its commands verified
 * by its associated security domain's secure channel (1b) or its own (2);
 * sms for a secured SMS (as ss_gp_scp81_target()). NULL if it cannot take
 * them or is not selectable. ss_free_ctx() ends it. */
struct ss_context *ss_uicc_remote_cmd_sd_ctx(struct ss_context *main_ctx, int unwrap_rec, const uint8_t *aid,
					     size_t aid_len, bool sms);
/* The result of the PUSH a script waits for (TS 102 226 9.2): its status
 * word and additional response data. The script goes on; at its end the
 * response packet goes by SMS-SUBMIT to the originator of the SM. */
void ss_uicc_remote_cmd_push_done(struct ss_context *main_ctx, uint16_t sw, const uint8_t *data, size_t len);
/* Drop a script that waits for a PUSH (card reset) */
void ss_uicc_remote_cmd_push_free(struct ss_context *main_ctx);
