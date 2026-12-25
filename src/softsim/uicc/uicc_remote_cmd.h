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
			       struct ss_buf **sms_response, struct ss_context *main_ctx);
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
