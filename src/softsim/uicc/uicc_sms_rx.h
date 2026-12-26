/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Reception of SMS-PP data download (3GPP TS 31.111 7.1.1): SMS-DELIVER
 * TPDUs that carry a command packet of ETSI TS 102 225 / 3GPP TS 31.115,
 * single or concatenated (TS 23.040 9.2.3.24.1 and .8).
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <open-uicc/softsim/list.h>
#include "sms.h"

/* One buffered part of a concatenated SM */
struct ss_uicc_sms_rx_sm {
	struct ss_list list;
	uint16_t msg_id;
	uint8_t msg_part_no;
	uint8_t tp_ud[SMS_MAX_SIZE];
	size_t tp_ud_len;
};

/* The concatenated SM being collected; msg_parts == 0 means none. Must be
 * zeroed before the first ss_uicc_sms_rx_clear(). */
struct ss_uicc_sms_rx_state {
	uint16_t msg_id;
	bool msg_id_16bit;
	uint8_t msg_parts;
	uint8_t msg_parts_received;
	/* part 1 has no command packet: the message goes to the toolkit
	 * applications (TS 31.130 6.2) */
	bool unformatted;
	struct ss_list sm;
};

struct ss_buf;
struct ss_context;

struct ss_sms_addr;

void ss_uicc_sms_rx_clear(struct ss_context *ctx);
/* Send a response packet (UDH length, UDH, user data) by SMS-SUBMIT to the
 * originator of a command packet; true when it is queued */
bool ss_uicc_sms_rx_send_response(struct ss_context *ctx, const struct ss_sms_addr *originator, struct ss_buf *packet);

/* Handle the SMS TPDU of an SMS-PP download envelope. On entry
 * *response_len is the size of response; on return it is the length of the
 * envelope's response data. Returns 0 or a status word (negative: error
 * without a status word of its own). */
int ss_uicc_sms_rx(struct ss_context *ctx, struct ss_buf *sms_tpdu, size_t *response_len,
		   uint8_t response[*response_len]);
/* The same; a short message without a command packet (TS 31.130 6.2: an
 * unformatted one), single or reassembled from its parts, is returned in
 * *unformatted as an SMS TPDU (the elements of the last part, TP-UDL on
 * one octet, no concatenation IEs) for the toolkit applications. upd: the
 * message was stored by UPDATE RECORD of EF.SMS (TS 31.130 6.2): a command
 * packet goes only to a toolkit application, without a response packet. */
int ss_uicc_sms_rx_ex(struct ss_context *ctx, struct ss_buf *sms_tpdu, size_t *response_len,
		      uint8_t response[*response_len], struct ss_buf **unformatted, bool upd);
