/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Sending of SMs with the proactive command SEND SHORT MESSAGE (ETSI TS
 * 102 223 6.4.10). Messages that do not fit in one SM are sent as a
 * concatenated SM (3GPP TS 23.040 9.2.3.24.1).
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <open-uicc/softsim/list.h>
#include "sms.h"

struct ss_context;

/* Result of a message: 0 when the terminal sent all of it, -EINVAL at the
 * first part that failed */
typedef void (*sms_result_cb)(struct ss_context *ctx, int rc);

/* One encoded SMS TPDU in the send queue */
struct ss_uicc_sms_tx_sm {
	struct ss_list list;
	uint8_t msg[SMS_HDR_MAX_SIZE + SMS_MAX_SIZE];
	size_t msg_len;
	sms_result_cb sms_result_cb;
	bool last_msg;
	uint8_t msg_id;
};

/* Must be zeroed before the first ss_uicc_sms_tx_clear() */
struct ss_uicc_sms_tx_state {
	struct ss_list sm;
	/* of the TPDU whose SEND SHORT MESSAGE is in progress */
	sms_result_cb sms_result_cb;
	bool pending;
	bool last_msg;
	/* reference of the last message, also for concatenation */
	uint8_t msg_id;
	/* a response packet going by SEND USSD (TS 31.115 6.4): the packet,
	 * the strings sent of it, their number, their CCF reference; a
	 * command waits for its TERMINAL RESPONSE */
	struct ss_buf *ussd;
	uint8_t ussd_sent;
	uint8_t ussd_parts;
	uint8_t ussd_ref;
	bool ussd_pending;
};

void ss_uicc_sms_tx_clear(struct ss_context *ctx);

/* Queue a message. sm_hdr gives the TPDU header (SMS-SUBMIT, SMS-COMMAND or
 * SMS-DELIVER-REPORT); ud_hdr is the user data header without its length
 * octet, tp_ud the user data (8-bit coding). A TP-UDL of 0 in sm_hdr is
 * computed. Returns 0 or -EINVAL. */
int ss_uicc_sms_tx(struct ss_context *ctx, struct ss_sm_hdr *sm_hdr, uint8_t *ud_hdr, size_t ud_hdr_len, uint8_t *tp_ud,
		   size_t tp_ud_len, sms_result_cb sms_result_cb);

/* Issue SEND SHORT MESSAGE for the next queued TPDU when the proactive
 * channel is free */
void ss_uicc_sms_tx_poll(struct ss_context *ctx);

/* Send a response packet of TS 31.115 6.3 (RPI first) by SEND USSD as a
 * concatenated USSD message (6.4, annex A: DCS '96', PFI '05', CCF, up to
 * 156 bytes of the packet in each string); packet is taken over. A packet
 * still going is dropped. Returns 0 or -EINVAL (no SEND USSD in the
 * TERMINAL PROFILE, too many strings). */
int ss_uicc_ussd_tx(struct ss_context *ctx, struct ss_buf *packet);

/* Issue SEND USSD for the next string when the proactive channel is free */
void ss_uicc_ussd_tx_poll(struct ss_context *ctx);
