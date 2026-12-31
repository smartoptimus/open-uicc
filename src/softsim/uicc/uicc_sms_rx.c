/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SMS-PP data download, see uicc_sms_rx.h.
 *
 * Only SMS-DELIVER with a command packet is processed: the user data
 * header must carry the command packet identifier (TS 31.115 section 6.2),
 * in a concatenated SM in part 1. The packet goes to the remote command
 * handler; its response, if it asks for one by SMS-SUBMIT, is sent back to
 * the originating address.
 */

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "context.h"
#include "sms.h"
#include "sw.h"
#include "tlv8.h"
#include "uicc_refresh.h"
#include "uicc_remote_cmd.h"
#include "uicc_sms_rx.h"
#include "uicc_sms_tx.h"

/* Command packet identifier in the user data header (TS 31.115 4.1, 4.2) */
#define IEI_CPI 0x70

/* TP-PID of a plain short message (TS 23.040 9.2.3.9: the response goes to
 * the sending entity, not to a SIM; TS 31.048 5.2.6) and TP-DCS class 2,
 * 8-bit data (TS 23.038 4) of the response SMS */
#define RESPONSE_TP_PID 0x00
#define RESPONSE_TP_DCS 0xF6

/* Most parts of a concatenated SM that are buffered (TS 23.040 allows 255).
 * Each costs sizeof(struct ss_uicc_sms_rx_sm) of heap until the message is
 * complete; a port with a small heap can lower it at build time. */
#ifndef SS_SMS_RX_MAX_PARTS
#define SS_SMS_RX_MAX_PARTS 255
#endif

/* Concatenation information of one SM */
struct concat {
	uint16_t ref;
	bool ref_16bit;
	uint8_t parts;
	uint8_t part_no;
};

static void clear_state(struct ss_uicc_sms_rx_state *state)
{
	struct ss_uicc_sms_rx_sm *sm, *next;

	/* with msg_parts == 0 the list was never filled (or not even
	 * initialized) */
	if (state->msg_parts != 0) {
		SS_LIST_FOR_EACH_SAVE(&state->sm, sm, next, struct ss_uicc_sms_rx_sm, list) {
			ss_list_remove(&sm->list);
			SS_FREE(sm);
		}
	}
	memset(state, 0, sizeof(*state));
	ss_list_init(&state->sm);
}

void ss_uicc_sms_rx_clear(struct ss_context *ctx)
{
	clear_state(&ctx->proactive.sms_rx_state);
}

static struct ss_uicc_sms_rx_sm *find_part(struct ss_uicc_sms_rx_state *state, uint8_t part_no)
{
	struct ss_uicc_sms_rx_sm *sm;

	SS_LIST_FOR_EACH(&state->sm, sm, struct ss_uicc_sms_rx_sm, list) {
		if (sm->msg_part_no == part_no)
			return sm;
	}
	return NULL;
}

/* The concatenation IE of the user data header, 8 or 16-bit reference;
 * false without one */
static bool find_concat(const struct ss_list *udh, struct concat *concat)
{
	struct tlv8_ie *ie = ss_tlv8_get_ie_minlen(udh, TS_23_040_IEI_CONCAT_SMS, 3);
	const uint8_t *v;

	if (ie) {
		v = ie->value->data;
		*concat = (struct concat){ .ref = v[0], .parts = v[1], .part_no = v[2] };
		return true;
	}
	ie = ss_tlv8_get_ie_minlen(udh, TS_23_040_IEI_CONCAT_SMS_REF, 4);
	if (ie) {
		v = ie->value->data;
		*concat = (struct concat){
			.ref = (uint16_t)(v[0] << 8 | v[1]), .ref_16bit = true, .parts = v[2], .part_no = v[3]
		};
		return true;
	}
	return false;
}

static struct ss_buf *copy_ud(const uint8_t *ud, size_t ud_len)
{
	struct ss_buf *buf = ss_buf_try_alloc(ud_len);

	if (buf)
		memcpy(buf->data, ud, ud_len);
	else
		SS_LOGP(SSMS, LERROR, "no memory for %zu bytes of user data\n", ud_len);
	return buf;
}

/* Join the parts of the complete message in order */
static struct ss_buf *join_parts(struct ss_uicc_sms_rx_state *state)
{
	struct ss_uicc_sms_rx_sm *sm;
	struct ss_buf *joined;
	size_t len = 0, pos = 0;
	unsigned int no;

	SS_LIST_FOR_EACH(&state->sm, sm, struct ss_uicc_sms_rx_sm, list)
		len += sm->tp_ud_len;
	joined = ss_buf_try_alloc(len);
	if (!joined) {
		SS_LOGP(SSMS, LERROR, "no memory to join message %u (%zu bytes)\n", state->msg_id, len);
		return NULL;
	}
	for (no = 1; no <= state->msg_parts; no++) {
		sm = find_part(state, (uint8_t)no);
		assert(sm);
		memcpy(joined->data + pos, sm->tp_ud, sm->tp_ud_len);
		pos += sm->tp_ud_len;
	}
	return joined;
}

/* Collect one part of a concatenated SM (TS 23.040 9.2.3.24.1). Returns 0,
 * with *joined set once the message is complete, or a status word for a
 * part that is refused. */
static int collect_part(struct ss_uicc_sms_rx_state *state, const struct concat *concat, const struct ss_list *udh,
			const uint8_t *ud, size_t ud_len, bool allow_unformatted, struct ss_buf **joined)
{
	struct ss_uicc_sms_rx_sm *sm;
	int rc;

	*joined = NULL;
	SS_LOGP(SSMS, LDEBUG, "part %u/%u of message %u: %s\n", concat->part_no, concat->parts, concat->ref,
		ss_hexdump(ud, ud_len));

	/* An IE with no parts, or a sequence number of 0 or past the parts,
	 * is ignored: the SM is then a single SM */
	if (concat->parts == 0 || concat->part_no == 0 || concat->part_no > concat->parts) {
		SS_LOGP(SSMS, LINFO, "concatenation IE %u/%u ignored, single SM\n", concat->part_no, concat->parts);
		if (!ss_tlv8_get_ie(udh, IEI_CPI))
			return allow_unformatted ? 1 : -1;
		*joined = copy_ud(ud, ud_len);
		return *joined ? 0 : SS_SW_ERR_NO_SPACE;
	}

#if SS_SMS_RX_MAX_PARTS < 255
	if (concat->parts > SS_SMS_RX_MAX_PARTS) {
		SS_LOGP(SSMS, LERROR, "message %u has %u parts, more than %u are not buffered\n", concat->ref,
			concat->parts, SS_SMS_RX_MAX_PARTS);
		clear_state(state);
		return SS_SW_ERR_DATA;
	}
#endif

	/* A different reference starts a new message (a reference of 0 is
	 * valid, the idle state is msg_parts == 0) */
	if (state->msg_parts == 0 || state->msg_id != concat->ref || state->msg_id_16bit != concat->ref_16bit) {
		clear_state(state);
		state->msg_id = concat->ref;
		state->msg_id_16bit = concat->ref_16bit;
		state->msg_parts = concat->parts;
	}

	/* Part 1 carries the command packet header; without it the message
	 * can never become a command packet */
	if (concat->part_no == 1 && !ss_tlv8_get_ie(udh, IEI_CPI)) {
		SS_LOGP(SSMS, LDEBUG, "part 1 of message %u is no command packet\n", concat->ref);
		if (!allow_unformatted) {
			clear_state(state);
			return SS_SW_ERR_DATA;
		}
		state->unformatted = true;
	}
	if (concat->parts != state->msg_parts) {
		SS_LOGP(SSMS, LERROR, "part %u of message %u has %u parts, earlier parts had %u\n", concat->part_no,
			concat->ref, concat->parts, state->msg_parts);
		clear_state(state);
		return SS_SW_ERR_DATA;
	}
	if (ud_len > sizeof(sm->tp_ud))
		return SS_SW_ERR_DATA;
	if (find_part(state, concat->part_no)) {
		SS_LOGP(SSMS, LINFO, "part %u of message %u again, ignored\n", concat->part_no, concat->ref);
		return 0;
	}

	sm = SS_ALLOC(struct ss_uicc_sms_rx_sm);
	if (!sm) {
		SS_LOGP(SSMS, LERROR, "no memory for part %u of message %u, message dropped\n", concat->part_no,
			concat->ref);
		clear_state(state);
		return SS_SW_ERR_NO_SPACE;
	}
	memcpy(sm->tp_ud, ud, ud_len);
	sm->tp_ud_len = ud_len;
	sm->msg_part_no = concat->part_no;
	sm->msg_id = concat->ref;
	ss_list_put(&state->sm, &sm->list);
	state->msg_parts_received++;

	if (state->msg_parts_received < state->msg_parts)
		return 0;
	*joined = join_parts(state);
	rc = state->unformatted ? 1 : 0;
	clear_state(state);
	return *joined ? rc : SS_SW_ERR_NO_SPACE;
}

/* The SMS TPDU of an unformatted message reassembled from its parts
 * (TS 31.130 6.2): the elements of the last part, its user data header
 * without the concatenation IEs, TP-UDL on one octet, the joined user data
 * of 8-bit or UCS2 coding. NULL for other codings or no memory. */
static struct ss_buf *unformatted_tpdu(const uint8_t *tpdu, size_t hdr_len, uint8_t tp_dcs, const uint8_t *udh_raw,
				       const struct ss_buf *joined)
{
	struct ss_buf *out;
	size_t udhl = 0, pos, o, l;

	/* septets of the default alphabet do not join octet by octet */
	if (ss_sms_ud_octets(tp_dcs, 140) != 140) {
		SS_LOGP(SSMS, LERROR, "concatenated SM in 7-bit coding, not reassembled\n");
		return NULL;
	}
	if (udh_raw) {
		for (pos = 1; pos + 2 <= 1u + udh_raw[0]; pos += 2u + udh_raw[pos + 1]) {
			if (udh_raw[pos] != TS_23_040_IEI_CONCAT_SMS && udh_raw[pos] != TS_23_040_IEI_CONCAT_SMS_REF)
				udhl += 2u + udh_raw[pos + 1];
		}
	}
	out = ss_buf_try_alloc(hdr_len + (udhl ? 1 + udhl : 0) + joined->len);
	if (!out)
		return NULL;
	memcpy(out->data, tpdu, hdr_len);
	/* TP-UDHI (TS 23.040 9.2.3.23) */
	if (udhl)
		out->data[0] |= 0x40;
	else
		out->data[0] &= (uint8_t)~0x40;
	o = hdr_len;
	if (udhl) {
		out->data[o++] = (uint8_t)udhl;
		for (pos = 1; pos + 2 <= 1u + udh_raw[0]; pos += 2u + udh_raw[pos + 1]) {
			l = 2u + udh_raw[pos + 1];
			if (udh_raw[pos] != TS_23_040_IEI_CONCAT_SMS && udh_raw[pos] != TS_23_040_IEI_CONCAT_SMS_REF) {
				memcpy(out->data + o, udh_raw + pos, l);
				o += l;
			}
		}
	}
	memcpy(out->data + o, joined->data, joined->len);
	o += joined->len;
	/* TP-UDL, the last octet of the header, on one octet */
	l = o - hdr_len;
	out->data[hdr_len - 1] = (uint8_t)(l > 0xFF ? 0xFF : l);
	out->len = o;
	return out;
}

/* Called when the response SMS is sent: then the terminal learns about the
 * files that the command packet changed */
static void refresh_after_response(struct ss_context *ctx, int rc)
{
	(void)rc;
	ss_uicc_refresh_poll(ctx);
}

/* Send the response packet (UDH length, UDH, user data) by SMS-SUBMIT to
 * the originator; true when it is queued */
bool ss_uicc_sms_rx_send_response(struct ss_context *ctx, const struct ss_sms_addr *originator, struct ss_buf *packet)
{
	struct ss_sm_hdr hdr = { .tp_mti = SMS_MTI_SUBMIT };
	size_t udh_len;

	if (packet->len < 1 || packet->len < 1u + packet->data[0]) {
		SS_LOGP(SSMS, LERROR, "response packet malformed, not sent\n");
		return false;
	}
	udh_len = packet->data[0];
	hdr.u.sms_submit.tp_da = *originator;
	hdr.u.sms_submit.tp_pid = RESPONSE_TP_PID;
	hdr.u.sms_submit.tp_dcs = RESPONSE_TP_DCS;
	return ss_uicc_sms_tx(ctx, &hdr, packet->data + 1, udh_len, packet->data + 1 + udh_len,
			      packet->len - 1 - udh_len, refresh_after_response) == 0;
}

/* Process a command packet (the user data after the UDH) */
static int handle_packet(struct ss_context *ctx, const struct ss_sms_deliver *deliver, uint8_t *packet,
			 size_t packet_len, size_t *response_len, uint8_t response[*response_len])
{
	struct ss_buf *sms_response = NULL;
	bool refresh_later = false;
	int rc;

	rc = ss_uicc_remote_cmd_receive(packet_len, packet, response_len, response, &sms_response, ctx,
					&deliver->tp_oa);
	if (sms_response) {
		refresh_later = ss_uicc_sms_rx_send_response(ctx, &deliver->tp_oa, sms_response);
		ss_buf_free(sms_response);
	}
	/* without a response SMS the terminal learns about changed files now */
	if (!refresh_later)
		ss_uicc_refresh_poll(ctx);
	return rc;
}

int ss_uicc_sms_rx(struct ss_context *ctx, struct ss_buf *sms_tpdu, size_t *response_len,
		   uint8_t response[*response_len])
{
	return ss_uicc_sms_rx_ex(ctx, sms_tpdu, response_len, response, NULL, false);
}

int ss_uicc_sms_rx_ex(struct ss_context *ctx, struct ss_buf *sms_tpdu, size_t *response_len,
		      uint8_t response[*response_len], struct ss_buf **unformatted, bool upd)
{
	struct ss_uicc_sms_rx_state *state = &ctx->proactive.sms_rx_state;
	const struct ss_sms_deliver *deliver;
	struct ss_list *udh = NULL;
	struct ss_buf *joined = NULL;
	struct ss_sm_hdr hdr;
	struct concat concat;
	uint8_t *ud;
	const uint8_t *udh_raw = NULL;
	size_t ud_len, udl_octets;
	int hdr_len, rc = 0;

	if (unformatted)
		*unformatted = NULL;
	hdr_len = ss_sms_hdr_decode(&hdr, sms_tpdu->data, sms_tpdu->len);
	if (hdr_len < 0 || hdr.tp_mti != SMS_MTI_DELIVER) {
		SS_LOGP(SSMS, LINFO, "no valid SMS-DELIVER, ignored\n");
		*response_len = 0;
		return 0;
	}
	deliver = &hdr.u.sms_deliver;
	ud = sms_tpdu->data + hdr_len;
	ud_len = sms_tpdu->len - (size_t)hdr_len;
	/* user data past TP-UDL is not part of the message */
	udl_octets = ss_sms_ud_octets(deliver->tp_dcs, deliver->tp_udl);
	if (udl_octets < ud_len)
		ud_len = udl_octets;

	if (deliver->tp_udhi) {
		/* TP-UDHL, then the header */
		if (ud_len < 1 || (size_t)ud[0] + 1 > ud_len) {
			SS_LOGP(SSMS, LERROR, "user data header longer than the user data\n");
			*response_len = 0;
			return SS_SW_ERR_DATA;
		}
		udh_raw = ud;
		udh = ss_tlv8_decode(ud + 1, ud[0]);
		if (!udh) {
			SS_LOGP(SSMS, LERROR, "user data header is no valid TLV list\n");
			*response_len = 0;
			return 0;
		}
		ss_tlv8_dump(udh, 2, SSMS, LDEBUG);
		ud_len -= 1u + ud[0];
		ud += 1u + ud[0];
	}

	if (udh && find_concat(udh, &concat)) {
		rc = collect_part(state, &concat, udh, ud, ud_len, unformatted != NULL, &joined);
	} else if (ss_tlv8_get_ie(udh, IEI_CPI)) {
		joined = copy_ud(ud, ud_len);
		rc = joined ? 0 : SS_SW_ERR_NO_SPACE;
	} else {
		SS_LOGP(SSMS, LDEBUG, "SM without a command packet: %s\n", ss_hexdump(ud, ud_len));
		rc = unformatted ? 1 : -1;
	}

	/* unformatted: the SMS TPDU for the toolkit applications */
	if (rc == 1) {
		*response_len = 0;
		if (joined)
			*unformatted =
				unformatted_tpdu(sms_tpdu->data, (size_t)hdr_len, deliver->tp_dcs, udh_raw, joined);
		else
			*unformatted = copy_ud(sms_tpdu->data, sms_tpdu->len);
		rc = *unformatted ? 0 : -1;
		ss_buf_free(joined);
		ss_tlv8_free(udh);
		return rc;
	}

	if (rc == 0 && joined && upd) {
		ss_uicc_remote_cmd_receive_upd(joined->len, joined->data, ctx);
		*response_len = 0;
	} else if (rc == 0 && joined) {
		rc = handle_packet(ctx, deliver, joined->data, joined->len, response_len, response);
	} else {
		*response_len = 0;
	}
	if (rc < 0)
		*response_len = 0;

	ss_buf_free(joined);
	ss_tlv8_free(udh);
	return rc;
}
