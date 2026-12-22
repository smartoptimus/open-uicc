/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SEND SHORT MESSAGE, see uicc_sms_tx.h.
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
#include "proactive.h"
#include "sms.h"
#include "uicc_sms_tx.h"

/* Concatenation IE with an 8-bit reference: IEI, length, reference, parts,
 * sequence number */
#define CONCAT_IE_LEN 5
/* User data octets per part next to the concatenation IE and TP-UDHL */
#define PART_CAPACITY (SMS_MAX_SIZE - CONCAT_IE_LEN - 1)

/* The terminal must support SMS-PP data download (TERMINAL PROFILE byte 1
 * b2, ETSI TS 102 223 5.2) and SEND SHORT MESSAGE (byte 4 b2) */
static bool terminal_can_send(const struct ss_context *ctx)
{
	return ss_proactive_term_prof_bit(ctx, 1, 2) && ss_proactive_term_prof_bit(ctx, 4, 2);
}

static void drop_queued(struct ss_uicc_sms_tx_state *state, bool all, uint8_t msg_id)
{
	struct ss_uicc_sms_tx_sm *sm, *next;

	if (!ss_list_initialized(&state->sm))
		return;
	SS_LIST_FOR_EACH_SAVE(&state->sm, sm, next, struct ss_uicc_sms_tx_sm, list) {
		if (all || sm->msg_id == msg_id) {
			ss_list_remove(&sm->list);
			SS_FREE(sm);
		}
	}
}

void ss_uicc_sms_tx_clear(struct ss_context *ctx)
{
	struct ss_uicc_sms_tx_state *state = &ctx->proactive.sms_tx_state;

	drop_queued(state, true, 0);
	memset(state, 0, sizeof(*state));
	ss_list_init(&state->sm);
}

/* The TP-UDL (or TP-CDL), TP-UDHI and TP-DCS fields of a header */
struct ud_fields {
	uint8_t *udl;
	bool *udhi;
	uint8_t dcs;
};

static bool ud_fields(struct ss_sm_hdr *hdr, struct ud_fields *f)
{
	switch (hdr->tp_mti) {
	case SMS_MTI_SUBMIT:
		*f = (struct ud_fields){ &hdr->u.sms_submit.tp_udl, &hdr->u.sms_submit.tp_udhi,
					 hdr->u.sms_submit.tp_dcs };
		return true;
	case SMS_MTI_DELIVER_REPORT:
		hdr->u.sms_deliver_report.tp_udl_present = true;
		*f = (struct ud_fields){ &hdr->u.sms_deliver_report.tp_udl, &hdr->u.sms_deliver_report.tp_udhi,
					 hdr->u.sms_deliver_report.tp_dcs };
		return true;
	case SMS_MTI_COMMAND:
		/* TP-CD counts octets, there is no coding scheme */
		*f = (struct ud_fields){ &hdr->u.sms_command.tp_cdl, &hdr->u.sms_command.tp_udhi, 0x04 };
		return true;
	default:
		return false;
	}
}

/* Encode one TPDU: header, then TP-UDHL and the header if udh_len > 0,
 * then the user data. Returns its length or -EINVAL. */
static int encode_tpdu(uint8_t *out, size_t out_len, const struct ss_sm_hdr *sm_hdr, const uint8_t *udh, size_t udh_len,
		       const uint8_t *ud, size_t ud_len, bool compute_udl)
{
	struct ss_sm_hdr hdr = *sm_hdr;
	size_t total = (udh_len ? 1 + udh_len : 0) + ud_len;
	struct ud_fields f;
	int hdr_len;

	if (!ud_fields(&hdr, &f)) {
		SS_LOGP(SSMS, LERROR, "a UICC does not send TP-MTI %02x\n", hdr.tp_mti);
		return -EINVAL;
	}
	if (total > SMS_MAX_SIZE) {
		SS_LOGP(SSMS, LERROR, "user data of %zu bytes does not fit in one SM\n", total);
		return -EINVAL;
	}
	if (udh_len)
		*f.udhi = true;
	if (total && (*f.udl == 0 || compute_udl)) {
		/* counting octets works only for 8-bit data (TS 23.038 4) */
		if (ss_sms_ud_octets(f.dcs, 8) != 8) {
			SS_LOGP(SSMS, LERROR, "TP-UDL not computed for 7-bit data (TP-DCS %02x)\n", f.dcs);
			return -EINVAL;
		}
		*f.udl = (uint8_t)total;
	}

	hdr_len = ss_sms_hdr_encode(out, out_len, &hdr);
	if (hdr_len < 0 || out_len - (size_t)hdr_len < total)
		return -EINVAL;
	out += hdr_len;
	if (udh_len) {
		*out++ = (uint8_t)udh_len;
		memcpy(out, udh, udh_len);
		out += udh_len;
	}
	if (ud_len)
		memcpy(out, ud, ud_len);
	return hdr_len + (int)total;
}

static int enqueue(struct ss_uicc_sms_tx_state *state, const struct ss_sm_hdr *sm_hdr, const uint8_t *udh,
		   size_t udh_len, const uint8_t *ud, size_t ud_len, bool compute_udl, sms_result_cb cb, bool last)
{
	struct ss_uicc_sms_tx_sm *sm = SS_ALLOC(struct ss_uicc_sms_tx_sm);
	int len;

	if (!sm) {
		SS_LOGP(SSMS, LERROR, "no memory to queue an SM\n");
		return -EINVAL;
	}
	len = encode_tpdu(sm->msg, sizeof(sm->msg), sm_hdr, udh, udh_len, ud, ud_len, compute_udl);
	if (len < 0) {
		SS_FREE(sm);
		return -EINVAL;
	}
	sm->msg_len = (size_t)len;
	sm->sms_result_cb = cb;
	sm->last_msg = last;
	sm->msg_id = state->msg_id;
	SS_LOGP(SSMS, LINFO, "queued SMS TPDU: %s\n", ss_hexdump(sm->msg, sm->msg_len));
	ss_list_put(&state->sm, &sm->list);
	return 0;
}

/* Queue a message that needs more than one SM. The caller's user data
 * header goes into part 1 only, after the concatenation IE. */
static int enqueue_concatenated(struct ss_uicc_sms_tx_state *state, const struct ss_sm_hdr *sm_hdr, const uint8_t *udh,
				size_t udh_len, const uint8_t *ud, size_t ud_len, sms_result_cb cb)
{
	uint8_t part_udh[SMS_MAX_SIZE] = { TS_23_040_IEI_CONCAT_SMS, 3, state->msg_id };
	size_t parts, part, offset = 0, room, chunk;

	if (udh_len >= PART_CAPACITY) {
		SS_LOGP(SSMS, LERROR, "user data header of %zu bytes too long to split\n", udh_len);
		return -EINVAL;
	}
	parts = (udh_len + ud_len + PART_CAPACITY - 1) / PART_CAPACITY;
	if (parts > 255) {
		SS_LOGP(SSMS, LERROR, "message needs %zu SMs, at most 255 are possible\n", parts);
		return -EINVAL;
	}
	part_udh[3] = (uint8_t)parts;
	SS_LOGP(SSMS, LINFO, "message %u sent in %zu SMs\n", state->msg_id, parts);

	for (part = 1; part <= parts; part++) {
		size_t part_udh_len = CONCAT_IE_LEN;

		part_udh[4] = (uint8_t)part;
		if (part == 1 && udh_len) {
			memcpy(part_udh + CONCAT_IE_LEN, udh, udh_len);
			part_udh_len += udh_len;
		}
		room = SMS_MAX_SIZE - 1 - part_udh_len;
		chunk = ud_len - offset < room ? ud_len - offset : room;
		if (enqueue(state, sm_hdr, part_udh, part_udh_len, ud + offset, chunk, true, cb, part == parts) < 0) {
			drop_queued(state, false, state->msg_id);
			return -EINVAL;
		}
		offset += chunk;
	}
	assert(offset == ud_len);
	return 0;
}

int ss_uicc_sms_tx(struct ss_context *ctx, struct ss_sm_hdr *sm_hdr, uint8_t *ud_hdr, size_t ud_hdr_len, uint8_t *tp_ud,
		   size_t tp_ud_len, sms_result_cb sms_result_cb)
{
	struct ss_uicc_sms_tx_state *state = &ctx->proactive.sms_tx_state;
	size_t total = (ud_hdr_len ? 1 + ud_hdr_len : 0) + tp_ud_len;
	int rc;

	if (!ss_list_initialized(&state->sm))
		ss_uicc_sms_tx_clear(ctx);
	if (!ud_hdr)
		ud_hdr_len = 0;
	if (!tp_ud)
		tp_ud_len = 0;

	state->msg_id++;
	if (total <= SMS_MAX_SIZE)
		rc = enqueue(state, sm_hdr, ud_hdr, ud_hdr_len, tp_ud, tp_ud_len, false, sms_result_cb, true);
	else
		rc = enqueue_concatenated(state, sm_hdr, ud_hdr, ud_hdr_len, tp_ud, tp_ud_len, sms_result_cb);
	if (rc < 0)
		return rc;

	ss_uicc_sms_tx_poll(ctx);
	return 0;
}

/* TERMINAL RESPONSE to SEND SHORT MESSAGE */
static void term_response_cb(struct ss_context *ctx, uint8_t *resp_data, uint8_t resp_data_len)
{
	struct ss_uicc_sms_tx_state *state = &ctx->proactive.sms_tx_state;
	int rc = ss_proactive_get_rc(resp_data, resp_data_len, SSMS);

	/* a failure is reported at once, success after the last part */
	if (state->sms_result_cb) {
		if (!ss_proactive_rc_performed(rc))
			state->sms_result_cb(ctx, -EINVAL);
		else if (state->last_msg)
			state->sms_result_cb(ctx, 0);
	}
	state->sms_result_cb = NULL;
	state->pending = false;
	state->last_msg = false;

	ss_uicc_sms_tx_poll(ctx);
}

/* SEND SHORT MESSAGE: command details (number 1, qualifier 0: no packing),
 * device identities UICC to network, then the SMS TPDU */
static size_t build_command(uint8_t *cmd, const struct ss_uicc_sms_tx_sm *sm)
{
	static const uint8_t head[] = { 0x80 | TS_101_220_IEI_CMD_DETAILS,
					0x03,
					0x01,
					TS_102_223_TOC_SEND_SHORT_MESSAGE,
					0x00,
					0x80 | TS_101_220_IEI_DEV_ID,
					0x02,
					0x81,
					0x83,
					0x80 | TS_101_220_IEI_SMS_TPDU };
	size_t len = sizeof(head);

	memcpy(cmd, head, sizeof(head));
	if (sm->msg_len > 0x7F)
		cmd[len++] = 0x81;
	cmd[len++] = (uint8_t)sm->msg_len;
	memcpy(cmd + len, sm->msg, sm->msg_len);
	return len + sm->msg_len;
}

void ss_uicc_sms_tx_poll(struct ss_context *ctx)
{
	struct ss_uicc_sms_tx_state *state = &ctx->proactive.sms_tx_state;
	uint8_t cmd[16 + sizeof(((struct ss_uicc_sms_tx_sm *)0)->msg)];
	struct ss_uicc_sms_tx_sm *sm;
	size_t cmd_len;
	int rc = -EINVAL;

	if (state->pending || !ss_proactive_rts(ctx))
		return;
	if (!ss_list_initialized(&state->sm) || ss_list_empty(&state->sm))
		return;

	sm = SS_LIST_GET(state->sm.next, struct ss_uicc_sms_tx_sm, list);
	ss_list_remove(&sm->list);
	cmd_len = build_command(cmd, sm);
	SS_LOGP(SSMS, LINFO, "SEND SHORT MESSAGE: %s\n", ss_hexdump(cmd, cmd_len));

	if (terminal_can_send(ctx))
		rc = ss_proactive_put(ctx, term_response_cb, cmd, cmd_len);
	else
		SS_LOGP(SSMS, LERROR, "TERMINAL PROFILE has no SEND SHORT MESSAGE, SM dropped\n");

	if (rc < 0) {
		if (sm->sms_result_cb)
			sm->sms_result_cb(ctx, -EINVAL);
		state->sms_result_cb = NULL;
	} else {
		state->sms_result_cb = sm->sms_result_cb;
		state->pending = true;
		state->last_msg = sm->last_msg;
	}
	SS_FREE(sm);
}
