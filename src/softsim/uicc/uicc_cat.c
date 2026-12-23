/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * CAT commands, see uicc_cat.h. ENVELOPE takes one BER-TLV template: SMS-PP
 * data download ('D1', TS 31.111 7.1.1) carries secured packets, the other
 * templates go to the CAT Runtime Environment (cat_re.c).
 */

#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "apdu.h"
#include "cat_re.h"
#include "context.h"
#include "ctlv.h"
#include "proactive.h"
#include "sw.h"
#include "uicc_cat.h"
#include "uicc_remote_cmd.h"
#include "uicc_sms_rx.h"

/* The template of an ENVELOPE: tag, then a length of one byte or '81' xx;
 * false when malformed */
static bool envelope_template(const uint8_t *data, size_t len, uint8_t *tag, const uint8_t **value, size_t *value_len)
{
	size_t pos = 2, l;

	if (len < 2)
		return false;
	*tag = data[0];
	l = data[1];
	if (l == 0x81) {
		if (len < 3)
			return false;
		l = data[2];
		pos = 3;
	} else if (l > 0x7F) {
		return false;
	}
	if (l > len - pos)
		return false;
	*value = data + pos;
	*value_len = l;
	return true;
}

/* Cell Broadcast download (TS 31.111 7.1.2) and the Cell Broadcast page
 * object (TS 31.111 8.5); message identifiers of the secured data download
 * (TS 23.041 9.4.1.2.2, TS 31.115 5.2) */
#define BTAG_CB_DOWNLOAD 0xD2
#define TAG_CB_PAGE 0x0C
#define CB_MID_SECURED_FIRST 0x1080
#define CB_MID_SECURED_LAST 0x109F

static int unformatted_event(struct ss_apdu *apdu, int event, const uint8_t *value, size_t value_len, uint8_t tag,
			     const uint8_t *v, size_t len);

/* SMS-PP data download: device identities, address, SMS TPDU */
static int sms_pp_download(struct ss_apdu *apdu, const uint8_t *value, size_t value_len)
{
#ifdef CONFIG_DISABLE_SMS
	(void)value;
	(void)value_len;
	/* '6F00' is one of the answers TS 31.111 7.1.1.1 maps to RP-ACK */
	SS_LOGP(SPROACT, LERROR, "SMS-PP download, but SMS is compiled out\n");
	return SS_SW_ERR_UNKNOWN;
#else
	struct ss_list *objects = ss_ctlv_decode(value, value_len);
	struct cmp_tlv_ie *tpdu;
	struct ss_buf *unformatted = NULL;
	int rc;

	if (!objects)
		return SS_SW_ERR_DATA;
	ss_ctlv_dump(objects, 2, SPROACT, LDEBUG);
	tpdu = ss_ctlv_get_ie(objects, TS_101_220_IEI_SMS_TPDU);
	if (!tpdu) {
		SS_LOGP(SPROACT, LERROR, "SMS-PP download without SMS TPDU\n");
		ss_ctlv_free(objects);
		return SS_SW_ERR_DATA;
	}
	apdu->rsp_len = sizeof(apdu->rsp);
	/* the ENVELOPE, for an application on a formatted message */
	apdu->ctx->cat_re.env = value;
	apdu->ctx->cat_re.env_len = value_len;
	/* a message without a command packet is collected only for an
	 * application */
	rc = ss_uicc_sms_rx_ex(apdu->ctx, tpdu->value, &apdu->rsp_len, apdu->rsp,
			       ss_cat_re_registered(SS_TK_EVENT_UNFORMATTED_SMS_PP_ENV) ? &unformatted : NULL);
	apdu->ctx->cat_re.env = NULL;
	apdu->ctx->cat_re.env_len = 0;
	if (rc != 0)
		apdu->rsp_len = 0;
	ss_ctlv_free(objects);
	/* EVENT_UNFORMATTED_SMS_PP_ENV (TS 31.130 6.2); without an
	 * application the message is refused as before */
	if (unformatted) {
		rc = unformatted_event(apdu, SS_TK_EVENT_UNFORMATTED_SMS_PP_ENV, value, value_len,
				       TS_101_220_IEI_SMS_TPDU, unformatted->data, unformatted->len);
		ss_buf_free(unformatted);
		if (rc == -ENOENT)
			rc = -1;
	}
	return rc;
#endif
}

/* ENVELOPE value with the object of tag replaced, to every application
 * registered to event */
static int unformatted_event(struct ss_apdu *apdu, int event, const uint8_t *value, size_t value_len, uint8_t tag,
			     const uint8_t *v, size_t len)
{
	size_t size = value_len + len + 4, n;
	uint8_t *env = SS_ALLOC_N(size);
	int rc;

	if (!env)
		return SS_SW_ERR_MEMORY;
	n = ss_cat_re_env_replace(env, size, value, value_len, tag, v, len);
	rc = n ? ss_cat_re_unformatted(apdu, event, env, n) : SS_SW_ERR_DATA;
	SS_FREE(env);
	return rc;
}

/* Cell Broadcast download (TS 31.111 7.1.2): pages of 88 bytes, collected
 * until the message is complete (TS 31.130 6.2); a message identifier
 * '1080'..'109F' carries a command packet (TS 31.115 5), the others go to
 * the applications registered to EVENT_UNFORMATTED_SMS_CB */
static int cb_download(struct ss_apdu *apdu, const uint8_t *value, size_t value_len)
{
	struct ss_cb_rx *cb = &apdu->ctx->cat_re.cb;
	const uint8_t *page;
	size_t page_len, msg_len;
	uint8_t no, total, *msg;
	uint16_t mid;
	int rc;

	if (!ss_tk_find_tlv(value, value_len, TAG_CB_PAGE, &page, &page_len) || page_len != SS_CB_PAGE_LEN)
		return SS_SW_ERR_DATA;
	/* page parameter (TS 23.041 9.4.1.2.4): page number, number of
	 * pages; '00' is a single page */
	no = page[5] >> 4;
	total = page[5] & 0x0F;
	if (page[5] == 0)
		no = total = 1;
	if (no == 0 || total == 0 || no > total) {
		SS_LOGP(SPROACT, LERROR, "CB page parameter %02x, page ignored\n", page[5]);
		return 0;
	}
	/* another message: serial number, message identifier, number of
	 * pages */
	if (!cb->content || memcmp(cb->hdr, page, 4) != 0 || cb->pages != total) {
		SS_FREE(cb->content);
		memset(cb, 0, sizeof(*cb));
		cb->content = SS_ALLOC_N((size_t)total * SS_CB_CONTENT_LEN);
		if (!cb->content)
			return SS_SW_ERR_MEMORY;
		cb->pages = total;
	}
	memcpy(cb->hdr, page, SS_CB_HDR_LEN);
	memcpy(cb->content + (size_t)(no - 1) * SS_CB_CONTENT_LEN, page + SS_CB_HDR_LEN, SS_CB_CONTENT_LEN);
	cb->received |= (uint16_t)(1u << (no - 1));
	if (cb->received != (1u << total) - 1)
		return 0;

	/* the message: header of the last page, then the content */
	msg_len = SS_CB_HDR_LEN + (size_t)total * SS_CB_CONTENT_LEN;
	msg = SS_ALLOC_N(msg_len);
	if (!msg) {
		SS_FREE(cb->content);
		memset(cb, 0, sizeof(*cb));
		return SS_SW_ERR_MEMORY;
	}
	memcpy(msg, cb->hdr, SS_CB_HDR_LEN);
	memcpy(msg + SS_CB_HDR_LEN, cb->content, msg_len - SS_CB_HDR_LEN);
	SS_FREE(cb->content);
	memset(cb, 0, sizeof(*cb));

	mid = (uint16_t)(msg[2] << 8 | msg[3]);
	if (mid >= CB_MID_SECURED_FIRST && mid <= CB_MID_SECURED_LAST) {
#ifndef CONFIG_DISABLE_SMS
		size_t cpl = (size_t)msg[SS_CB_HDR_LEN] << 8 | msg[SS_CB_HDR_LEN + 1];

		/* the command packet; the rest of the last page is padding */
		if (cpl + 2 <= msg_len - SS_CB_HDR_LEN) {
			apdu->ctx->cat_re.env = value;
			apdu->ctx->cat_re.env_len = value_len;
			ss_uicc_remote_cmd_receive_cb(cpl + 2, msg + SS_CB_HDR_LEN, apdu->ctx);
			apdu->ctx->cat_re.env = NULL;
			apdu->ctx->cat_re.env_len = 0;
		} else {
			SS_LOGP(SPROACT, LERROR, "CB command packet of %zu bytes in %zu\n", cpl + 2,
				msg_len - SS_CB_HDR_LEN);
		}
#endif
		rc = 0;
	} else {
		rc = unformatted_event(apdu, SS_TK_EVENT_UNFORMATTED_SMS_CB, value, value_len, TAG_CB_PAGE, msg,
				       msg_len);
		/* the terminal has nothing to do with the answer */
		if (rc == -ENOENT)
			rc = 0;
	}
	SS_FREE(msg);
	return rc;
}

int ss_uicc_cat_cmd_term_profile(struct ss_apdu *apdu)
{
	struct ss_proactive_ctx *pc = &apdu->ctx->proactive;
	size_t len = apdu->lc < sizeof(pc->term_profile) ? apdu->lc : sizeof(pc->term_profile);

	/* bytes past the ones TS 102 223 defines are RFU and dropped */
	memset(pc->term_profile, 0, sizeof(pc->term_profile));
	memcpy(pc->term_profile, apdu->cmd, len);
	pc->enabled = true;
	/* a CAT session: EVENT_PROFILE_DOWNLOAD, SET UP MENU and others */
	ss_cat_re_profile(apdu->ctx);
	return 0;
}

int ss_uicc_cat_cmd_envelope(struct ss_apdu *apdu)
{
	const uint8_t *value;
	size_t value_len;
	uint8_t tag;

	if (!envelope_template(apdu->cmd, apdu->lc, &tag, &value, &value_len)) {
		SS_LOGP(SPROACT, LERROR, "ENVELOPE data malformed: %s\n", ss_hexdump(apdu->cmd, apdu->lc));
		return SS_SW_ERR_DATA;
	}
	SS_LOGP(SPROACT, LDEBUG, "ENVELOPE template %02x, %zu bytes\n", tag, value_len);
	/* device identities and at least one more object */
	if (tag == TS_101_220_IEI_SMS_PP_DWNLD && value_len >= 3)
		return sms_pp_download(apdu, value, value_len);
	if (tag == BTAG_CB_DOWNLOAD)
		return cb_download(apdu, value, value_len);
	/* the other templates go to the toolkit applications */
	return ss_cat_re_envelope(apdu, tag, value, value_len);
}

int ss_uicc_cat_cmd_fetch(struct ss_apdu *apdu)
{
	struct ss_proactive_ctx *pc = &apdu->ctx->proactive;
	int rc = 0;

	if (pc->enabled) {
		memcpy(apdu->rsp, pc->data, pc->data_len);
		apdu->rsp_len = pc->data_len;
	} else {
		apdu->le = 0;
		rc = SS_SW_ERR_FUNCTION_NOT_SUPPORTED;
	}
	/* fetched: the status word no longer announces it */
	pc->data_len = 0;
	return rc;
}

int ss_uicc_cat_cmd_term_resp(struct ss_apdu *apdu)
{
	term_resp_cb cb = apdu->ctx->proactive.term_resp_cb;

	if (!apdu->ctx->proactive.enabled)
		return SS_SW_ERR_FUNCTION_NOT_SUPPORTED;
	/* no command fetched: a late response to one given up on */
	if (!cb || apdu->ctx->proactive.data_len) {
		SS_LOGP(SPROACT, LINFO, "TERMINAL RESPONSE without a fetched command, ignored\n");
		return 0;
	}
	ss_proactive_reset(apdu->ctx);
	cb(apdu->ctx, apdu->cmd, (uint8_t)apdu->lc);
	return 0;
}
