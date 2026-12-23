/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * CAT commands, see uicc_cat.h. ENVELOPE takes one BER-TLV template: SMS-PP
 * data download ('D1', TS 31.111 7.1.1) carries secured packets, the other
 * templates go to the CAT Runtime Environment (cat_re.c).
 */

#include <stdbool.h>
#include <string.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/utils.h>
#include "apdu.h"
#include "cat_re.h"
#include "context.h"
#include "ctlv.h"
#include "proactive.h"
#include "sw.h"
#include "uicc_cat.h"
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
	rc = ss_uicc_sms_rx(apdu->ctx, tpdu->value, &apdu->rsp_len, apdu->rsp);
	if (rc != 0)
		apdu->rsp_len = 0;
	ss_ctlv_free(objects);
	return rc;
#endif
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
