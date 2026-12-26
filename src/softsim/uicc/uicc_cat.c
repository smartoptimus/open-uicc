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
#include "bip.h"
#include "apdu.h"
#include "cat_re.h"
#include "context.h"
#include "ctlv.h"
#include "fs.h"
#include "proactive.h"
#include "sms.h"
#include "sw.h"
#include "uicc_cat.h"
#include "uicc_remote_cmd.h"
#include "uicc_sms_rx.h"
#include "uicc_sms_tx.h"
#include "utils.h"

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
			       ss_cat_re_registered(SS_TK_EVENT_UNFORMATTED_SMS_PP_ENV) ? &unformatted : NULL, false);
	apdu->ctx->cat_re.env = NULL;
	apdu->ctx->cat_re.env_len = 0;
	/* a response packet with an error goes with the warning */
	if (rc != 0 && rc != SS_SW_WARN_UNCHANGED)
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

/* USSD download (TS 31.111 7.6) and the USSD string object (8.17): the
 * DCS, then the string; DCS '96' with a PFI of TS 31.115 annex A ('x01')
 * carries data of TS 31.115, in parts when the PFI has a CCF */
#define BTAG_USSD_DOWNLOAD 0xD9
#define TAG_USSD_STRING 0x0A
#define USSD_DCS_DATA 0x96
#define USSD_PFI_FORMAT 0x03
#define USSD_PFI_31115 0x01
#define USSD_PFI_CCF 0x04
#define USSD_CPI 0x03
#define USSD_RSP_MAX 182

static void ussd_clear(struct ss_ussd_rx *u)
{
	unsigned int i;

	for (i = 0; i < SS_USSD_PARTS; i++)
		SS_FREE(u->um[i]);
	memset(u, 0, sizeof(*u));
}

/* A part of a concatenated message (CCF: reference, number of strings,
 * sequence number); the message (header of the last string, the UMs) when
 * it is complete, NULL else; *bad for a string to ignore */
static uint8_t *ussd_collect(struct ss_ussd_rx *u, const uint8_t *s, size_t len, size_t *msg_len, bool *bad)
{
	uint8_t ref = s[2], total = s[3], seq = s[4], *msg;
	size_t n = len - SS_USSD_HDR_LEN, pos;
	unsigned int i;

	*bad = false;
	if (!total || !seq || seq > total || total > SS_USSD_PARTS) {
		SS_LOGP(SPROACT, LERROR, "USSD CCF %02x%02x%02x, string ignored\n", ref, total, seq);
		*bad = true;
		return NULL;
	}
	if (!u->total || u->hdr[2] != ref || u->total != total)
		ussd_clear(u);
	u->total = total;
	memcpy(u->hdr, s, SS_USSD_HDR_LEN);
	SS_FREE(u->um[seq - 1]);
	u->um[seq - 1] = SS_ALLOC_N(n ? n : 1);
	if (!u->um[seq - 1]) {
		ussd_clear(u);
		*bad = true;
		return NULL;
	}
	memcpy(u->um[seq - 1], s + SS_USSD_HDR_LEN, n);
	u->um_len[seq - 1] = (uint8_t)n;
	u->received |= (uint8_t)(1u << (seq - 1));
	if (u->received != (uint8_t)((1u << total) - 1))
		return NULL;
	*msg_len = SS_USSD_HDR_LEN;
	for (i = 0; i < total; i++)
		*msg_len += u->um_len[i];
	msg = SS_ALLOC_N(*msg_len);
	if (msg) {
		memcpy(msg, u->hdr, SS_USSD_HDR_LEN);
		for (pos = SS_USSD_HDR_LEN, i = 0; i < total; pos += u->um_len[i], i++)
			memcpy(msg + pos, u->um[i], u->um_len[i]);
	}
	ussd_clear(u);
	return msg;
}

/* USSD download: a message of TS 31.115 for its TAR (a command packet)
 * with the answer in the response, else to the applications registered to
 * EVENT_UNFORMATTED_USSD (TS 31.130 6.2) */
static int ussd_download(struct ss_apdu *apdu, const uint8_t *value, size_t value_len)
{
	const uint8_t *s;
	uint8_t *msg = NULL, *env;
#ifndef CONFIG_DISABLE_SMS
	struct ss_buf *out = NULL;
#endif
	size_t len, msg_len = 0, hdr, size, env_len;
	bool bad;
	int rc;

	if (!ss_tk_find_tlv(value, value_len, TAG_USSD_STRING, &s, &len) || len < 1)
		return SS_SW_ERR_DATA;
	if (s[0] != USSD_DCS_DATA || len < 2 || (s[1] & USSD_PFI_FORMAT) != USSD_PFI_31115) {
		rc = unformatted_event(apdu, SS_TK_EVENT_UNFORMATTED_USSD, value, value_len, TAG_USSD_STRING, s, len);
		return rc == -ENOENT ? 0 : rc;
	}
	hdr = (s[1] & USSD_PFI_CCF) ? SS_USSD_HDR_LEN : 2;
	if (len < hdr)
		return SS_SW_ERR_DATA;
	if (hdr == SS_USSD_HDR_LEN) {
		msg = ussd_collect(&apdu->ctx->cat_re.ussd, s, len, &msg_len, &bad);
		if (!msg)
			return 0; /* a string ignored, or more to come */
	} else {
		msg = SS_ALLOC_N(len);
		if (!msg)
			return SS_SW_ERR_MEMORY;
		memcpy(msg, s, len);
		msg_len = len;
	}
	/* the ENVELOPE with the whole message */
	size = value_len + msg_len + 4;
	env = SS_ALLOC_N(size);
	env_len = env ? ss_cat_re_env_replace(env, size, value, value_len, TAG_USSD_STRING, msg, msg_len) : 0;
	if (!env_len) {
		SS_FREE(env);
		SS_FREE(msg);
		return SS_SW_ERR_MEMORY;
	}
	if (msg_len > hdr && msg[hdr] == USSD_CPI) {
#ifdef CONFIG_DISABLE_SMS
		rc = 0;
#else
		apdu->ctx->cat_re.env = env;
		apdu->ctx->cat_re.env_len = env_len;
		apdu->rsp_len = sizeof(apdu->rsp) < USSD_RSP_MAX ? sizeof(apdu->rsp) : USSD_RSP_MAX;
		rc = ss_uicc_remote_cmd_receive_ussd(msg_len - hdr, msg + hdr, &apdu->rsp_len, apdu->rsp, &out,
						     apdu->ctx);
		apdu->ctx->cat_re.env = NULL;
		apdu->ctx->cat_re.env_len = 0;
		if (rc != 0)
			apdu->rsp_len = 0;
		/* the response packet in a concatenated USSD message */
		if (out)
			ss_uicc_ussd_tx(apdu->ctx, out);
#endif
	} else {
		rc = ss_cat_re_unformatted(apdu, SS_TK_EVENT_UNFORMATTED_USSD, env, env_len);
		if (rc == -ENOENT)
			rc = 0;
	}
	ss_memzero(msg, msg_len);
	ss_memzero(env, env_len);
	SS_FREE(msg);
	SS_FREE(env);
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

#define BTAG_GEO_REPORTING 0xDD

static ss_uicc_cat_geo_fn geo_fn;

void ss_uicc_cat_geo_set(ss_uicc_cat_geo_fn fn)
{
	geo_fn = fn;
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
	if (tag == BTAG_USSD_DOWNLOAD)
		return ussd_download(apdu, value, value_len);
	if (tag == BTAG_GEO_REPORTING && geo_fn) {
		int rc = geo_fn(apdu->ctx, value, value_len);

		if (rc != -ENOENT)
			return rc == SS_SW_OK ? 0 : rc;
	}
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
#ifndef CONFIG_DISABLE_SMS
	/* the card's BIP session goes on when the response was another's */
	ss_bip_poll(apdu->ctx);
#endif
	return 0;
}

/* EF.SMS (TS 31.102 4.2.25, TS 51.011 10.5.3) under DF.TELECOM or an ADF;
 * record status '03': received from the network, to be read */
#define FID_MF 0x3F00
#define FID_DF_TELECOM 0x7F10
#define FID_EF_SMS 0x6F3C
#define SMS_STATUS_MASK 0x07
#define SMS_STATUS_TO_BE_READ 0x03
#define TAG_DEV_ID 0x02
#define TAG_ADDRESS 0x06
#define TAG_AID 0x2F

void ss_uicc_cat_sms_update(struct ss_apdu *apdu)
{
#ifdef CONFIG_DISABLE_SMS
	(void)apdu;
#else
	struct ss_context *ctx = apdu->ctx;
	struct ss_lchan *lchan = apdu->lchan;
	bool unf = ss_cat_re_registered(SS_TK_EVENT_UNFORMATTED_SMS_PP_UPD);
	uint32_t fids[8], adf[8];
	uint8_t aid[16], *env = NULL, *env2 = NULL;
	struct ss_buf *rec = NULL, *tpdu = NULL, *unformatted = NULL;
	struct ss_apdu *tmp = NULL;
	struct ss_sm_hdr hdr;
	size_t aid_len = 0, alen, tpdu_len, env_len = 0, size, n, rsp_len = 0;
	uint8_t rsp[1], rec_no;
	int nf, na, hl;

	if (!lchan || (!unf && !ss_cat_re_registered(SS_TK_EVENT_FORMATTED_SMS_PP_UPD)))
		return;
	nf = ss_uicc_lchan_path_fids(&lchan->fs_path, fids, 8);
	if (nf < 2 || fids[nf - 1] != FID_EF_SMS)
		return;
	if (!(nf == 3 && fids[0] == FID_MF && fids[1] == FID_DF_TELECOM)) {
		/* EF.SMS of an ADF: its AID goes with the message */
		na = ss_uicc_lchan_path_fids(&lchan->adf_path, adf, 8);
		if (na < 1 || nf != na + 1 || memcmp(fids, adf, (size_t)na * sizeof(fids[0])) != 0)
			return;
		aid_len = ss_cat_re_adf_aid(lchan, aid);
		if (!aid_len)
			return;
	}
	/* absolute mode leaves the record pointer as it is (TS 102 221
	 * 11.1.6) */
	rec_no = ((apdu->hdr.p2 & 0x07) == 0x04 && apdu->hdr.p1) ? apdu->hdr.p1 : lchan->current_record;
	rec = ss_fs_read_file_record(&lchan->fs_path, rec_no);
	/* status, TS-Service-Centre-Address (length, TON/NPI, digits), TPDU */
	if (!rec || rec->len < 3 || (rec->data[0] & SMS_STATUS_MASK) != SMS_STATUS_TO_BE_READ)
		goto out;
	alen = rec->data[1];
	if (alen > 11 || 2 + alen >= rec->len)
		goto out;
	hl = ss_sms_hdr_decode(&hdr, rec->data + 2 + alen, rec->len - 2 - alen);
	if (hl < 0 || hdr.tp_mti != SMS_MTI_DELIVER)
		goto out;
	tpdu_len = (size_t)hl + ss_sms_ud_octets(hdr.u.sms_deliver.tp_dcs, hdr.u.sms_deliver.tp_udl);
	if (tpdu_len > rec->len - 2 - alen)
		goto out;

	/* the COMPREHENSION-TLVs of TS 31.130 6.2: device identities with
	 * the absolute record number and the record status, the address,
	 * the SMS TPDU, the AID of the ADF */
	size = 4 + 2 + alen + 3 + tpdu_len + 2 + aid_len;
	env = SS_ALLOC_N(size);
	tpdu = ss_buf_try_alloc(tpdu_len);
	if (!env || !tpdu)
		goto out;
	env[env_len++] = TAG_DEV_ID;
	env[env_len++] = 2;
	env[env_len++] = rec_no;
	env[env_len++] = rec->data[0];
	env[env_len++] = TAG_ADDRESS;
	env[env_len++] = (uint8_t)alen;
	memcpy(env + env_len, rec->data + 2, alen);
	env_len += alen;
	env[env_len++] = TS_101_220_IEI_SMS_TPDU;
	if (tpdu_len > 0x7F)
		env[env_len++] = 0x81;
	env[env_len++] = (uint8_t)tpdu_len;
	memcpy(env + env_len, rec->data + 2 + alen, tpdu_len);
	env_len += tpdu_len;
	if (aid_len) {
		env[env_len++] = TAG_AID;
		env[env_len++] = (uint8_t)aid_len;
		memcpy(env + env_len, aid, aid_len);
		env_len += aid_len;
	}
	memcpy(tpdu->data, rec->data + 2 + alen, tpdu_len);

	ctx->cat_re.env = env;
	ctx->cat_re.env_len = env_len;
	ss_uicc_sms_rx_ex(ctx, tpdu, &rsp_len, rsp, unf ? &unformatted : NULL, true);
	ctx->cat_re.env = NULL;
	ctx->cat_re.env_len = 0;
	if (unformatted) {
		size = env_len + unformatted->len + 4;
		env2 = SS_ALLOC_N(size);
		tmp = SS_ALLOC(struct ss_apdu);
		if (!env2 || !tmp)
			goto out;
		n = ss_cat_re_env_replace(env2, size, env, env_len, TS_101_220_IEI_SMS_TPDU, unformatted->data,
					  unformatted->len);
		/* the UPDATE RECORD keeps its own response */
		memset(tmp, 0, sizeof(*tmp));
		tmp->ctx = ctx;
		tmp->lchan = lchan;
		if (n)
			ss_cat_re_unformatted(tmp, SS_TK_EVENT_UNFORMATTED_SMS_PP_UPD, env2, n);
	}
out:
	SS_FREE(tmp);
	SS_FREE(env2);
	SS_FREE(env);
	ss_buf_free(unformatted);
	ss_buf_free(tpdu);
	ss_buf_free(rec);
#endif
}
