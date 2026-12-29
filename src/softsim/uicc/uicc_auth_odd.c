/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * AUTHENTICATE with the ODD instruction code (ETSI TS 102 221 11.1.16;
 * 3GPP TS 31.102 7.1.2, TS 31.103 7.1.2): in a DF_EAP the EAP client
 * (uicc_eap.c); in ADF.USIM or ADF.ISIM the security contexts with TLV
 * encapsulated data, Local Key Establishment ('73') and MBMS ('53').
 *
 * The authentication data come in blocks (P1 b8 first block, b7
 * retransmission), the command runs at the first block of the response
 * data (P1 b6), which go out in blocks too: '63F1' more data expected,
 * '62F3' the data complete, '62F1' more response data.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "apdu.h"
#include "command.h"
#include "sw.h"
#include "uicc_auth.h"
#include "uicc_auth_odd.h"
#include "uicc_eap.h"
#include "uicc_lchan.h"
#include "utils.h"
#include "uicc_lke.h"
#include "uicc_mbms.h"

#define SW_MORE_DATA_EXPECTED 0x63F1
#define SW_DATA_COMPLETE 0x62F3
#define SW_MORE_DATA 0x62F1

#define ODD_MAX 600

struct ss_uicc_auth_odd {
	uint8_t p2;
	uint8_t tag;
	uint8_t in[ODD_MAX];
	size_t in_len, in_need, in_last_block;
	bool in_complete, in_first_last;
	uint8_t out[ODD_MAX + 4];
	size_t out_len, out_pos, out_last_block;
};

void ss_uicc_auth_odd_free(struct ss_lchan *lchan)
{
	if (!lchan->auth_odd)
		return;
	ss_memzero(lchan->auth_odd, sizeof(*lchan->auth_odd));
	SS_FREE(lchan->auth_odd);
	lchan->auth_odd = NULL;
}

static void out_block(struct ss_apdu *apdu, struct ss_uicc_auth_odd *o, size_t max)
{
	size_t n = o->out_len - o->out_pos;

	if (n > max)
		n = max;
	memcpy(apdu->rsp, o->out + o->out_pos, n);
	apdu->rsp_len = n;
	o->out_last_block = o->out_pos;
	o->out_pos += n;
	apdu->sw = o->out_pos < o->out_len ? SW_MORE_DATA : SS_SW_OK;
}

/* BER length at d (n bytes): its value to *len, the bytes it takes, 0 for
 * a wrong one */
static size_t ber_len(const uint8_t *d, size_t n, size_t *len)
{
	if (n >= 1 && d[0] < 0x80) {
		*len = d[0];
		return 1;
	}
	if (n >= 2 && d[0] == 0x81) {
		*len = d[1];
		return 2;
	}
	if (n >= 3 && d[0] == 0x82) {
		*len = (size_t)(d[1] << 8 | d[2]);
		return 3;
	}
	return 0;
}

int ss_uicc_auth_cmd_authenticate_odd(struct ss_apdu *apdu)
{
	struct ss_uicc_auth_odd *o;
	uint8_t p1 = apdu->hdr.p1 & 0xE0, tag;
	int app;
	size_t hdr, need;
	uint16_t sw;
	int rc;

	/* the EAP client of the current DF (TS 102 310 6.1) */
	if (ss_uicc_eap_current(apdu->lchan, NULL))
		return ss_uicc_eap_cmd_authenticate_odd(apdu);

	apdu->rsp_len = 0;
	if ((apdu->hdr.p1 & 0x1F) || !(apdu->hdr.p2 & 0x80) || (apdu->hdr.p2 & 0x78)) {
		apdu->sw = SS_SW_ERR_P1P2;
		return 0;
	}
	rc = ss_uicc_auth_app(apdu->lchan, &app);
	if (rc) {
		apdu->sw = (uint16_t)rc;
		return 0;
	}
	tag = ss_uicc_auth_odd_context(apdu->lchan, app, apdu->hdr.p2 & 0x07, &sw);
	if (!tag) {
		apdu->sw = sw;
		return 0;
	}
	o = apdu->lchan->auth_odd;
	if (p1 == 0x80 || !o) {
		if (!o) {
			o = SS_ALLOC(*o);
			if (!o) {
				apdu->sw = SS_SW_ERR_MEMORY;
				return 0;
			}
			memset(o, 0, sizeof(*o));
			apdu->lchan->auth_odd = o;
		}
	}
	/* another context: the transfer starts again */
	if (o->p2 != apdu->hdr.p2 && p1 != 0x80) {
		apdu->sw = SS_SW_ERR_CONDITIONS;
		return 0;
	}
	/* a retransmitted first block is a first block again */
	if (p1 == 0x40 && o->in_first_last)
		p1 = 0x80;
	switch (p1) {
	case 0x80:
		/* first block of the authentication data: tag, length */
		o->p2 = apdu->hdr.p2;
		o->tag = tag;
		o->in_len = 0;
		o->in_complete = false;
		o->out_len = o->out_pos = 0;
		hdr = apdu->lc >= 2 && apdu->cmd[0] == tag ? ber_len(apdu->cmd + 1, apdu->lc - 1, &need) : 0;
		if (!hdr) {
			apdu->sw = SS_SW_ERR_DATA;
			return 0;
		}
		hdr++;
		if (need > sizeof(o->in) || apdu->lc - hdr > need) {
			apdu->sw = need > sizeof(o->in) ? SS_SW_ERR_MEMORY : SS_SW_ERR_DATA;
			return 0;
		}
		o->in_need = need;
		o->in_last_block = 0;
		o->in_first_last = true;
		memcpy(o->in, apdu->cmd + hdr, apdu->lc - hdr);
		o->in_len = apdu->lc - hdr;
		break;
	case 0x00:
	case 0x40:
		/* next block, or the previous one again */
		if (!o->in_need || (o->in_complete && p1 == 0x00)) {
			apdu->sw = SS_SW_ERR_CONDITIONS;
			return 0;
		}
		if (p1 == 0x40)
			o->in_len = o->in_last_block;
		o->in_first_last = false;
		o->in_complete = false;
		if (apdu->lc > o->in_need - o->in_len) {
			apdu->sw = SS_SW_ERR_DATA;
			return 0;
		}
		o->in_last_block = o->in_len;
		memcpy(o->in + o->in_len, apdu->cmd, apdu->lc);
		o->in_len += apdu->lc;
		break;
	case 0xA0: {
		size_t n, h;

		/* first block of the response: the command runs */
		if (!o->in_complete) {
			apdu->sw = SS_SW_ERR_CONDITIONS;
			return 0;
		}
		o->in_complete = false;
		o->in_need = 0;
		n = ODD_MAX;
		sw = ss_uicc_auth_odd_run(apdu->lchan, app, o->p2 & 0x07, o->in, o->in_len, o->out + 4, &n);
		ss_memzero(o->in, sizeof(o->in));
		if (sw != SS_SW_OK) {
			o->out_len = 0;
			apdu->sw = sw;
			return 0;
		}
		/* the response in its data object */
		h = n < 0x80 ? 2 : n < 0x100 ? 3 : 4;
		memmove(o->out + h, o->out + 4, n);
		o->out[0] = o->tag;
		if (h == 2) {
			o->out[1] = (uint8_t)n;
		} else if (h == 3) {
			o->out[1] = 0x81;
			o->out[2] = (uint8_t)n;
		} else {
			o->out[1] = 0x82;
			o->out[2] = (uint8_t)(n >> 8);
			o->out[3] = (uint8_t)n;
		}
		o->out_len = n + h;
		o->out_pos = 0;
		out_block(apdu, o, apdu->le ? apdu->le : sizeof(apdu->rsp));
		return 0;
	}
	case 0x20:
	case 0x60:
		/* next block of the response, or the previous one again */
		if (p1 == 0x60 && o->out_len)
			o->out_pos = o->out_last_block;
		if (o->out_pos >= o->out_len) {
			apdu->sw = SS_SW_ERR_CONDITIONS;
			return 0;
		}
		out_block(apdu, o, apdu->le ? apdu->le : sizeof(apdu->rsp));
		return 0;
	default:
		apdu->sw = SS_SW_ERR_P1P2;
		return 0;
	}
	if (o->in_len == o->in_need) {
		o->in_complete = true;
		apdu->sw = SW_DATA_COMPLETE;
	} else {
		apdu->sw = SW_MORE_DATA_EXPECTED;
	}
	return 0;
}

enum ss_command_case ss_uicc_auth_odd_case(const struct ss_apdu *apdu)
{
	/* b6: authentication response data */
	return (apdu->hdr.p1 & 0x20) ? SS_COMMAND_CASE_2 : SS_COMMAND_CASE_3;
}

uint16_t ss_uicc_auth_odd_run(const struct ss_lchan *lchan, int app, uint8_t context, const uint8_t *in, size_t in_len,
			      uint8_t *out, size_t *out_len)
{
	switch (context) {
	case SS_AUTH_CTX_LKE:
		return ss_uicc_lke_run(lchan, app, in, in_len, out, out_len);
	case SS_AUTH_CTX_MBMS:
		return ss_uicc_mbms_run(lchan, in, in_len, out, out_len);
	default:
		return SS_SW_ERR_AUTH_CONTEXT;
	}
}
