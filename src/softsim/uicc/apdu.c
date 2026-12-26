/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Command APDUs, see apdu.h.
 */

#include <string.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "apdu.h"
#include "context.h"
#include "uicc_lchan.h"

struct ss_apdu *ss_apdu_new(struct ss_context *ctx)
{
	struct ss_apdu *apdu = SS_ALLOC(struct ss_apdu);

	memset(apdu, 0, sizeof(*apdu));
	apdu->ctx = ctx;
	return apdu;
}

void ss_apdu_free(struct ss_apdu *apdu)
{
	if (!apdu)
		return;
	if (apdu->ext_cmd)
		SS_FREE(apdu->ext_cmd);
	if (apdu->ext_rsp)
		SS_FREE(apdu->ext_rsp);
	SS_FREE(apdu);
}

/* Whether the response of the APDU is to be kept for GET RESPONSE: data
 * announced with '61xx' (TS 102 221 12.1.1), or data that came with a
 * '62xx'/'63xx' warning (7.3.1.1.4) */
static bool keep_for_get_response(const struct ss_apdu *apdu)
{
	uint8_t sw1 = apdu->sw >> 8;

	/* '9FXX' and '9EXX' of the GSM interface (TS 51.011 9.4.1) too */
	return sw1 == 0x61 || sw1 == 0x9F || sw1 == 0x9E || ((sw1 == 0x62 || sw1 == 0x63) && apdu->rsp_len);
}

void ss_apdu_toss(struct ss_apdu *apdu)
{
	struct ss_lchan *lchan = apdu->lchan;

	/* no channel: nothing can fetch it, and it breaks the chain between a
	 * command and its GET RESPONSE on the basic channel (TS 102 221
	 * 12.1.1) */
	if (!lchan) {
		ss_apdu_free(apdu->ctx->lchan.last_apdu);
		apdu->ctx->lchan.last_apdu = NULL;
		ss_apdu_free(apdu);
		return;
	}
	/* a GET RESPONSE answered '6Cxx' keeps the earlier response */
	if (lchan->last_apdu_keep) {
		ss_apdu_free(apdu);
		return;
	}
	ss_apdu_free(lchan->last_apdu);
	lchan->last_apdu = NULL;
	if (keep_for_get_response(apdu))
		lchan->last_apdu = apdu;
	else
		ss_apdu_free(apdu);
}

static uint16_t be16(const uint8_t *p)
{
	return (uint16_t)(p[0] << 8 | p[1]);
}

/* Length of a request after the header:
 *   0                 case 1
 *   1                 case 2, Le (00 = 256)
 *   1 + Lc            case 3
 *   1 + Lc + 1        case 4, Le (00 = 256)
 *   3 (00 Le Le)      case 2 extended (0000 = 65535, the largest Le held)
 *   3 + Lc            case 3 extended (00 Lc Lc)
 *   3 + Lc + 1..3     case 4 extended, the last two bytes are Le (one byte
 *                     tolerated)
 * A body that fits none of these is malformed. */
void ss_apdu_parse_exhaustive(struct ss_apdu *apdu, uint8_t *buffer, size_t len)
{
	const uint8_t *data = NULL;
	size_t body, avail;
	uint16_t lc = 0, le = 0, used;
	uint8_t le_bytes;

	if (len < APDU_HEADER_SIZE) {
		SS_LOGP(SAPDU, LERROR, "APDU of %zu bytes shorter than the header\n", len);
		apdu->lc = 0;
		apdu->le = 0;
		apdu->processed_bytes = 0;
		apdu->malformed = true;
		return;
	}
	memcpy(&apdu->hdr, buffer, APDU_HEADER_SIZE);
	apdu->hdr.p3 = 0;
	body = len - APDU_HEADER_SIZE;
	used = (uint16_t)len;

	if (body == 0) {
		apdu->processed_bytes = APDU_HEADER_SIZE;
		return;
	}
	if (body == 1) {
		le = buffer[4] ? buffer[4] : 256;
	} else if (buffer[4] == 0) {
		/* extended length */
		apdu->extended = true;
		if (body == 3) {
			le = be16(buffer + 5) ? be16(buffer + 5) : 0xFFFF;
			apdu->ne = be16(buffer + 5) ? be16(buffer + 5) : 65536;
		} else if (body < 3) {
			apdu->malformed = true;
		} else {
			lc = be16(buffer + 5);
			data = buffer + 7;
			if (body != 3u + lc) {
				le_bytes = (uint8_t)(body - 3u - lc);
				if (le_bytes == 1) {
					le = buffer[len - 1];
				} else if (le_bytes == 2 || le_bytes == 3) {
					le = be16(buffer + len - 2);
					apdu->ne = le ? le : 65536;
					le = le ? le : 0xFFFF;
				} else {
					apdu->malformed = true;
				}
			}
		}
	} else {
		lc = buffer[4];
		data = buffer + 5;
		if (body != 1u + lc) {
			/* case 4: Le is the last byte; with more bytes behind (a
			 * script of remote commands) the command ends after it */
			le = buffer[len - 1] ? buffer[len - 1] : 256;
			apdu->hdr.p3 = (uint8_t)lc;
			used = (uint16_t)(APDU_HEADER_SIZE + 1u + lc + 1u);
		}
	}

	/* Lc comes from outside: it must fit the request and apdu->cmd, or
	 * for an extended Lc of more than 256 bytes ext_cmd */
	if (lc) {
		avail = len - (size_t)(data - buffer);
		if (lc <= avail && lc > sizeof(apdu->cmd) && apdu->extended && lc <= SS_APDU_EXT_MAX &&
		    !apdu->malformed) {
			apdu->ext_cmd = SS_ALLOC_N(lc);
			if (apdu->ext_cmd) {
				memcpy(apdu->ext_cmd, data, lc);
				apdu->ext_lc = lc;
				apdu->le = le;
				apdu->processed_bytes = used;
				apdu->lc = 0;
				return;
			}
		}
		if (lc > avail || lc > sizeof(apdu->cmd)) {
			SS_LOGP(SAPDU, LERROR, "Lc %u does not fit the APDU of %zu bytes\n", lc, len);
			lc = 0;
			apdu->hdr.p3 = 0;
			used = (uint16_t)len;
			apdu->malformed = true;
		}
	}
	apdu->lc = lc;
	apdu->le = le;
	apdu->processed_bytes = used;
	if (lc)
		memcpy(apdu->cmd, data, lc);
}
