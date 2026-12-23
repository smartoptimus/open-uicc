/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The System Tag blocks of OTASP on the CSIM (C.S0016-D 3.3.1.19, 3.3.1.20,
 * 3.3.9, 3.5.10, 3.5.11, 4.5.9; C.S0023-D 4.5.21, 4.5.22): the home system
 * tag and the group tag, specific tag and call prompt lists of EF.HOME_TAG,
 * EF.GROUP_TAG, EF.SPECIFIC_TAG and EF.CALL_PROMPT (C.S0065 5.2.75 to
 * 5.2.78). The lists come in segments, one list at a time, and are checked
 * with their CRC (3.5.11.1) when the last segment arrives; COMMIT writes
 * them.
 */

#include <string.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "apdu.h"
#include "sw.h"
#include "uicc_csim_i.h"
#include "utils.h"

#define EF_HOME_TAG 0x6F70
#define EF_GROUP_TAG 0x6F71
#define EF_SPECIFIC_TAG 0x6F72
#define EF_CALL_PROMPT 0x6F73

/* Result codes (C.S0016 table 3.5.1.2-1) */
#define RC_OK 0x00
#define RC_SIZE 0x02
#define RC_UNKNOWN 0x01
#define RC_BLOCK_ID 0x07
#define RC_CRC 0x09
#define RC_LOCKED 0x0A
#define RC_TAG_BLOCK 0x2A
#define RC_TAG_FORMAT 0x2B

/* Configuration blocks (table 3.5.10-1) */
enum { CFG_HOME, CFG_GROUP_DIM, CFG_GROUP, CFG_SPEC_DIM, CFG_SPEC, CFG_PROMPT_DIM, CFG_PROMPT };
/* Download blocks (table 4.5.9-1) */
enum { DL_HOME, DL_GROUP, DL_SPEC, DL_PROMPT };
#define TAG_NONE 0x7F

struct ss_csim_lists {
	/* the home system tag */
	bool home_ok;
	uint8_t home[2 + 31];
	size_t home_len;
	/* the list being downloaded (SYS_TAG_BLOCK_ID_CURRENT) */
	uint8_t block;
	uint8_t *buf;
	size_t cap, len;
	bool done;
};

static uint16_t list_fid(uint8_t dl_block)
{
	return dl_block == DL_GROUP ? EF_GROUP_TAG : dl_block == DL_SPEC ? EF_SPECIFIC_TAG : EF_CALL_PROMPT;
}

void ss_csim_lists_free(struct ss_csim_lists **l)
{
	if (!*l)
		return;
	if ((*l)->buf) {
		ss_memzero((*l)->buf, (*l)->cap);
		SS_FREE((*l)->buf);
	}
	ss_memzero(*l, sizeof(**l));
	SS_FREE(*l);
	*l = NULL;
}

static void discard(struct ss_csim_lists *l)
{
	if (l->buf)
		memset(l->buf, 0, l->cap);
	l->len = 0;
	l->done = false;
	l->block = TAG_NONE;
}

/* ------------------------------------------------------------------------
 * SYSTEM TAG CONFIGURATION REQUEST: Block ID, Result Code, Block Length,
 * Param Data
 * ---------------------------------------------------------------------- */

/* The list of an EF (its size field, 0 for none), the EF size into *cap */
static uint8_t *read_list(const struct ss_lchan *lchan, uint16_t fid, size_t *size, size_t *cap)
{
	int n = ss_csim_ef_size(lchan, fid);
	uint8_t *buf;

	*size = *cap = 0;
	if (n <= 0)
		return NULL;
	buf = SS_ALLOC_N((size_t)n);
	if (!buf)
		return NULL;
	if (ss_csim_ef_read(lchan, false, fid, buf, (size_t)n) != n) {
		SS_FREE(buf);
		return NULL;
	}
	*cap = (size_t)n;
	if (n >= 2)
		*size = (size_t)buf[0] << 8 | buf[1];
	if (*size > *cap || *size < 7)
		*size = 0;
	return buf;
}

static int configuration_block(struct ss_apdu *apdu, uint8_t block, uint8_t *out, uint8_t *rc)
{
	const size_t offset = (size_t)apdu->cmd[1] << 8 | apdu->cmd[2];
	size_t max = apdu->cmd[3], size, cap, n;
	uint8_t *buf;
	uint16_t fid;
	int len = 0;

	*rc = RC_OK;
	if (block == CFG_HOME) {
		uint8_t h[2 + 31];
		int got = ss_csim_ef_read(apdu->lchan, false, EF_HOME_TAG, h, sizeof(h));

		/* TAG_LEN: bits 12..16 */
		if (got < 2 || 2 + (h[1] & 0x1F) > got) {
			*rc = RC_BLOCK_ID;
			return 0;
		}
		len = 2 + (h[1] & 0x1F);
		memcpy(out, h, (size_t)len);
		return len;
	}
	if (block > CFG_PROMPT) {
		*rc = RC_BLOCK_ID;
		return 0;
	}
	fid = block <= CFG_GROUP ? EF_GROUP_TAG : block <= CFG_SPEC ? EF_SPECIFIC_TAG : EF_CALL_PROMPT;
	buf = read_list(apdu->lchan, fid, &size, &cap);
	if (!buf) {
		*rc = RC_BLOCK_ID;
		return 0;
	}
	if (block == CFG_GROUP_DIM || block == CFG_SPEC_DIM || block == CFG_PROMPT_DIM) {
		/* MAX, CUR, the identifier, CUR_TAG_P_REV, the number of records
		 * (8 bits; 14 and 2 reserved for the specific tags) */
		out[0] = (uint8_t)(cap >> 8);
		out[1] = (uint8_t)cap;
		out[2] = (uint8_t)(size >> 8);
		out[3] = (uint8_t)size;
		memcpy(out + 4, size ? buf + 2 : (const uint8_t *)"\0\0\0", 3);
		if (block == CFG_GROUP_DIM) {
			out[7] = size ? buf[6] : 0;
			len = 8;
		} else if (block == CFG_SPEC_DIM) {
			out[7] = size ? buf[6] : 0;
			out[8] = size ? (uint8_t)(buf[7] & 0xFC) : 0;
			len = 9;
		} else {
			/* NUM_CALL_PRMPT_RECS: 8 bits here, 14 in the list */
			const unsigned num = size ? (unsigned)buf[6] << 6 | buf[7] >> 2 : 0;

			out[7] = num > 0xFF ? 0xFF : (uint8_t)num;
			len = 8;
		}
	} else {
		/* CUR_TAG_P_REV, RESERVED, LAST_SEGMENT, SEGMENT_OFFSET,
		 * SEGMENT_SIZE, SEGMENT_DATA */
		if (max > 247)
			max = 247;
		out[0] = size ? buf[4] : 0;
		out[1] = 0;
		out[2] = (uint8_t)(offset >> 8);
		out[3] = (uint8_t)offset;
		out[4] = 0;
		len = 5;
		if (offset >= size) {
			*rc = RC_SIZE;
		} else {
			n = size - offset < max ? size - offset : max;
			memcpy(out + 5, buf + offset, n);
			out[1] = offset + n == size ? 0x01 : 0x00;
			out[4] = (uint8_t)n;
			len += (int)n;
		}
	}
	SS_FREE(buf);
	return len;
}

int ss_csim_tag_configuration(struct ss_apdu *apdu, struct ss_csim_otasp *o)
{
	const uint8_t block = apdu->cmd[0];
	uint8_t rc;
	int len = 0, sw;

	apdu->rsp[0] = block;
	if (ss_csim_otasp_locked(o, apdu->lchan)) {
		rc = RC_LOCKED;
	} else {
		len = configuration_block(apdu, block, apdu->rsp + 3, &rc);
		if (rc != RC_OK && !(rc == RC_SIZE && (block == CFG_GROUP || block == CFG_SPEC || block == CFG_PROMPT)))
			len = 0;
	}
	apdu->rsp[1] = rc;
	apdu->rsp[2] = (uint8_t)len;
	sw = ss_csim_otasp_crypt(o, block, false, apdu->rsp + 3, (size_t)len);
	if (sw)
		return sw;
	apdu->rsp_len = 3 + (size_t)len;
	return 0;
}

/* ------------------------------------------------------------------------
 * SYSTEM TAG DOWNLOAD REQUEST: Block ID, Result Code, Segment Offset and
 * Size for the lists
 * ---------------------------------------------------------------------- */

static uint8_t download_list(const struct ss_lchan *lchan, struct ss_csim_lists *l, uint8_t block, const uint8_t *d,
			     size_t len)
{
	size_t offset, size, cap, total;
	int n;

	/* CUR_TAG_P_REV, RESERVED, LAST_SEGMENT, SEGMENT_OFFSET, SEGMENT_SIZE,
	 * SEGMENT_DATA */
	if (len < 5 || len != 5u + d[4])
		return RC_SIZE;
	if (l->block != TAG_NONE && l->block != block) {
		discard(l);
		return RC_TAG_BLOCK;
	}
	l->block = block;
	n = ss_csim_ef_size(lchan, list_fid(block));
	cap = n > 0 ? (size_t)n : 0;
	if (!l->buf || l->cap != cap) {
		if (l->buf) {
			ss_memzero(l->buf, l->cap);
			SS_FREE(l->buf);
		}
		l->buf = cap ? SS_ALLOC_N(cap) : NULL;
		l->cap = l->buf ? cap : 0;
		l->len = 0;
		if (l->buf)
			memset(l->buf, 0, cap);
	}
	offset = (size_t)d[2] << 8 | d[3];
	size = d[4];
	if (!l->buf || offset + size > l->cap)
		return RC_TAG_FORMAT;
	memcpy(l->buf + offset, d + 5, size);
	if (offset + size > l->len)
		l->len = offset + size;
	l->done = false;
	if (!(d[1] & 0x01))
		return RC_OK;
	/* the last segment: the list size and its CRC */
	total = offset + size;
	if (total < 7 || ((size_t)l->buf[0] << 8 | l->buf[1]) != total ||
	    ss_csim_crc16(l->buf, total - 2) != (uint16_t)(l->buf[total - 2] << 8 | l->buf[total - 1])) {
		discard(l);
		return RC_CRC;
	}
	l->len = total;
	l->done = true;
	return RC_OK;
}

int ss_csim_tag_download(struct ss_apdu *apdu, struct ss_csim_lists **lp, uint8_t block, uint8_t *d, size_t len)
{
	struct ss_csim_lists *l;
	uint8_t rc;

	if (!*lp) {
		*lp = SS_ALLOC(struct ss_csim_lists);
		if (!*lp)
			return SS_SW_ERR_MEMORY;
		memset(*lp, 0, sizeof(**lp));
		(*lp)->block = TAG_NONE;
	}
	l = *lp;
	apdu->rsp[0] = block;
	apdu->rsp_len = 2;
	if (block == DL_HOME) {
		/* RESERVED, TAG_ENCODING, TAG_LEN, TAG: kept as the home tag of
		 * EF.HOME_TAG without a call prompt */
		int size = ss_csim_ef_size(apdu->lchan, EF_HOME_TAG);

		if (len < 2 || len != 2u + (d[1] & 0x1F) || size < (int)len || len > sizeof(l->home)) {
			rc = RC_SIZE;
		} else {
			memcpy(l->home, d, len);
			l->home[0] &= 0x03;
			l->home_len = len;
			l->home_ok = true;
			rc = RC_OK;
		}
		apdu->rsp[1] = rc;
		return 0;
	}
	if (block > DL_PROMPT) {
		apdu->rsp[1] = RC_BLOCK_ID;
		return 0;
	}
	rc = download_list(apdu->lchan, l, block, d, len);
	apdu->rsp[1] = rc;
	apdu->rsp[2] = rc == RC_TAG_BLOCK || len < 5 ? 0 : d[2];
	apdu->rsp[3] = rc == RC_TAG_BLOCK || len < 5 ? 0 : d[3];
	apdu->rsp[4] = rc == RC_TAG_BLOCK || len < 5 ? 0 : d[4];
	apdu->rsp_len = 5;
	return 0;
}

int ss_csim_lists_commit(const struct ss_lchan *lchan, struct ss_csim_lists *l)
{
	if (!l)
		return 0;
	if (l->home_ok) {
		uint8_t buf[64] = { 0 };
		int size = ss_csim_ef_size(lchan, EF_HOME_TAG);

		if (size < (int)l->home_len || size > (int)sizeof(buf))
			return -1;
		memcpy(buf, l->home, l->home_len);
		if (ss_csim_ef_write(lchan, false, EF_HOME_TAG, 0, buf, (size_t)size) < 0)
			return -1;
	}
	if (l->done) {
		memset(l->buf + l->len, 0, l->cap - l->len);
		if (ss_csim_ef_write(lchan, false, list_fid(l->block), 0, l->buf, l->cap) < 0)
			return -1;
	}
	return 0;
}
