/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The MMS and MMSS blocks of OTASP on the CSIM (C.S0016-D 3.3.1.22 to
 * 3.3.1.25, 3.5.12, 3.5.13, 3.5.14, 4.5.10, 4.5.11; C.S0023-D 4.5.19, 4.5.20;
 * C.S0065-C 9.4.2.4, 9.4.2.5).
 *
 * MMS: the URIs of the MMS Relay/Server are those of the sets of MMS issuer
 * connectivity parameters in EF.MMSICP (C.S0065 5.2.66), the MMS URI entry
 * index the number of the set from 0. A URI downloaded for the index after
 * the last set starts a new set of the WAP implementation.
 *
 * MMSS: the mode settings and the two lists in DF.MMSS of DF.TELECOM
 * (C.S0074-B 3.1): EF.MLPL, EF.MSPL, EF.MMSSMODE. The lists come in
 * segments and are checked with their size and CRC (3.5.14.1) when the last
 * segment arrives. The card keeps no WLAN parameters (no EF holds them).
 */

#include <string.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "apdu.h"
#include "fs.h"
#include "sw.h"
#include "uicc_csim_i.h"
#include "utils.h"

#define EF_MMSICP 0x6F67
#define DF_TELECOM 0x7F10
#define DF_MMSS 0x5F3C
#define EF_MLPL 0x4F20
#define EF_MSPL 0x4F21
#define EF_MMSSMODE 0x4F22

/* Result codes (C.S0016 table 3.5.1.2-1) */
#define RC_OK 0x00
#define RC_UNKNOWN 0x01
#define RC_SIZE 0x02
#define RC_INVALID 0x04
#define RC_BLOCK_ID 0x07
#define RC_CRC 0x09
#define RC_LOCKED 0x0A
#define RC_NUM_MMS_URI 0x2C
#define RC_MMS_URI_LENGTH 0x2D
#define RC_MMS_URI 0x2E
#define RC_MLPL_LENGTH 0x34
#define RC_MSPL_LENGTH 0x35

#define BLOCK_MAX 253

/* MMS blocks (tables 3.5.12-1, 4.5.10-1) */
enum { MMS_URI, MMS_URI_CAPABILITY };
/* The MMS URIs the card takes: up to 4, of up to 100 octets */
#define MMS_URI_NUM 4
#define MMS_URI_LEN 100
/* The MMS Implementation of a new set: WAP (TS 31.102 4.4.4.2) */
#define MMS_WAP 0x01

/* MMSS configuration blocks (table 3.5.13-1) and download blocks (table
 * 4.5.11-1) */
enum { MMSS_CFG_AIR_INT, MMSS_CFG_MODE, MMSS_CFG_MLPL, MMSS_CFG_MSPL };
enum { MMSS_DL_MODE, MMSS_DL_MLPL, MMSS_DL_MSPL };

struct uri {
	uint8_t idx, len;
	uint8_t v[MMS_URI_LEN];
};

struct mlist {
	uint8_t *buf;
	size_t cap, len;
	bool done;
};

struct ss_csim_mms {
	/* MMS URIs by their index */
	struct uri uri[16];
	size_t n_uri;
	/* MMSS: the mode, MLPL and MSPL */
	bool mode_set;
	uint8_t mode;
	struct mlist list[2];
};

static struct ss_csim_mms *state(struct ss_csim_mms **m)
{
	if (!*m) {
		*m = SS_ALLOC(struct ss_csim_mms);
		if (*m)
			memset(*m, 0, sizeof(**m));
	}
	return *m;
}

void ss_csim_mms_free(struct ss_csim_mms **m)
{
	unsigned int i;

	if (!*m)
		return;
	for (i = 0; i < 2; i++)
		if ((*m)->list[i].buf)
			SS_FREE((*m)->list[i].buf);
	ss_memzero(*m, sizeof(**m));
	SS_FREE(*m);
	*m = NULL;
}

/* ------------------------------------------------------------------------
 * EF.MMSICP: the sets of MMS issuer connectivity parameters
 * ---------------------------------------------------------------------- */

/* A BER-TLV of buf at *pos: its tag, value offset and length; false at the
 * end of the objects (padding or a broken one) */
static bool tlv_next(const uint8_t *buf, size_t len, size_t *pos, uint8_t *tag, size_t *voff, size_t *vlen)
{
	size_t p = *pos, l;

	if (p + 2 > len || buf[p] == 0xFF || buf[p] == 0x00)
		return false;
	*tag = buf[p++];
	l = buf[p++];
	if (l == 0x81) {
		if (p + 1 > len)
			return false;
		l = buf[p++];
	} else if (l == 0x82) {
		if (p + 2 > len)
			return false;
		l = (size_t)buf[p] << 8 | buf[p + 1];
		p += 2;
	} else if (l > 0x7F) {
		return false;
	}
	if (p + l > len)
		return false;
	*voff = p;
	*vlen = l;
	*pos = p + l;
	return true;
}

static size_t tl_put(uint8_t *out, uint8_t tag, size_t len)
{
	out[0] = tag;
	if (len < 0x80) {
		out[1] = (uint8_t)len;
		return 2;
	}
	if (len < 0x100) {
		out[1] = 0x81;
		out[2] = (uint8_t)len;
		return 3;
	}
	out[1] = 0x82;
	out[2] = (uint8_t)(len >> 8);
	out[3] = (uint8_t)len;
	return 4;
}

/* The EF into *buf (*len its size); -1 without it */
static int icp_read(const struct ss_lchan *lchan, uint8_t **buf, size_t *len)
{
	int size = ss_csim_ef_size(lchan, EF_MMSICP);

	*buf = NULL;
	if (size <= 0)
		return -1;
	*buf = SS_ALLOC_N((size_t)size);
	if (!*buf)
		return -1;
	if (ss_csim_ef_read(lchan, false, EF_MMSICP, *buf, (size_t)size) != size) {
		SS_FREE(*buf);
		*buf = NULL;
		return -1;
	}
	*len = (size_t)size;
	return 0;
}

/* The sets of the EF: their number; the URI of set i (tag '81') into *uri */
static size_t icp_sets(const uint8_t *buf, size_t len, size_t want, const uint8_t **uri, size_t *uri_len)
{
	size_t pos = 0, voff, vlen, n = 0, p, o, l;
	uint8_t tag, t;

	while (tlv_next(buf, len, &pos, &tag, &voff, &vlen) && tag == 0xAB) {
		if (n == want && uri) {
			*uri = NULL;
			*uri_len = 0;
			p = voff;
			while (tlv_next(buf, voff + vlen, &p, &t, &o, &l))
				if (t == 0x81) {
					*uri = buf + o;
					*uri_len = l;
				}
		}
		n++;
	}
	return n;
}

/* ------------------------------------------------------------------------
 * MMS CONFIGURATION REQUEST: Block ID, Block Length, Result Code, Param
 * Data; MMS DOWNLOAD REQUEST: Block ID, Result Code
 * ---------------------------------------------------------------------- */

static int mms_uris(const struct ss_lchan *lchan, uint8_t *out)
{
	struct ss_bits w = { out, BLOCK_MAX, 0, false };
	uint8_t *buf;
	const uint8_t *uri;
	size_t len, n, i, ul, num = 0, k;

	if (icp_read(lchan, &buf, &len) < 0)
		return -1;
	n = icp_sets(buf, len, (size_t)-1, NULL, NULL);
	memset(out, 0, BLOCK_MAX);
	ss_bits_put(&w, 0, 4);
	for (i = 0; i < n && i < 16; i++) {
		icp_sets(buf, len, i, &uri, &ul);
		/* the URIs that fit, in the order of the sets */
		if (!uri || ul > 0xFF || w.pos + 12 + 8 * ul + 7 > 8 * BLOCK_MAX)
			continue;
		ss_bits_put(&w, (uint32_t)i, 4);
		ss_bits_put(&w, (uint32_t)ul, 8);
		for (k = 0; k < ul; k++)
			ss_bits_put(&w, uri[k], 8);
		num++;
	}
	out[0] = (uint8_t)(out[0] | num << 4);
	SS_FREE(buf);
	return (int)((w.pos + 7) / 8);
}

int ss_csim_mms_configuration(struct ss_apdu *apdu, struct ss_csim_otasp *o)
{
	const uint8_t block = apdu->cmd[0];
	uint8_t rc = RC_OK, *out = apdu->rsp + 3;
	int len = 0, sw;

	if (ss_csim_otasp_locked(o, apdu->lchan)) {
		rc = RC_LOCKED;
	} else if (ss_csim_ef_size(apdu->lchan, EF_MMSICP) <= 0 || block > MMS_URI_CAPABILITY) {
		rc = RC_BLOCK_ID;
	} else if (block == MMS_URI_CAPABILITY) {
		/* MAX_NUM_MMS_URI, MAX_MMS_URI_LENGTH, RESERVED */
		out[0] = (uint8_t)(MMS_URI_NUM << 4 | MMS_URI_LEN >> 4);
		out[1] = (uint8_t)(MMS_URI_LEN << 4);
		out[2] = 0;
		len = 3;
	} else if ((len = mms_uris(apdu->lchan, out)) < 0) {
		len = 0;
		rc = RC_UNKNOWN;
	}
	apdu->rsp[0] = block;
	apdu->rsp[1] = (uint8_t)len;
	apdu->rsp[2] = rc;
	sw = ss_csim_otasp_crypt(o, block, false, out, (size_t)len);
	if (sw)
		return sw;
	apdu->rsp_len = 3 + (size_t)len;
	return 0;
}

/* The URIs of the block: NUM_MMS_URI, then MMS_URI_ENTRY_IDX,
 * MMS_URI_LENGTH, MMS_URI of each */
static uint8_t mms_parse(const uint8_t *data, size_t len, struct uri *u, size_t *n)
{
	struct ss_bits r = { (uint8_t *)data, len, 0, false };
	size_t i, k;
	uint32_t seen = 0;

	*n = ss_bits_get(&r, 4);
	if (r.err)
		return RC_SIZE;
	if (*n > MMS_URI_NUM)
		return RC_NUM_MMS_URI;
	for (i = 0; i < *n; i++) {
		u[i].idx = (uint8_t)ss_bits_get(&r, 4);
		k = ss_bits_get(&r, 8);
		if (r.err)
			return RC_SIZE;
		if (k > MMS_URI_LEN)
			return RC_MMS_URI_LENGTH;
		u[i].len = (uint8_t)k;
		for (k = 0; k < u[i].len; k++)
			u[i].v[k] = (uint8_t)ss_bits_get(&r, 8);
		if (r.err)
			return RC_SIZE;
		/* a URI: printable ASCII without spaces (RFC 3986) */
		if (!u[i].len)
			return RC_MMS_URI;
		for (k = 0; k < u[i].len; k++)
			if (u[i].v[k] < 0x21 || u[i].v[k] > 0x7E)
				return RC_MMS_URI;
		if (seen & (1u << u[i].idx))
			return RC_INVALID;
		seen |= 1u << u[i].idx;
	}
	/* nothing after the reserved bits */
	if ((r.pos + 7) / 8 != len)
		return RC_SIZE;
	return RC_OK;
}

int ss_csim_mms_download(struct ss_apdu *apdu, struct ss_csim_mms **mp, uint8_t block, const uint8_t *data, size_t len)
{
	struct ss_csim_mms *m = state(mp);
	struct uri u[16];
	uint8_t *buf, rc;
	size_t n, i, j, sets, merged_n = 0;
	struct uri merged[16];
	uint32_t idx = 0;

	if (!m)
		return SS_SW_ERR_MEMORY;
	apdu->rsp[0] = block;
	apdu->rsp_len = 2;
	if (block != MMS_URI || icp_read(apdu->lchan, &buf, &n) < 0) {
		apdu->rsp[1] = RC_BLOCK_ID;
		return 0;
	}
	sets = icp_sets(buf, n, (size_t)-1, NULL, NULL);
	SS_FREE(buf);
	rc = mms_parse(data, len, u, &n);
	if (rc == RC_OK) {
		/* the most recent URI of each index */
		memcpy(merged, m->uri, m->n_uri * sizeof(*merged));
		merged_n = m->n_uri;
		for (i = 0; i < n; i++) {
			for (j = 0; j < merged_n && merged[j].idx != u[i].idx; j++)
				;
			merged[j] = u[i];
			if (j == merged_n)
				merged_n++;
		}
		/* new sets right after the last one */
		for (i = 0; i < merged_n; i++)
			idx |= 1u << merged[i].idx;
		for (i = sets; i < 16; i++)
			if (!(idx & (1u << i)) && (idx >> i))
				rc = RC_INVALID;
	}
	if (rc == RC_OK) {
		memcpy(m->uri, merged, merged_n * sizeof(*merged));
		m->n_uri = merged_n;
	}
	ss_memzero(u, sizeof(u));
	ss_memzero(merged, sizeof(merged));
	apdu->rsp[1] = rc;
	return 0;
}

/* The sets with the new URIs, the new sets after them */
static int mms_commit(const struct ss_lchan *lchan, const struct ss_csim_mms *m)
{
	uint8_t *buf, *out, *set;
	size_t len, pos = 0, at = 0, voff, vlen, p, o, l, i, s = 0, k;
	uint8_t tag, t;
	int ret = -1;

	if (!m->n_uri)
		return 0;
	if (icp_read(lchan, &buf, &len) < 0)
		return -1;
	out = SS_ALLOC_N(len);
	set = SS_ALLOC_N(len + MMS_URI_LEN + 8);
	if (!out || !set)
		goto end;
	memset(out, 0xFF, len);
	for (;; s++) {
		const struct uri *u = NULL;
		size_t sl = 0;
		bool old = tlv_next(buf, len, &pos, &tag, &voff, &vlen) && tag == 0xAB;

		for (i = 0; i < m->n_uri; i++)
			if (m->uri[i].idx == s)
				u = &m->uri[i];
		if (!old && !u)
			break;
		if (old) {
			/* the objects of the set, the URI replaced */
			p = voff;
			while (tlv_next(buf, voff + vlen, &p, &t, &o, &l)) {
				if (t == 0x81 && u) {
					sl += tl_put(set + sl, 0x81, u->len);
					memcpy(set + sl, u->v, u->len);
					sl += u->len;
				} else {
					sl += tl_put(set + sl, t, l);
					memcpy(set + sl, buf + o, l);
					sl += l;
				}
			}
		} else {
			set[sl++] = 0x80;
			set[sl++] = 0x01;
			set[sl++] = MMS_WAP;
			sl += tl_put(set + sl, 0x81, u->len);
			memcpy(set + sl, u->v, u->len);
			sl += u->len;
		}
		if (at + 4 + sl > len)
			goto end;
		k = tl_put(out + at, 0xAB, sl);
		memcpy(out + at + k, set, sl);
		at += k + sl;
	}
	ret = ss_csim_ef_write(lchan, false, EF_MMSICP, 0, out, len) < 0 ? -1 : 0;
end:
	if (out)
		SS_FREE(out);
	if (set)
		SS_FREE(set);
	SS_FREE(buf);
	return ret;
}

/* ------------------------------------------------------------------------
 * DF.MMSS
 * ---------------------------------------------------------------------- */

/* The EF of DF.MMSS selected into path; -1 if it is not there */
static int mmss_select(struct ss_list *path, uint16_t fid)
{
	ss_fs_init(path);
	if (ss_fs_select(path, DF_TELECOM) < 0 || ss_fs_select(path, DF_MMSS) < 0 || ss_fs_select(path, fid) < 0) {
		ss_path_reset(path);
		return -1;
	}
	return 0;
}

static int mmss_size(uint16_t fid)
{
	struct ss_list path;
	int n;

	if (mmss_select(&path, fid) < 0)
		return -1;
	n = (int)ss_storage_get_file_len(&path);
	ss_path_reset(&path);
	return n;
}

static int mmss_read(uint16_t fid, size_t off, uint8_t *out, size_t len)
{
	struct ss_list path;
	struct ss_buf *data;
	int rc = -1;

	if (mmss_select(&path, fid) < 0)
		return -1;
	if (ss_storage_get_file_len(&path) >= off + len) {
		data = ss_storage_read_file(&path, off, len);
		if (data && data->len == len) {
			memcpy(out, data->data, len);
			rc = 0;
		}
		if (data)
			ss_buf_free(data);
	}
	ss_path_reset(&path);
	return rc;
}

static int mmss_write(uint16_t fid, const uint8_t *data, size_t len)
{
	struct ss_list path;
	int rc = -1;

	if (mmss_select(&path, fid) < 0)
		return -1;
	if (ss_storage_get_file_len(&path) >= len)
		rc = ss_storage_write_file(&path, data, 0, len) < 0 ? -1 : 0;
	ss_path_reset(&path);
	return rc;
}

/* The size of the list of the EF (its first field), 0 if there is none */
static size_t mmss_list_size(uint16_t fid)
{
	uint8_t h[2];
	int cap = mmss_size(fid);
	size_t size;

	if (cap < 4 || mmss_read(fid, 0, h, 2) < 0)
		return 0;
	size = (size_t)h[0] << 8 | h[1];
	return size >= 4 && size <= (size_t)cap ? size : 0;
}

/* ------------------------------------------------------------------------
 * MMSS CONFIGURATION REQUEST: Block ID, Request Offset, Request Max Size;
 * Block ID, Result Code, Block Length, Param Data
 * ---------------------------------------------------------------------- */

static int mmss_segment(uint16_t fid, size_t offset, size_t max, uint8_t *out, uint8_t *rc)
{
	const size_t size = mmss_list_size(fid);
	size_t n;

	/* RESERVED, LAST_SEGMENT, SEGMENT_OFFSET, SEGMENT_SIZE, SEGMENT_DATA */
	out[0] = 0;
	out[1] = (uint8_t)(offset >> 8);
	out[2] = (uint8_t)offset;
	out[3] = 0;
	if (offset >= size) {
		*rc = RC_SIZE;
		return 4;
	}
	n = size - offset;
	if (n > max)
		n = max;
	if (n > BLOCK_MAX - 4)
		n = BLOCK_MAX - 4;
	if (n && mmss_read(fid, offset, out + 4, n) < 0) {
		*rc = RC_UNKNOWN;
		return 0;
	}
	out[0] = offset + n == size ? 0x01 : 0x00;
	out[3] = (uint8_t)n;
	return 4 + (int)n;
}

int ss_csim_mmss_configuration(struct ss_apdu *apdu, struct ss_csim_otasp *o)
{
	const uint8_t block = apdu->cmd[0];
	const size_t offset = (size_t)apdu->cmd[1] << 8 | apdu->cmd[2];
	uint8_t rc = RC_OK, *out = apdu->rsp + 3;
	int len = 0, sw;

	if (ss_csim_otasp_locked(o, apdu->lchan)) {
		rc = RC_LOCKED;
	} else if (block == MMSS_CFG_AIR_INT) {
		/* WiMAX, WLAN, GSM, UMTS, LTE, 1x, HRPD, 57 reserved bits: the
		 * systems of the applications of the card */
		memset(out, 0, 8);
		out[0] = 0x3E;
		len = 8;
	} else if (block == MMSS_CFG_MODE && mmss_read(EF_MMSSMODE, 0, out, 1) == 0) {
		len = 1;
	} else if ((block == MMSS_CFG_MLPL || block == MMSS_CFG_MSPL) &&
		   mmss_size(block == MMSS_CFG_MLPL ? EF_MLPL : EF_MSPL) > 0) {
		len = mmss_segment(block == MMSS_CFG_MLPL ? EF_MLPL : EF_MSPL, offset, apdu->cmd[3], out, &rc);
	} else {
		/* no WLAN parameters; a file not there */
		rc = RC_BLOCK_ID;
	}
	apdu->rsp[0] = block;
	apdu->rsp[1] = rc;
	apdu->rsp[2] = (uint8_t)len;
	sw = ss_csim_otasp_crypt(o, block, false, out, (size_t)len);
	if (sw)
		return sw;
	apdu->rsp_len = 3 + (size_t)len;
	return 0;
}

/* ------------------------------------------------------------------------
 * MMSS DOWNLOAD REQUEST: Block ID, Result Code, Segment Offset, Segment
 * Size
 * ---------------------------------------------------------------------- */

static void mlist_discard(struct mlist *l)
{
	if (l->buf)
		memset(l->buf, 0xFF, l->cap);
	l->len = 0;
	l->done = false;
}

static uint8_t mmss_list_download(struct mlist *l, uint16_t fid, uint8_t length_rc, const uint8_t *d, size_t len)
{
	const int cap = mmss_size(fid);
	size_t offset, size, total;

	if (cap <= 0)
		return RC_BLOCK_ID;
	if (len < 4 || len != 4u + d[3])
		return RC_SIZE;
	if (!l->buf || l->cap != (size_t)cap) {
		if (l->buf)
			SS_FREE(l->buf);
		l->buf = SS_ALLOC_N((size_t)cap);
		l->cap = l->buf ? (size_t)cap : 0;
		if (!l->buf)
			return RC_UNKNOWN;
		mlist_discard(l);
	}
	offset = (size_t)d[1] << 8 | d[2];
	size = d[3];
	if (offset + size > l->cap)
		return length_rc;
	memcpy(l->buf + offset, d + 4, size);
	if (offset + size > l->len)
		l->len = offset + size;
	l->done = false;
	if (!(d[0] & 0x01))
		return RC_OK;
	/* the last segment: the size and the CRC of the whole list */
	total = offset + size;
	if (total < 4 || ((size_t)l->buf[0] << 8 | l->buf[1]) != total ||
	    ss_csim_crc16(l->buf, total - 2) != (uint16_t)(l->buf[total - 2] << 8 | l->buf[total - 1])) {
		mlist_discard(l);
		return RC_CRC;
	}
	/* unused octets 'FF' (C.S0074 3.1.1, 3.1.2) */
	memset(l->buf + total, 0xFF, l->cap - total);
	l->len = total;
	l->done = true;
	return RC_OK;
}

int ss_csim_mmss_download(struct ss_apdu *apdu, struct ss_csim_mms **mp, uint8_t block, const uint8_t *data, size_t len)
{
	struct ss_csim_mms *m = state(mp);
	uint8_t rc;
	bool seg = false;

	if (!m)
		return SS_SW_ERR_MEMORY;
	if (block == MMSS_DL_MODE) {
		/* MMSS_MODE: bits 1 to 3 */
		if (mmss_size(EF_MMSSMODE) < 1) {
			rc = RC_BLOCK_ID;
		} else if (len != 1) {
			rc = RC_SIZE;
		} else if (data[0] & 0xF8) {
			rc = RC_INVALID;
		} else {
			m->mode = data[0];
			m->mode_set = true;
			rc = RC_OK;
		}
	} else if (block == MMSS_DL_MLPL || block == MMSS_DL_MSPL) {
		rc = mmss_list_download(&m->list[block - 1], block == MMSS_DL_MLPL ? EF_MLPL : EF_MSPL,
					block == MMSS_DL_MLPL ? RC_MLPL_LENGTH : RC_MSPL_LENGTH, data, len);
		seg = rc != RC_BLOCK_ID && len >= 4;
	} else {
		/* no WLAN parameters */
		rc = RC_BLOCK_ID;
	}
	apdu->rsp[0] = block;
	apdu->rsp[1] = rc;
	apdu->rsp[2] = seg ? data[1] : 0;
	apdu->rsp[3] = seg ? data[2] : 0;
	apdu->rsp[4] = seg ? data[3] : 0;
	apdu->rsp_len = 5;
	return 0;
}

int ss_csim_mms_commit(const struct ss_lchan *lchan, struct ss_csim_mms *m)
{
	if (!m)
		return 0;
	if (mms_commit(lchan, m) < 0)
		return -1;
	if (m->mode_set && mmss_write(EF_MMSSMODE, &m->mode, 1) < 0)
		return -1;
	if (m->list[0].done && mmss_write(EF_MLPL, m->list[0].buf, m->list[0].cap) < 0)
		return -1;
	if (m->list[1].done && mmss_write(EF_MSPL, m->list[1].buf, m->list[1].cap) < 0)
		return -1;
	return 0;
}
