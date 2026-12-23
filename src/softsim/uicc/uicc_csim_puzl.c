/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The PUZL blocks of OTASP on the CSIM (C.S0016-D 3.3.1.12, 3.3.1.13, 3.5.6,
 * 3.5.7, 4.5.6; C.S0023-D 4.5.10, 4.5.11): the preferred user zone list of
 * EF.PUZL with its limits in EF.MAXPUZL (C.S0065 5.2.50, 5.2.51).
 *
 * The list is a string of bits: a header of 52 bits, then the user zone
 * entries. Each entry, and each structure in it that ends with reserved bits
 * "0 to 7", is a whole number of octets long from its own first bit; an
 * entry ends with its CRC (3.5.5.1). The configuration and the download
 * blocks carry an entry as the octets from its first bit. The EF holds the
 * list from its first octet, with zero bits after the last entry.
 */

#include <string.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "apdu.h"
#include "sw.h"
#include "uicc_csim_i.h"
#include "utils.h"

#define EF_PUZL 0x6F53
#define EF_MAXPUZL 0x6F54

/* Result codes (C.S0016 table 3.5.1.2-1) */
#define RC_OK 0x00
#define RC_UNKNOWN 0x01
#define RC_SIZE 0x02
#define RC_INVALID 0x04
#define RC_BLOCK_ID 0x07
#define RC_CRC 0x09
#define RC_LOCKED 0x0A
#define RC_UZ_EXISTS 0x0F
#define RC_UZ_ABSENT 0x10
#define RC_UZ_EMPTY 0x11

/* Configuration blocks (table 3.5.6-1) */
enum { CFG_DIMENSIONS, CFG_PRIORITIES, CFG_USER_ZONE, CFG_LIST };
/* Download blocks (table 4.5.6-1) */
enum { DL_INSERT, DL_UPDATE, DL_DELETE, DL_PRIORITY, DL_FLAGS };

#define BLOCK_MAX 253
/* The list header: UZ_LIST_ID, CUR_PUZL_P_REV, the flags, UZ_DISP_IND
 * (5 octets), NUM_UZ_ENTRIES (12 bits) */
#define HDR_OCTETS 5
#define HDR_BITS 52
#define ENTRY_MAX 4095
#define NUM_MAX 4095
#define OPS_MAX 16
#define SEGS_MAX 32

/* The flags octet of the list header */
#define F_TEMP_SUBSC 0x20
#define F_ORIG_ONLY 0x10
#define F_MANUAL_UPDATE 0x08
#define F_MANUAL_ACQ 0x04
#define F_PRL_RELATIVE 0x02
#define F_PREF_ONLY 0x01

struct entry {
	uint8_t *d;
	size_t len;
	uint16_t id, sid;
};

struct list {
	uint8_t hdr[HDR_OCTETS];
	struct entry *e;
	size_t n;
	/* the EF size, MAX_UZ_LIST_SIZE, MAX_NUM_UZ, CUR_UZ_LIST_SIZE */
	size_t cap, max_size, max_num, size;
};

/* A user zone in the temporary memory: inserted or updated in segments,
 * deleted, or with a new priority */
struct op {
	uint8_t kind;
	uint16_t id, sid;
	uint8_t prio;
	uint8_t nseg, last;
	bool has_last, complete;
	uint8_t *seg[SEGS_MAX];
	uint8_t seg_len[SEGS_MAX];
	uint8_t *d;
	size_t len;
};

struct ss_csim_puzl {
	struct op op[OPS_MAX];
	size_t n;
	bool flags_set;
	uint8_t flags[HDR_OCTETS];
};

/* ------------------------------------------------------------------------
 * User zone entries (3.5.7, 3.5.7.1)
 * ---------------------------------------------------------------------- */

/* A Geo Type (3.5.7.1.2.1 to 3.5.7.1.2.3) */
static void geo_type(struct ss_bits *r)
{
	const size_t start = r->pos;

	switch (ss_bits_get(r, 3)) {
	case 0:
		/* circle: anchor, RADIUS, HYSTERESIS, RESERVED */
		ss_bits_skip(r, 23 + 22 + 16 + 9 + 10 + 4 + 1);
		break;
	case 1:
		/* segmented linear: anchor, RADIUS, HYSTERESIS, the points */
		ss_bits_skip(r, 23 + 22 + 16 + 9 + 10 + 4);
		ss_bits_skip(r, 22u * ss_bits_get(r, 5));
		ss_bits_align(r, start);
		break;
	case 2:
		/* polygon: the anchor vertex, HYSTERESIS, the vertices */
		ss_bits_skip(r, 23 + 22 + 16 + 9 + 4);
		ss_bits_skip(r, 22u * ss_bits_get(r, 5));
		ss_bits_align(r, start);
		break;
	default:
		r->err = true;
	}
}

/* An Overhead Parameter Type (3.5.7.1.3.1 to 3.5.7.1.3.5) */
static void ohp_type(struct ss_bits *r)
{
	const size_t start = r->pos;
	unsigned int n;

	switch (ss_bits_get(r, 3)) {
	case 0:
		/* SID only: HYSTERESIS, RESERVED */
		ss_bits_skip(r, 4 + 1);
		break;
	case 1:
	case 2:
		/* SID and NID, SID and BASE_ID: the items, 4 reserved bits for
		 * an odd number of them */
		n = ss_bits_get(r, 5);
		ss_bits_skip(r, 20u * n + (n & 1 ? 4 : 0));
		break;
	case 3:
		/* base station latitude and longitude */
		ss_bits_skip(r, 49u * ss_bits_get(r, 5));
		ss_bits_align(r, start);
		break;
	case 4:
		/* user zone center point and radius */
		ss_bits_skip(r, 23 + 22 + 10 + 4 + 2);
		break;
	default:
		r->err = true;
	}
}

/* The entry from the reader position: its length into *len, its UZ_ID and
 * UZ_SID (zero without the user zone information); false if it is not one */
static bool parse_entry(struct ss_bits *r, size_t *len, uint16_t *id, uint16_t *sid)
{
	const size_t start = r->pos;
	unsigned int info, type, num, i;

	info = ss_bits_get(r, 1);
	ss_bits_skip(r, 4);
	*id = (uint16_t)ss_bits_get(r, 16);
	*sid = 0;
	if (info) {
		/* UZ_SID, UZ_NAME_ENCODING, N_OCTETS, UZ_NAME, ACTIVE_FLAG */
		*sid = (uint16_t)ss_bits_get(r, 15);
		ss_bits_skip(r, 8);
		ss_bits_skip(r, 8u * ss_bits_get(r, 5) + 1);
	}
	/* PRIORITY_CONTROL, REG_REQ_FLAG, NOTIFICATION_FLAG, UZ_REVISION */
	ss_bits_skip(r, 3 + 1 + (info ? 1 : 0) + 4);
	type = ss_bits_get(r, 3);
	num = ss_bits_get(r, 4);
	switch (type) {
	case 0:
		/* type 1: no elements */
		if (num)
			r->err = true;
		break;
	case 1:
	case 3:
		/* types 2 and 4: Geo Types */
		for (i = 0; i < num && !r->err; i++)
			geo_type(r);
		break;
	case 2:
		/* type 3: Overhead Parameter Types */
		for (i = 0; i < num && !r->err; i++)
			ohp_type(r);
		break;
	case 4: {
		/* type 5: SID, NID, the private neighbor, the Geo Types */
		const size_t s5 = r->pos;

		if (num != 1) {
			r->err = true;
			break;
		}
		ss_bits_skip(r, 15 + 16);
		if (ss_bits_get(r, 1))
			ss_bits_skip(r, 9);
		ss_bits_skip(r, 5 + 5);
		for (i = ss_bits_get(r, 4); i > 0 && !r->err; i--)
			geo_type(r);
		ss_bits_align(r, s5);
		break;
	}
	case 5: {
		/* type 6: REC_LENGTH, the octets of the whole record */
		const unsigned int rec = ss_bits_get(r, 16);

		if (num != 1 || rec < 4)
			r->err = true;
		else
			ss_bits_skip(r, 8u * rec - 16);
		break;
	}
	default:
		r->err = true;
	}
	ss_bits_align(r, start);
	ss_bits_skip(r, 16);
	if (r->err)
		return false;
	*len = (r->pos - start) / 8;
	return *len <= ENTRY_MAX;
}

/* The entry octets checked: one entry exactly, its CRC */
static uint8_t check_entry(uint8_t *d, size_t len, uint16_t id, uint16_t sid)
{
	struct ss_bits r = { d, len, 0, false };
	size_t n;
	uint16_t eid, esid;

	if (!parse_entry(&r, &n, &eid, &esid) || n != len || eid != id || esid != sid)
		return RC_INVALID;
	if (ss_csim_crc16(d, len - 2) != (uint16_t)(d[len - 2] << 8 | d[len - 1]))
		return RC_CRC;
	return RC_OK;
}

/* UZ_PRIORITY: bits 2 to 5 of the entry */
static uint8_t entry_priority(const struct entry *e)
{
	return (uint8_t)((e->d[0] >> 3) & 0x0F);
}

/* ------------------------------------------------------------------------
 * The list of the EF
 * ---------------------------------------------------------------------- */

static void list_free(struct list *l)
{
	size_t i;

	for (i = 0; i < l->n; i++)
		SS_FREE(l->e[i].d);
	if (l->e)
		SS_FREE(l->e);
	memset(l, 0, sizeof(*l));
}

/* The list of EF.PUZL and the limits of EF.MAXPUZL; -1 without the EF or
 * memory. A list that cannot be parsed counts as one without entries. */
static int list_read(const struct ss_lchan *lchan, struct list *l)
{
	uint8_t max[5];
	uint8_t *buf;
	struct ss_bits r;
	int size = ss_csim_ef_size(lchan, EF_PUZL);
	size_t n, i, start, len;

	memset(l, 0, sizeof(*l));
	if (size < 7)
		return -1;
	l->cap = l->max_size = (size_t)size;
	l->max_num = NUM_MAX;
	if (ss_csim_ef_read(lchan, false, EF_MAXPUZL, max, sizeof(max)) == (int)sizeof(max)) {
		size_t m = (size_t)max[0] << 16 | (size_t)max[1] << 8 | max[2];

		if (m < l->max_size)
			l->max_size = m;
		l->max_num = ((size_t)max[3] << 8 | max[4]) & 0x0FFF;
	}
	buf = SS_ALLOC_N(l->cap);
	if (!buf)
		return -1;
	if (ss_csim_ef_read(lchan, false, EF_PUZL, buf, l->cap) != size) {
		SS_FREE(buf);
		return -1;
	}
	memcpy(l->hdr, buf, HDR_OCTETS);
	r = (struct ss_bits){ buf, l->cap, 8 * HDR_OCTETS, false };
	n = ss_bits_get(&r, 12);
	l->e = n ? SS_ALLOC_N(n * sizeof(*l->e)) : NULL;
	if (n && !l->e) {
		SS_FREE(buf);
		return -1;
	}
	for (i = 0; i < n; i++) {
		struct entry *e = &l->e[i];

		start = r.pos;
		if (!parse_entry(&r, &len, &e->id, &e->sid))
			break;
		e->d = SS_ALLOC_N(len);
		if (!e->d)
			break;
		e->len = len;
		r.pos = start;
		while (len--)
			e->d[e->len - len - 1] = (uint8_t)ss_bits_get(&r, 8);
		l->n++;
	}
	SS_FREE(buf);
	if (l->n != n) {
		/* not a list: no entries */
		for (i = 0; i < l->n; i++)
			SS_FREE(l->e[i].d);
		l->n = 0;
		r.pos = HDR_BITS;
	}
	l->size = (r.pos + 7) / 8;
	return 0;
}

static struct entry *list_find(const struct list *l, uint16_t id, uint16_t sid)
{
	size_t i;

	for (i = 0; i < l->n; i++)
		if (l->e[i].id == id && l->e[i].sid == sid)
			return &l->e[i];
	return NULL;
}

/* ------------------------------------------------------------------------
 * PUZL CONFIGURATION REQUEST: Block ID, Result Code, Block Length, Param
 * Data
 * ---------------------------------------------------------------------- */

/* Block ID, then Request Index and Request Max Entries (block 1); UZ_ID,
 * UZ_SID, Request Offset and Request Max Size (block 2); Request Index,
 * Request Offset and Request Max Size (block 3) */
static const uint8_t request_len[] = { 1, 4, 8, 6 };

static int dimensions(const struct list *l, uint8_t *out)
{
	struct ss_bits w = { out, 17, 0, false };
	const uint8_t f = l->hdr[3];
	const size_t uz_max = l->max_size - 7 < ENTRY_MAX ? l->max_size - 7 : ENTRY_MAX;

	memset(out, 0, 17);
	ss_bits_put(&w, (uint32_t)l->hdr[0] << 16 | (uint32_t)l->hdr[1] << 8 | l->hdr[2], 24);
	ss_bits_put(&w, (uint32_t)l->max_size, 24);
	ss_bits_put(&w, (uint32_t)l->size, 24);
	ss_bits_put(&w, (uint32_t)l->max_num, 12);
	ss_bits_put(&w, (uint32_t)l->n, 12);
	ss_bits_put(&w, (uint32_t)uz_max, 12);
	ss_bits_put(&w, (f & F_ORIG_ONLY) ? 1 : 0, 1);
	ss_bits_put(&w, (f & F_TEMP_SUBSC) ? 1 : 0, 1);
	ss_bits_put(&w, f & 0x0F, 4);
	ss_bits_put(&w, l->hdr[4], 8);
	/* the circle, polygon, segmented linear, and the types 1 to 6: all of
	 * them kept in the list */
	ss_bits_put(&w, 0x1FF, 9);
	return 17;
}

static int priorities(const struct list *l, const uint8_t *req, uint8_t *out, uint8_t *rc)
{
	const size_t index = ((size_t)req[1] << 8 | req[2]) & 0x0FFF;
	size_t count = req[3], i;
	struct ss_bits w = { out, BLOCK_MAX, 0, false };

	memset(out, 0, BLOCK_MAX);
	if (index >= l->n) {
		*rc = RC_SIZE;
		count = 0;
	} else {
		/* LAST_SEGMENT, SEGMENT_SEQ, NUM_UZ_ENTRIES: 25 bits, 35 for each
		 * user zone */
		if (count > l->n - index)
			count = l->n - index;
		if (count > (8 * BLOCK_MAX - 25) / 35)
			count = (8 * BLOCK_MAX - 25) / 35;
	}
	ss_bits_put(&w, *rc == RC_OK && index + count == l->n ? 1 : 0, 1);
	ss_bits_put(&w, (uint32_t)index, 16);
	ss_bits_put(&w, (uint32_t)count, 8);
	for (i = 0; i < count; i++) {
		const struct entry *e = &l->e[index + i];

		ss_bits_put(&w, e->id, 16);
		ss_bits_put(&w, e->sid, 15);
		ss_bits_put(&w, entry_priority(e), 4);
	}
	return (int)((w.pos + 7) / 8);
}

static int user_zone(const struct list *l, const uint8_t *req, uint8_t *out, uint8_t *rc)
{
	const uint16_t id = (uint16_t)(req[1] << 8 | req[2]);
	const uint16_t sid = (uint16_t)((req[3] << 8 | req[4]) & 0x7FFF);
	const size_t offset = ((size_t)req[5] << 8 | req[6]) & 0x0FFF;
	const struct entry *e = list_find(l, id, sid);
	size_t size = 0;

	if (!e) {
		*rc = RC_UZ_ABSENT;
		return 0;
	}
	if (offset >= e->len) {
		*rc = RC_SIZE;
	} else {
		size = e->len - offset;
		if (size > req[7])
			size = req[7];
		if (size > BLOCK_MAX - 7)
			size = BLOCK_MAX - 7;
	}
	/* UZ_ID, UZ_SID, LAST_SEGMENT, SEGMENT_SEQ, SEGMENT_SIZE */
	out[0] = (uint8_t)(id >> 8);
	out[1] = (uint8_t)id;
	out[2] = (uint8_t)(sid >> 7);
	out[3] = (uint8_t)(sid << 1) | (size && offset + size == e->len ? 1 : 0);
	out[4] = (uint8_t)(offset >> 8);
	out[5] = (uint8_t)offset;
	out[6] = (uint8_t)size;
	if (size)
		memcpy(out + 7, e->d + offset, size);
	return 7 + (int)size;
}

static int list_segments(const struct list *l, const uint8_t *req, uint8_t *out, uint8_t *rc)
{
	size_t index = ((size_t)req[1] << 8 | req[2]) & 0x0FFF;
	size_t offset = ((size_t)req[3] << 8 | req[4]) & 0x0FFF;
	size_t left = req[5], pos = 1, take;
	uint8_t num = 0;

	if (index >= l->n || offset >= l->e[index].len) {
		/* NUM_ENTRIES 1, a segment of no octets */
		*rc = RC_SIZE;
		out[0] = 1;
		out[1] = 0;
		out[2] = (uint8_t)(offset >> 8);
		out[3] = (uint8_t)offset;
		out[4] = 0;
		return 5;
	}
	/* RESERVED, LAST_SEGMENT, SEGMENT_SEQ (the offset in the entry),
	 * SEGMENT_SIZE, SEGMENT_DATA for the entry asked for, then for those
	 * after it while the octets asked for are not all there */
	while (index < l->n && pos + 4 <= BLOCK_MAX) {
		const struct entry *e = &l->e[index];

		take = e->len - offset;
		if (take > left)
			take = left;
		if (take > BLOCK_MAX - pos - 4)
			take = BLOCK_MAX - pos - 4;
		if (num && take < 4)
			break;
		out[pos] = offset + take == e->len ? 1 : 0;
		out[pos + 1] = (uint8_t)(offset >> 8);
		out[pos + 2] = (uint8_t)offset;
		out[pos + 3] = (uint8_t)take;
		memcpy(out + pos + 4, e->d + offset, take);
		pos += 4 + take;
		left -= take;
		num++;
		if (offset + take < e->len || !left)
			break;
		index++;
		offset = 0;
	}
	out[0] = num;
	return (int)pos;
}

int ss_csim_puzl_configuration(struct ss_apdu *apdu, struct ss_csim_otasp *o)
{
	const uint8_t block = apdu->cmd[0];
	uint8_t rc = RC_OK, *out = apdu->rsp + 3;
	struct list l;
	int len = 0, sw;

	if (apdu->lc < 1 || (block < sizeof(request_len) && apdu->lc != request_len[block]))
		return SS_SW_ERR_LENGTH;
	if (ss_csim_otasp_locked(o, apdu->lchan)) {
		rc = RC_LOCKED;
	} else if (list_read(apdu->lchan, &l) < 0) {
		rc = RC_BLOCK_ID;
	} else {
		if (block > CFG_LIST)
			rc = RC_BLOCK_ID;
		else if (block == CFG_DIMENSIONS)
			len = dimensions(&l, out);
		else if (!l.n)
			rc = RC_UZ_EMPTY;
		else if (block == CFG_PRIORITIES)
			len = priorities(&l, apdu->cmd, out, &rc);
		else if (block == CFG_USER_ZONE)
			len = user_zone(&l, apdu->cmd, out, &rc);
		else
			len = list_segments(&l, apdu->cmd, out, &rc);
		list_free(&l);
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
 * PUZL DOWNLOAD REQUEST: Block ID, Result Code, Identifiers Present Flag,
 * UZ_ID and UZ_SID
 * ---------------------------------------------------------------------- */

static void op_clear(struct op *op)
{
	unsigned int i;

	for (i = 0; i < SEGS_MAX; i++)
		if (op->seg[i])
			SS_FREE(op->seg[i]);
	if (op->d)
		SS_FREE(op->d);
	memset(op, 0, sizeof(*op));
}

void ss_csim_puzl_free(struct ss_csim_puzl **p)
{
	size_t i;

	if (!*p)
		return;
	for (i = 0; i < (*p)->n; i++)
		op_clear(&(*p)->op[i]);
	SS_FREE(*p);
	*p = NULL;
}

/* The operation of a kind on a user zone, a new one if there is none */
static struct op *op_of(struct ss_csim_puzl *p, uint8_t kind, uint16_t id, uint16_t sid)
{
	size_t i;

	for (i = 0; i < p->n; i++)
		if (p->op[i].kind == kind && p->op[i].id == id && p->op[i].sid == sid)
			return &p->op[i];
	if (p->n == OPS_MAX)
		return NULL;
	p->op[p->n].kind = kind;
	p->op[p->n].id = id;
	p->op[p->n].sid = sid;
	return &p->op[p->n++];
}

/* The segments of an insert or update joined and checked once all of them
 * are there */
static uint8_t op_join(struct op *op)
{
	size_t len = 0, at = 0;
	unsigned int i;
	uint8_t rc;

	if (!op->has_last || op->nseg != op->last + 1u)
		return RC_OK;
	for (i = 0; i < op->nseg; i++)
		len += op->seg_len[i];
	if (len < 7 || len > ENTRY_MAX)
		return RC_INVALID;
	if (op->d)
		SS_FREE(op->d);
	op->d = SS_ALLOC_N(len);
	if (!op->d)
		return RC_UNKNOWN;
	for (i = 0; i < op->nseg; i++) {
		memcpy(op->d + at, op->seg[i], op->seg_len[i]);
		at += op->seg_len[i];
	}
	op->len = len;
	rc = check_entry(op->d, len, op->id, op->sid);
	op->complete = rc == RC_OK;
	return rc;
}

static uint8_t segment(struct op *op, const uint8_t *data)
{
	const uint8_t seq = data[4], size = data[5];

	if (seq >= SEGS_MAX || seq > op->nseg)
		return RC_INVALID;
	if (op->seg[seq])
		SS_FREE(op->seg[seq]);
	op->seg[seq] = SS_ALLOC_N(size ? size : 1);
	if (!op->seg[seq])
		return RC_UNKNOWN;
	memcpy(op->seg[seq], data + 6, size);
	op->seg_len[seq] = size;
	if (seq == op->nseg)
		op->nseg++;
	op->complete = false;
	if (data[3] & 0x01) {
		op->last = seq;
		op->has_last = true;
	}
	return op_join(op);
}

int ss_csim_puzl_download(struct ss_apdu *apdu, struct ss_csim_puzl **pp, uint8_t block, const uint8_t *data,
			  size_t len)
{
	struct ss_csim_puzl *p;
	struct list l;
	struct op *op = NULL;
	uint16_t id = 0, sid = 0;
	uint8_t rc = RC_OK;
	bool ids = false, exists;

	if (!*pp) {
		*pp = SS_ALLOC(struct ss_csim_puzl);
		if (!*pp)
			return SS_SW_ERR_MEMORY;
		memset(*pp, 0, sizeof(**pp));
	}
	p = *pp;
	if (list_read(apdu->lchan, &l) < 0) {
		rc = RC_BLOCK_ID;
		goto out;
	}
	if (block > DL_FLAGS) {
		rc = RC_BLOCK_ID;
	} else if (block == DL_FLAGS) {
		/* UZ_LIST_ID, CUR_PUZL_P_REV, RESERVED, the flags, UZ_DISP_IND */
		if (len != HDR_OCTETS) {
			rc = RC_SIZE;
		} else {
			memcpy(p->flags, data, HDR_OCTETS);
			p->flags[3] &= 0x3F;
			p->flags_set = true;
		}
	} else if (len < 4 || (block <= DL_UPDATE && (len < 6 || len != 6u + data[5])) ||
		   (block == DL_DELETE && len != 4) || (block == DL_PRIORITY && len != 5)) {
		rc = RC_SIZE;
	} else {
		/* UZ_ID, UZ_SID and a bit after it in all of them */
		id = (uint16_t)(data[0] << 8 | data[1]);
		sid = (uint16_t)((data[2] << 8 | data[3]) >> 1);
		exists = list_find(&l, id, sid) != NULL;
		ids = true;
		if (block == DL_INSERT && exists)
			rc = RC_UZ_EXISTS;
		else if (block != DL_INSERT && !exists)
			rc = RC_UZ_ABSENT;
		else if (!(op = op_of(p, block, id, sid)))
			rc = RC_UNKNOWN;
		else if (block == DL_PRIORITY)
			op->prio = (uint8_t)(((data[3] & 0x01) << 3) | data[4] >> 5);
		else if (block <= DL_UPDATE)
			rc = segment(op, data);
		if (rc != RC_OK && rc != RC_UZ_EXISTS && rc != RC_UZ_ABSENT) {
			ids = false;
			if (op && (rc == RC_INVALID || rc == RC_CRC))
				op_clear(op);
		}
	}
	list_free(&l);
out:
	apdu->rsp[0] = block;
	apdu->rsp[1] = rc;
	apdu->rsp[2] = ids ? 0x01 : 0x00;
	apdu->rsp_len = 3;
	if (ids) {
		apdu->rsp[3] = (uint8_t)(id >> 8);
		apdu->rsp[4] = (uint8_t)id;
		apdu->rsp[5] = (uint8_t)(sid >> 8);
		apdu->rsp[6] = (uint8_t)sid;
		apdu->rsp_len = 7;
	}
	return 0;
}

/* ------------------------------------------------------------------------
 * COMMIT: the deleted user zones out, the updated ones replaced, the new
 * priorities set, the inserted ones at the end
 * ---------------------------------------------------------------------- */

static const struct op *op_find(const struct ss_csim_puzl *p, uint8_t kind, uint16_t id, uint16_t sid)
{
	size_t i;

	for (i = 0; i < p->n; i++)
		if (p->op[i].kind == kind && p->op[i].id == id && p->op[i].sid == sid &&
		    (kind > DL_UPDATE || p->op[i].complete))
			return &p->op[i];
	return NULL;
}

static void put_entry(struct ss_bits *w, const uint8_t *d, size_t len, const struct op *prio)
{
	uint8_t *copy;
	uint16_t crc;
	size_t i;

	if (!prio) {
		for (i = 0; i < len; i++)
			ss_bits_put(w, d[i], 8);
		return;
	}
	/* UZ_PRIORITY changed: a new CRC */
	copy = SS_ALLOC_N(len);
	if (!copy) {
		w->err = true;
		return;
	}
	memcpy(copy, d, len);
	copy[0] = (uint8_t)((copy[0] & 0x87) | prio->prio << 3);
	crc = ss_csim_crc16(copy, len - 2);
	copy[len - 2] = (uint8_t)(crc >> 8);
	copy[len - 1] = (uint8_t)crc;
	for (i = 0; i < len; i++)
		ss_bits_put(w, copy[i], 8);
	SS_FREE(copy);
}

int ss_csim_puzl_commit(const struct ss_lchan *lchan, struct ss_csim_puzl *p)
{
	struct list l;
	struct ss_bits w, cnt;
	uint8_t *buf;
	size_t i, n = 0;
	int ret = -1;

	if (!p || (!p->n && !p->flags_set))
		return 0;
	if (list_read(lchan, &l) < 0)
		return -1;
	buf = SS_ALLOC_N(l.cap);
	if (!buf) {
		list_free(&l);
		return -1;
	}
	memset(buf, 0, l.cap);
	w = (struct ss_bits){ buf, l.max_size, 0, false };
	for (i = 0; i < HDR_OCTETS; i++)
		ss_bits_put(&w, p->flags_set ? p->flags[i] : l.hdr[i], 8);
	cnt = w;
	ss_bits_put(&w, 0, 12);
	for (i = 0; i < l.n; i++) {
		const struct entry *e = &l.e[i];
		const struct op *upd = op_find(p, DL_UPDATE, e->id, e->sid);

		if (op_find(p, DL_DELETE, e->id, e->sid))
			continue;
		put_entry(&w, upd ? upd->d : e->d, upd ? upd->len : e->len, op_find(p, DL_PRIORITY, e->id, e->sid));
		n++;
	}
	for (i = 0; i < p->n; i++) {
		if (p->op[i].kind != DL_INSERT || !p->op[i].complete)
			continue;
		put_entry(&w, p->op[i].d, p->op[i].len, NULL);
		n++;
	}
	ss_bits_put(&cnt, (uint32_t)n, 12);
	if (!w.err && n <= l.max_num && ss_csim_ef_write(lchan, false, EF_PUZL, 0, buf, l.cap) >= 0)
		ret = 0;
	ss_memzero(buf, l.cap);
	SS_FREE(buf);
	list_free(&l);
	return ret;
}
