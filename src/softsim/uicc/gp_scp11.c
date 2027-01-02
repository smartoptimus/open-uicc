/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Secure Channel Protocol '11' (see gp_scp11.h; GlobalPlatform Card
 * Specification v2.3 Amendment F v1.4).
 *
 * The objects are in the internal EF A02E: linear fixed, records of 250
 * bytes, one object (or one part of a certificate store) each:
 *
 *    0  kind: 1 key, 2 part of a certificate store, 3 CA identifier,
 *       4 allowlist, 5 Application Provider Identifier; 'FF' free
 *    1  owner: the registry record of the security domain, 'FE' the ISD
 *    2  KVN, 3 KID (of the key, of SK.SD.ECKA for 2 and 3, of
 *       PK.CA-KLOC.ECDSA for 4)
 *    4  part of a certificate store (0, 1, ...)
 *    5  length of the data (2 bytes), 7 the data:
 *       key: key type ('B0', 'B1'), length of the key parameter reference,
 *            the reference (2 bytes), length of the value, the value
 *       certificate store: the value of 'BF21', part after part
 *       CA identifier: '00' CA-KLOC or '01' CA-KLCC, the identifier
 *       allowlist: the counter of SCP11c (2 bytes, 0 here), '01' with an
 *            allowlist ('00' without), its '93' TLVs
 *       identifier: the Application Provider Identifier
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/crypto.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_ecdsa.h"
#include "crypto/ss_hash.h"
#include "crypto/ss_sha256.h"
#include "fcp.h"
#include "fs.h"
#include "gp_ecc.h"
#include "gp_scp11.h"
#include "sw.h"
#include "utils.h"

#define REC_LEN 250
#define HDR 7
#define DATA_MAX (REC_LEN - HDR)

#define K_KEY 1
#define K_CERTS 2
#define K_CAID 3
#define K_ALLOW 4
#define K_OWNER 5
#define K_FREE 0xFF

/* the store of certificates: up to this many bytes */
#define CERTS_MAX 1024

#define SW_CERT_FAILED 0x6600
#define SW_NOT_ALLOWED 0x6640

/* the allowlists as they are: PERFORM SECURITY OPERATION notes it,
 * MUTUAL AUTHENTICATE checks that it stayed (7.6.1) */
static uint32_t allow_gen;

/* ------------------------------------------------------------------------
 * records
 * ---------------------------------------------------------------------- */

static int rec_count(struct ss_list *path)
{
	struct ss_file *file;

	if (ss_fs_select(path, SS_GP_SCP11_FID) < 0 || !(file = ss_get_file_from_path(path)) ||
	    file->fcp_file_descr->record_len != REC_LEN)
		return -1;
	return (int)file->fcp_file_descr->number_of_records;
}

static int rec_read(struct ss_list *path, int i, uint8_t rec[REC_LEN])
{
	struct ss_buf *b = ss_fs_read_file_record(path, (unsigned int)i + 1);
	int rc = b && b->len == REC_LEN ? 0 : -1;

	if (rc == 0)
		memcpy(rec, b->data, REC_LEN);
	if (b) {
		ss_memzero(b->data, b->len);
		ss_buf_free(b);
	}
	return rc;
}

static int rec_write(struct ss_list *path, int i, const uint8_t rec[REC_LEN])
{
	return ss_fs_write_file_record(path, (unsigned int)i + 1, rec, REC_LEN) >= 0 ? 0 : -1;
}

static size_t rec_len(const uint8_t *rec)
{
	size_t l = (size_t)rec[5] << 8 | rec[6];

	return l <= DATA_MAX ? l : 0;
}

/* The first record of kind, owner, kvn, kid and part (-1 for any) at or
 * after *from; its index, -1 if none; rec has it */
static int rec_find(struct ss_list *path, int n, int *from, uint8_t kind, uint8_t owner, int kvn, int kid, int part,
		    uint8_t rec[REC_LEN])
{
	int i;

	for (i = *from; i < n; i++) {
		if (rec_read(path, i, rec) < 0)
			return -1;
		if (rec[0] == kind && rec[1] == owner && (kvn < 0 || rec[2] == kvn) && (kid < 0 || rec[3] == kid) &&
		    (part < 0 || rec[4] == part)) {
			*from = i + 1;
			return i;
		}
	}
	return -1;
}

static int rec_free(struct ss_list *path, int n, uint8_t rec[REC_LEN])
{
	int i;

	for (i = 0; i < n; i++)
		if (rec_read(path, i, rec) == 0 && rec[0] == K_FREE)
			return i;
	return -1;
}

/* delete the records of kind, owner, kvn and kid (-1 for any); the number */
static int rec_delete(uint8_t kind, uint8_t owner, int kvn, int kid)
{
	static uint8_t rec[REC_LEN];
	struct ss_list path;
	int n, i, from = 0, count = 0;

	ss_fs_init(&path);
	n = rec_count(&path);
	while (n > 0 && (i = rec_find(&path, n, &from, kind, owner, kvn, kid, -1, rec)) >= 0) {
		memset(rec, 0xFF, sizeof(rec));
		if (rec_write(&path, i, rec) < 0) {
			count = -1;
			break;
		}
		count++;
	}
	ss_path_reset(&path);
	return count;
}

/* write an object of kind in one record (replacing one of the same kind,
 * owner, kvn, kid and part) */
static uint16_t rec_put(uint8_t kind, uint8_t owner, uint8_t kvn, uint8_t kid, uint8_t part, const uint8_t *d,
			size_t len)
{
	static uint8_t rec[REC_LEN];
	struct ss_list path;
	int n, i, from = 0;
	uint16_t sw = SS_SW_OK;

	if (len > DATA_MAX)
		return SS_SW_ERR_DATA;
	ss_fs_init(&path);
	n = rec_count(&path);
	if (n < 0) {
		sw = SS_SW_ERR_NO_SPACE;
		goto out;
	}
	i = rec_find(&path, n, &from, kind, owner, kvn, kid, part, rec);
	if (i < 0)
		i = rec_free(&path, n, rec);
	if (i < 0) {
		sw = SS_SW_ERR_NO_SPACE;
		goto out;
	}
	memset(rec, 0xFF, sizeof(rec));
	rec[0] = kind;
	rec[1] = owner;
	rec[2] = kvn;
	rec[3] = kid;
	rec[4] = part;
	rec[5] = (uint8_t)(len >> 8);
	rec[6] = (uint8_t)len;
	memcpy(rec + HDR, d, len);
	if (rec_write(&path, i, rec) < 0)
		sw = SS_SW_ERR_MEMORY;
out:
	ss_memzero(rec, sizeof(rec));
	ss_path_reset(&path);
	return sw;
}

/* read the one object of kind, owner, kvn, kid (any for -1) into d; its
 * length, -1 if none; *kvn_out, *kid_out those found */
static int rec_get(uint8_t kind, uint8_t owner, int kvn, int kid, uint8_t *d, size_t max, uint8_t *kvn_out,
		   uint8_t *kid_out)
{
	static uint8_t rec[REC_LEN];
	struct ss_list path;
	int n, from = 0, rc = -1;

	ss_fs_init(&path);
	n = rec_count(&path);
	if (n > 0 && rec_find(&path, n, &from, kind, owner, kvn, kid, 0, rec) >= 0 && rec_len(rec) <= max) {
		memcpy(d, rec + HDR, rec_len(rec));
		rc = (int)rec_len(rec);
		if (kvn_out)
			*kvn_out = rec[2];
		if (kid_out)
			*kid_out = rec[3];
	}
	ss_memzero(rec, sizeof(rec));
	ss_path_reset(&path);
	return rc;
}

/* ------------------------------------------------------------------------
 * keys
 * ---------------------------------------------------------------------- */

struct key {
	uint8_t type; /* 'B0' or 'B1' */
	uint8_t ref[2], ref_len;
	uint8_t v[SS_GP_SCP11_Q_MAX];
	uint8_t v_len;
};

bool ss_gp_scp11_kid(uint8_t kid)
{
	return kid == SS_GP_SCP11_KID_CA || kid == SS_GP_SCP11_KID_A || kid == SS_GP_SCP11_KID_B ||
	       (kid >= 0x20 && kid <= 0x2F);
}

static bool kid_ca(uint8_t kid)
{
	return kid == SS_GP_SCP11_KID_CA || (kid >= 0x20 && kid <= 0x2F);
}

static int key_get(uint8_t owner, uint8_t kvn, uint8_t kid, struct key *k)
{
	uint8_t d[DATA_MAX];
	int n = rec_get(K_KEY, owner, kvn, kid, d, sizeof(d), NULL, NULL);

	if (n < 5 || d[1] > 2 || (size_t)5 + d[4] > (size_t)n || d[4] > sizeof(k->v))
		return -1;
	k->type = d[0];
	k->ref_len = d[1];
	memcpy(k->ref, d + 2, 2);
	k->v_len = d[4];
	memcpy(k->v, d + 5, d[4]);
	ss_memzero(d, sizeof(d));
	return 0;
}

/* The curve of a key parameter reference */
static bool ref_curve(const uint8_t *ref, size_t ref_len, struct ss_curve *c, uint8_t set[SS_GP_EC_SET])
{
	uint8_t list[7];
	bool own;

	if (ref_len < 1 || ref_len > 2)
		return false;
	list[0] = SS_GP_KT_EC_REF;
	list[1] = 0;
	list[2] = (uint8_t)ref_len;
	memcpy(list + 3, ref, ref_len);
	list[3 + ref_len] = 0xFF;
	return ss_gp_ec_curve(list, sizeof(list), c, set, &own);
}

uint16_t ss_gp_scp11_put_key(uint8_t owner, uint8_t p1, uint8_t kvn, uint8_t kid, const uint8_t *list, size_t max)
{
	static uint8_t set[SS_GP_EC_SET];
	struct ss_curve c;
	struct key old;
	uint8_t d[5 + SS_GP_SCP11_Q_MAX];
	const uint8_t *v, *ref;
	size_t vl, rl, l;
	uint8_t type, t;
	uint16_t sw;

	if (!ss_gp_scp11_kid(kid) || kvn == 0 || kvn > 0x7F)
		return SS_SW_ERR_DATA;
	type = kid_ca(kid) ? SS_GP_KT_EC_PUB : SS_GP_KT_EC_PRIV;
	v = ss_gp_comp(list, max, type, &vl);
	ref = ss_gp_comp(list, max, SS_GP_KT_EC_REF, &rl);
	/* the key with a key parameter reference (the curve of all keys of
	 * SCP11, 5.1), nothing else */
	if (!v || !ref || ss_gp_comp(list, max, type == SS_GP_KT_EC_PUB ? SS_GP_KT_EC_PRIV : SS_GP_KT_EC_PUB, &l))
		return SS_SW_ERR_DATA;
	for (t = SS_GP_KT_EC_P; t <= SS_GP_KT_EC_K; t++)
		if (ss_gp_comp(list, max, t, &l))
			return SS_SW_ERR_DATA;
	if (!ref_curve(ref, rl, &c, set) || vl > SS_GP_SCP11_Q_MAX ||
	    (type == SS_GP_KT_EC_PUB ? !ss_ecdsa_public_valid(&c, v, vl) || v[0] != 0x04 :
				       vl != ss_ecdsa_order_len(&c) || !ss_ecdsa_private_valid(&c, v, vl)))
		return SS_SW_ERR_DATA;
	/* a new key, or one in place of the key of KVN p1 */
	if (p1 == 0x00 ? key_get(owner, kvn, kid, &old) == 0 : key_get(owner, p1, kid, &old) < 0) {
		ss_memzero(&old, sizeof(old));
		return p1 == 0x00 ? SS_SW_ERR_DATA : SS_SW_ERR_REF_NOT_FOUND;
	}
	ss_memzero(&old, sizeof(old));
	if (p1 != 0x00 && p1 != kvn && key_get(owner, kvn, kid, &old) == 0)
		return SS_SW_ERR_DATA;
	if (p1 != 0x00) {
		/* what is linked to the key goes with it (7.8, 7.10); the
		 * allowlist stays (7.9) */
		rec_delete(K_KEY, owner, p1, kid);
		rec_delete(K_CERTS, owner, p1, kid);
		rec_delete(K_CAID, owner, p1, kid);
		if (p1 != kvn && kid_ca(kid)) {
			uint8_t a[DATA_MAX];
			int n = rec_get(K_ALLOW, owner, p1, kid, a, sizeof(a), NULL, NULL);

			rec_delete(K_ALLOW, owner, p1, kid);
			if (n >= 0 && (sw = rec_put(K_ALLOW, owner, kvn, kid, 0, a, (size_t)n)) != SS_SW_OK)
				return sw;
		}
	}
	d[0] = type;
	d[1] = (uint8_t)rl;
	d[2] = ref[0];
	d[3] = rl == 2 ? ref[1] : 0;
	d[4] = (uint8_t)vl;
	memcpy(d + 5, v, vl);
	sw = rec_put(K_KEY, owner, kvn, kid, 0, d, 5 + vl);
	ss_memzero(d, sizeof(d));
	if (sw == SS_SW_OK)
		SS_LOGP(SADMIN, LINFO, "SCP11 key KVN %02x KID %02x stored\n", kvn, kid);
	return sw;
}

int ss_gp_scp11_delete_key(uint8_t owner, int kvn, int kid)
{
	static uint8_t rec[REC_LEN];
	struct ss_list path;
	int n, i, from = 0, count = 0;

	ss_fs_init(&path);
	n = rec_count(&path);
	while (n > 0 && (i = rec_find(&path, n, &from, K_KEY, owner, kvn, kid, -1, rec)) >= 0) {
		uint8_t rkvn = rec[2], rkid = rec[3];

		memset(rec, 0xFF, sizeof(rec));
		if (rec_write(&path, i, rec) < 0) {
			count = -1;
			break;
		}
		rec_delete(K_CERTS, owner, rkvn, rkid);
		rec_delete(K_CAID, owner, rkvn, rkid);
		/* the allowlist of a PK.CA-KLOC.ECDSA goes (7.9; the counter
		 * that would stay is of SCP11c, which this card has not) */
		if (kid_ca(rkid) && rec_delete(K_ALLOW, owner, rkvn, rkid) > 0)
			allow_gen++;
		count++;
	}
	ss_path_reset(&path);
	return count;
}

size_t ss_gp_scp11_key_info(uint8_t owner, uint8_t *out, size_t max)
{
	static uint8_t rec[REC_LEN];
	struct ss_list path;
	int n, from = 0;
	size_t len = 0;

	ss_fs_init(&path);
	n = rec_count(&path);
	while (n > 0 && rec_find(&path, n, &from, K_KEY, owner, -1, -1, -1, rec) >= 0 && len + 6 <= max) {
		/* KID, KVN, the key type and the length of the value */
		out[len++] = 0xC0;
		out[len++] = 0x04;
		out[len++] = rec[3];
		out[len++] = rec[2];
		out[len++] = rec[HDR];
		out[len++] = rec[HDR + 4];
	}
	ss_memzero(rec, sizeof(rec));
	ss_path_reset(&path);
	return len;
}

uint16_t ss_gp_scp11_set_owner_id(uint8_t owner, const uint8_t *id, size_t len)
{
	if (!len || len > SS_GP_SCP11_ID_MAX)
		return SS_SW_ERR_DATA;
	return rec_put(K_OWNER, owner, 0, 0, 0, id, len);
}

int ss_gp_scp11_owner_id(uint8_t owner, uint8_t *id, size_t max)
{
	return rec_get(K_OWNER, owner, 0, 0, id, max, NULL, NULL);
}

void ss_gp_scp11_forget(uint8_t owner)
{
	uint8_t kind;

	for (kind = K_KEY; kind <= K_OWNER; kind++)
		rec_delete(kind, owner, -1, -1);
	allow_gen++;
}

/* ------------------------------------------------------------------------
 * TLV
 * ---------------------------------------------------------------------- */

/* The next BER-TLV at *pos: its tag (1 to 3 bytes), value and length */
static bool tlv_next(const uint8_t *d, size_t len, size_t *pos, uint32_t *tag, const uint8_t **v, size_t *vl)
{
	size_t p = *pos, l;

	if (p >= len)
		return false;
	*tag = d[p++];
	if ((*tag & 0x1F) == 0x1F) {
		do {
			if (p >= len)
				return false;
			*tag = *tag << 8 | d[p];
		} while (d[p++] & 0x80 && *tag < 0x10000);
	}
	if (p >= len)
		return false;
	l = d[p++];
	if (l == 0x81 || l == 0x82) {
		size_t n = l - 0x80, i;

		if (p + n > len)
			return false;
		for (l = 0, i = 0; i < n; i++)
			l = l << 8 | d[p++];
	} else if (l > 0x80) {
		return false;
	}
	if (p + l > len)
		return false;
	*v = d + p;
	*vl = l;
	*pos = p + l;
	return true;
}

/* The value of tag in d (not nested) */
static const uint8_t *tlv_get(const uint8_t *d, size_t len, uint32_t tag, size_t *vl)
{
	size_t pos = 0;
	uint32_t t;
	const uint8_t *v;

	while (tlv_next(d, len, &pos, &t, &v, vl))
		if (t == tag)
			return v;
	return NULL;
}

/* Whether d is exactly a sequence of TLVs */
static bool tlv_all(const uint8_t *d, size_t len)
{
	size_t pos = 0, vl;
	uint32_t t;
	const uint8_t *v;

	while (pos < len)
		if (!tlv_next(d, len, &pos, &t, &v, &vl))
			return false;
	return true;
}

/* ------------------------------------------------------------------------
 * STORE DATA and GET DATA
 * ---------------------------------------------------------------------- */

/* the KID and KVN of an 'A6' with '83' */
static bool crt_83(const uint8_t *a6, size_t l, uint8_t *kid, uint8_t *kvn)
{
	size_t vl;
	const uint8_t *v = tlv_get(a6, l, 0x83, &vl);

	if (!v || vl != 2)
		return false;
	*kid = v[0];
	*kvn = v[1];
	return true;
}

static uint16_t store_certs(uint8_t owner, const uint8_t *a6, size_t al, const uint8_t *certs, size_t cl)
{
	struct key k;
	uint8_t kid, kvn, part;
	size_t off;
	uint16_t sw;
	uint32_t t;
	size_t pos = 0, vl;
	const uint8_t *v;

	if (!crt_83(a6, al, &kid, &kvn) || kid_ca(kid) || !cl || cl > CERTS_MAX)
		return SS_SW_ERR_DATA;
	/* certificates of the GP format, one after the other */
	while (pos < cl)
		if (!tlv_next(certs, cl, &pos, &t, &v, &vl) || t != 0x7F21)
			return SS_SW_ERR_DATA;
	if (key_get(owner, kvn, kid, &k) < 0)
		return SS_SW_ERR_REF_NOT_FOUND;
	ss_memzero(&k, sizeof(k));
	rec_delete(K_CERTS, owner, kvn, kid);
	for (off = 0, part = 0; off < cl; off += DATA_MAX, part++) {
		size_t n = cl - off < DATA_MAX ? cl - off : DATA_MAX;

		sw = rec_put(K_CERTS, owner, kvn, kid, part, certs + off, n);
		if (sw != SS_SW_OK)
			return sw;
	}
	return SS_SW_OK;
}

static uint16_t store_allowlist(uint8_t owner, const uint8_t *a6, size_t al, const uint8_t *d, size_t lc)
{
	uint8_t kid, kvn, a[DATA_MAX];
	const uint8_t *list;
	size_t ll, pos = 0, vl;
	uint32_t t;
	const uint8_t *v;
	struct key k;
	int n;

	if (!crt_83(a6, al, &kid, &kvn) || !kid_ca(kid))
		return SS_SW_ERR_DATA;
	/* no counter of SCP11c outside an SCP11c session (this card has no
	 * SCP11c) */
	if (tlv_get(d, lc, 0x92, &vl))
		return SS_SW_ERR_DATA;
	list = tlv_get(d, lc, 0x70, &ll);
	if (!list || ll + 3 > sizeof(a))
		return SS_SW_ERR_DATA;
	while (pos < ll)
		if (!tlv_next(list, ll, &pos, &t, &v, &vl) || t != 0x93 || !vl || vl > 16)
			return SS_SW_ERR_DATA;
	if (key_get(owner, kvn, kid, &k) < 0)
		return SS_SW_ERR_REF_NOT_FOUND;
	ss_memzero(&k, sizeof(k));
	allow_gen++;
	/* an empty allowlist removes it */
	if (!ll)
		return rec_delete(K_ALLOW, owner, kvn, kid) < 0 ? SS_SW_ERR_MEMORY : SS_SW_OK;
	n = rec_get(K_ALLOW, owner, kvn, kid, a, sizeof(a), NULL, NULL);
	if (n < 2)
		a[0] = a[1] = 0;
	a[2] = 0x01;
	memcpy(a + 3, list, ll);
	return rec_put(K_ALLOW, owner, kvn, kid, 0, a, 3 + ll);
}

static uint16_t store_caid(uint8_t owner, const uint8_t *a6, size_t al)
{
	uint8_t kid, kvn, d[1 + SS_GP_SCP11_ID_MAX];
	const uint8_t *f, *id;
	size_t fl = 0, il;
	struct key k;
	bool klcc;

	f = tlv_get(a6, al, 0x80, &fl);
	id = tlv_get(a6, al, 0x42, &il);
	if (!crt_83(a6, al, &kid, &kvn) || !id || !il || il > SS_GP_SCP11_ID_MAX || (f && (fl != 1 || f[0] > 1)))
		return SS_SW_ERR_DATA;
	klcc = f && f[0] == 1;
	/* a CA-KLOC Identifier of a PK.CA-KLOC.ECDSA, a CA-KLCC Identifier of
	 * an SK.SD.ECKA */
	if (klcc == kid_ca(kid))
		return SS_SW_ERR_DATA;
	if (key_get(owner, kvn, kid, &k) < 0)
		return SS_SW_ERR_REF_NOT_FOUND;
	ss_memzero(&k, sizeof(k));
	d[0] = klcc;
	memcpy(d + 1, id, il);
	return rec_put(K_CAID, owner, kvn, kid, 0, d, 1 + il);
}

uint16_t ss_gp_scp11_store_data(uint8_t owner, bool authenticated, const uint8_t *data, size_t lc)
{
	const uint8_t *a6, *v;
	size_t al, vl;

	if (!lc || data[0] != 0xA6 || !tlv_all(data, lc))
		return 0;
	a6 = tlv_get(data, lc, 0xA6, &al);
	if (!a6)
		return SS_SW_ERR_DATA;
	if ((v = tlv_get(data, lc, 0xBF21, &vl)))
		return store_certs(owner, a6, al, v, vl);
	if (tlv_get(data, lc, 0x70, &vl)) {
		/* only with the Security Level AUTHENTICATED (7.9) */
		if (!authenticated)
			return SS_SW_ERR_SECURITY_STATUS;
		return store_allowlist(owner, a6, al, data, lc);
	}
	return store_caid(owner, a6, al);
}

/* the KVN and KID of the key of a CA identifier: klcc tells which */
static int caid_key(uint8_t owner, bool klcc, const uint8_t *id, size_t il, uint8_t *kvn, uint8_t *kid)
{
	static uint8_t rec[REC_LEN];
	struct ss_list path;
	int n, from = 0, rc = -1;

	ss_fs_init(&path);
	n = rec_count(&path);
	while (n > 0 && rec_find(&path, n, &from, K_CAID, owner, -1, -1, -1, rec) >= 0) {
		if (rec_len(rec) == 1 + il && rec[HDR] == klcc && !memcmp(rec + HDR + 1, id, il)) {
			*kvn = rec[2];
			*kid = rec[3];
			rc = 0;
			break;
		}
	}
	ss_path_reset(&path);
	return rc;
}

/* the certificate store of the key: its length, -1 none */
static int certs_get(uint8_t owner, uint8_t kvn, uint8_t kid, uint8_t *out, size_t max)
{
	static uint8_t rec[REC_LEN];
	struct ss_list path;
	int n, from, i, part;
	size_t len = 0;

	ss_fs_init(&path);
	n = rec_count(&path);
	for (part = 0; n > 0; part++) {
		from = 0;
		i = rec_find(&path, n, &from, K_CERTS, owner, kvn, kid, part, rec);
		if (i < 0)
			break;
		if (len + rec_len(rec) > max) {
			len = max + 1;
			break;
		}
		memcpy(out + len, rec + HDR, rec_len(rec));
		len += rec_len(rec);
	}
	ss_path_reset(&path);
	if (len > max)
		return -2;
	return part ? (int)len : -1;
}

static size_t put_len(uint8_t *out, size_t l)
{
	if (l < 0x80) {
		out[0] = (uint8_t)l;
		return 1;
	}
	if (l < 0x100) {
		out[0] = 0x81;
		out[1] = (uint8_t)l;
		return 2;
	}
	out[0] = 0x82;
	out[1] = (uint8_t)(l >> 8);
	out[2] = (uint8_t)l;
	return 3;
}

int ss_gp_scp11_get_data(uint8_t owner, uint16_t tag, const uint8_t *data, size_t lc, uint8_t *out, size_t max)
{
	static uint8_t rec[REC_LEN];
	struct ss_list path;
	int n, from = 0;
	size_t len, body;

	if (tag == 0xBF21) {
		const uint8_t *a6, *id;
		size_t al, il, vl;
		uint8_t kid, kvn;
		int m;

		a6 = lc && data[0] == 0xA6 && tlv_all(data, lc) ? tlv_get(data, lc, 0xA6, &al) : NULL;
		if (!a6)
			return -3;
		id = tlv_get(a6, al, 0x42, &il);
		if (id ? tlv_get(a6, al, 0x83, &vl) != NULL || caid_key(owner, true, id, il, &kvn, &kid) < 0 :
			 !crt_83(a6, al, &kid, &kvn))
			return id ? -1 : -3;
		if (max < 5)
			return -2;
		m = certs_get(owner, kvn, kid, out + 5, max - 5);
		if (m < 0)
			return m;
		/* 'BF21', its length, the store */
		out[0] = 0xBF;
		out[1] = 0x21;
		len = 2 + put_len(out + 2, (size_t)m);
		memmove(out + len, out + 5, (size_t)m);
		return (int)(len + (size_t)m);
	}
	if (tag == 0x0083) {
		/* the KID and KVN of a CA-KLOC identifier (7.3, deprecated) */
		const uint8_t *a6, *id;
		size_t al, il;
		uint8_t kid, kvn;

		a6 = lc && data[0] == 0xA6 && tlv_all(data, lc) ? tlv_get(data, lc, 0xA6, &al) : NULL;
		id = a6 ? tlv_get(a6, al, 0x42, &il) : NULL;
		if (!id || !il)
			return -3;
		if (caid_key(owner, false, id, il, &kvn, &kid) < 0)
			return -1;
		if (max < 4)
			return -2;
		out[0] = 0x83;
		out[1] = 0x02;
		out[2] = kid;
		out[3] = kvn;
		return 4;
	}
	if (tag != 0xFF33 && tag != 0xFF34)
		return -1;
	if (lc)
		return -3;
	/* the CA-KLOC or CA-KLCC Identifiers with their KID and KVN */
	if (max < 5)
		return -2;
	body = 5;
	ss_fs_init(&path);
	n = rec_count(&path);
	while (n > 0 && rec_find(&path, n, &from, K_CAID, owner, -1, -1, -1, rec) >= 0) {
		size_t il = rec_len(rec) - 1;

		if (rec[HDR] != (tag == 0xFF34))
			continue;
		if (body + 2 + il + 4 > max) {
			ss_path_reset(&path);
			return -2;
		}
		out[body++] = 0x42;
		out[body++] = (uint8_t)il;
		memcpy(out + body, rec + HDR + 1, il);
		body += il;
		out[body++] = 0x83;
		out[body++] = 0x02;
		out[body++] = rec[3];
		out[body++] = rec[2];
	}
	ss_path_reset(&path);
	out[0] = (uint8_t)(tag >> 8);
	out[1] = (uint8_t)tag;
	len = 2 + put_len(out + 2, body - 5);
	memmove(out + len, out + 5, body - 5);
	return (int)(len + body - 5);
}

/* ------------------------------------------------------------------------
 * PERFORM SECURITY OPERATION
 * ---------------------------------------------------------------------- */

/* the fields of a GP certificate (table 6-1) */
struct cert {
	const uint8_t *csn, *subject, *q, *ref, *sig;
	size_t csn_len, subject_len, q_len, ref_len, sig_len;
	uint8_t usage[2];
	size_t usage_len;
	bool bf20;
	/* the data signed: the TLVs before '5F37' */
	const uint8_t *signed_data;
	size_t signed_len;
};

static bool cert_parse(const uint8_t *d, size_t len, struct cert *c)
{
	const uint8_t *body, *v, *pk;
	size_t bl, vl, pos = 0, pos2 = 0, pkl, at;
	uint32_t t;
	bool mandatory[6] = { false };

	memset(c, 0, sizeof(*c));
	if (!tlv_next(d, len, &pos, &t, &body, &bl) || t != 0x7F21 || pos != len)
		return false;
	c->signed_data = body;
	while (pos2 < bl) {
		at = pos2;
		if (!tlv_next(body, bl, &pos2, &t, &v, &vl))
			return false;
		switch (t) {
		case 0x93:
			if (!vl || vl > 16)
				return false;
			c->csn = v;
			c->csn_len = vl;
			mandatory[0] = true;
			break;
		case 0x42:
			if (!vl || vl > 16)
				return false;
			mandatory[1] = true;
			break;
		case 0x5F24:
			if (vl != 4)
				return false;
			mandatory[5] = true;
			break;
		case 0x5F20:
			if (vl > SS_GP_SCP11_ID_MAX)
				return false;
			c->subject = v;
			c->subject_len = vl;
			mandatory[2] = true;
			break;
		case 0x95:
			if (!vl || vl > 2)
				return false;
			memcpy(c->usage, v, vl);
			c->usage_len = vl;
			mandatory[3] = true;
			break;
		case 0xBF20:
			c->bf20 = true;
			break;
		case 0x7F49:
			pk = v;
			pkl = vl;
			c->q = tlv_get(pk, pkl, 0xB0, &c->q_len);
			c->ref = tlv_get(pk, pkl, 0xF0, &c->ref_len);
			mandatory[4] = c->q && c->ref;
			break;
		case 0x5F37:
			/* the signature last */
			if (pos2 != bl)
				return false;
			c->sig = v;
			c->sig_len = vl;
			c->signed_len = at;
			break;
		default:
			break;
		}
	}
	return c->sig && mandatory[0] && mandatory[1] && mandatory[2] && mandatory[3] && mandatory[4] && mandatory[5];
}

/* the allowlist of a PK.CA-KLOC.ECDSA has the serial number (or there is
 * none) */
static bool allowed(uint8_t owner, uint8_t kvn, uint8_t kid, const uint8_t *csn, size_t csn_len)
{
	uint8_t a[DATA_MAX];
	int n = rec_get(K_ALLOW, owner, kvn, kid, a, sizeof(a), NULL, NULL);
	size_t pos = 3, vl;
	uint32_t t;
	const uint8_t *v;

	if (n < 3 || !a[2])
		return true;
	while (tlv_next(a, (size_t)n, &pos, &t, &v, &vl))
		if (t == 0x93 && vl == csn_len && !memcmp(v, csn, vl))
			return true;
	return false;
}

uint16_t ss_gp_scp11_pso(uint8_t owner, struct ss_gp_scp11_pso *st, uint8_t p1, uint8_t p2, const uint8_t *data,
			 size_t lc)
{
	static uint8_t set[SS_GP_EC_SET];
	struct ss_curve curve;
	struct cert c;
	struct key ca;
	uint8_t h[SS_HASH_MAX_LEN], kvn = p1 & 0x7F, kid = p2 & 0x7F;
	bool more = (p2 & 0x80) != 0, first = !st->chain;
	const uint8_t *vq, *vref;
	size_t vq_len, vref_len;
	enum ss_hash_alg alg;

	/* a new certificate (chain) forgets the OCE of an earlier one */
	if (first)
		st->oce = false;
	if (!cert_parse(data, lc, &c)) {
		st->chain = false;
		return SS_SW_ERR_DATA;
	}
	/* no authorizations of 'BF20' on this card (7.5.4) */
	if (c.bf20) {
		st->chain = false;
		return 0x6A81;
	}
	if (first) {
		/* the PK.CA-KLOC.ECDSA of P1 and P2, or of the CA identifier
		 * in the certificate (7.5.2.1) */
		if (!kvn) {
			size_t il;
			const uint8_t *id = tlv_get(c.signed_data, c.signed_len, 0x42, &il);

			if (!id || caid_key(owner, false, id, il, &kvn, &kid) < 0)
				return SS_SW_ERR_REF_NOT_FOUND;
		}
		if (!kid_ca(kid) || key_get(owner, kvn, kid, &ca) < 0 || ca.type != SS_GP_KT_EC_PUB)
			return SS_SW_ERR_REF_NOT_FOUND;
		vq = ca.v;
		vq_len = ca.v_len;
		vref = ca.ref;
		vref_len = ca.ref_len;
	} else {
		vq = st->vq;
		vq_len = st->vq_len;
		vref = st->vref;
		vref_len = st->vref_len;
	}
	/* the signature with the key of the CA or of the previous
	 * certificate; the key of the certificate on the same curve */
	if (!ref_curve(vref, vref_len, &curve, set) || c.ref_len != vref_len || memcmp(c.ref, vref, vref_len) ||
	    !ss_ecdsa_public_valid(&curve, c.q, c.q_len) || c.q[0] != 0x04 || c.q_len > SS_GP_SCP11_Q_MAX) {
		st->chain = false;
		return SW_CERT_FAILED;
	}
	alg = ss_gp_ec_hash(&curve);
	ss_hash(alg, h, c.signed_data, c.signed_len);
	if (!ss_ecdsa_verify(&curve, vq, vq_len, h, ss_hash_len(alg), c.sig, c.sig_len)) {
		st->chain = false;
		return SW_CERT_FAILED;
	}
	/* the Key Usage: signature verification for a certificate of a KA,
	 * key agreement for CERT.OCE.ECKA */
	if (more ? c.usage_len != 1 || c.usage[0] != 0x82 :
		   c.usage_len != 2 || c.usage[0] != 0x00 || c.usage[1] != 0x80) {
		st->chain = false;
		return SW_CERT_FAILED;
	}
	/* the allowlist of the CA key for the first certificate */
	if (first && !allowed(owner, kvn, kid, c.csn, c.csn_len)) {
		st->chain = false;
		return SW_NOT_ALLOWED;
	}
	if (more) {
		st->chain = true;
		memcpy(st->vq, c.q, c.q_len);
		st->vq_len = (uint8_t)c.q_len;
		memcpy(st->vref, c.ref, c.ref_len);
		st->vref_len = (uint8_t)c.ref_len;
		return SS_SW_OK;
	}
	st->chain = false;
	st->oce = true;
	memcpy(st->q, c.q, c.q_len);
	st->q_len = (uint8_t)c.q_len;
	memcpy(st->ref, c.ref, c.ref_len);
	st->ref_len = (uint8_t)c.ref_len;
	memcpy(st->subject, c.subject, c.subject_len);
	st->subject_len = (uint8_t)c.subject_len;
	st->gen = allow_gen;
	return SS_SW_OK;
}

/* ------------------------------------------------------------------------
 * MUTUAL and INTERNAL AUTHENTICATE
 * ---------------------------------------------------------------------- */

static int card_rng(void *arg, uint8_t *buf, size_t len)
{
	(void)arg;
	return ss_utils_random(buf, len) == 0 ? 0 : -1;
}

static size_t lv(uint8_t *out, const uint8_t *v, size_t len)
{
	out[0] = (uint8_t)len;
	memcpy(out + 1, v, len);
	return 1 + len;
}

uint16_t ss_gp_scp11_authenticate(uint8_t owner, struct ss_gp_scp11_pso *st, uint8_t ins, uint8_t p1, uint8_t p2,
				  const uint8_t *data, size_t lc, const struct ss_gp_scp11_ids *ids,
				  struct ss_gp_scp11_session *s, uint8_t *rsp, size_t max, size_t *rsp_len)
{
	static uint8_t set[SS_GP_EC_SET];
	static uint8_t z[2 * 66], esk[66], epk[SS_GP_SCP11_Q_MAX], kd[5 * 32], info[3 + 3 * (1 + 64)];
	static struct key sk;
	struct ss_curve curve;
	const uint8_t *a6, *f90, *kuq, *kt, *kl, *host, *eq;
	size_t al, l90, lkuq, lkt, lkl, hl = 0, eql, pos = 0, n, zl, ni, el, L;
	bool mutual = ins == 0x82, hostid;
	uint8_t kvn = p1 & 0x7F, kid = p2 & 0x7F, level;
	uint16_t sw = SS_SW_ERR_DATA;
	uint32_t t;
	int r;

	*rsp_len = 0;
	memset(s, 0, sizeof(*s));
	/* 'A6' and '5F49' */
	if (!tlv_next(data, lc, &pos, &t, &a6, &al) || t != 0xA6 || !tlv_next(data, lc, &pos, &t, &eq, &eql) ||
	    t != 0x5F49 || pos != lc)
		return SS_SW_ERR_DATA;
	f90 = tlv_get(a6, al, 0x90, &l90);
	kuq = tlv_get(a6, al, 0x95, &lkuq);
	kt = tlv_get(a6, al, 0x80, &lkt);
	kl = tlv_get(a6, al, 0x81, &lkl);
	host = tlv_get(a6, al, 0x84, &hl);
	if (!f90 || l90 != 2 || !kuq || lkuq != 1 || !kt || lkt != 1 || !kl || lkl != 1 || !tlv_all(a6, al))
		return SS_SW_ERR_DATA;
	/* SCP '11', the variant of the command (table 7-2): b2 b1 '01'
	 * SCP11a, '00' SCP11b; b3 the host and card identifiers; RFU 0 */
	hostid = (f90[1] & 0x04) != 0;
	if (f90[0] != 0x11 || (f90[1] & 0xF8) || (f90[1] & 0x03) != (mutual ? 0x01 : 0x00) ||
	    hostid != (host != NULL) || (host && !hl))
		return SS_SW_ERR_DATA;
	/* C-MAC and R-MAC, with or without encryption; AES keys */
	if ((kuq[0] != 0x34 && kuq[0] != 0x3C) || kt[0] != 0x88 || (kl[0] != 16 && kl[0] != 24 && kl[0] != 32))
		return SS_SW_ERR_DATA;
	L = kl[0];
	/* SK.SD.ECKA by P1 and P2, or by the CA-KLCC identifier (7.6.2) */
	if (mutual && !kvn) {
		size_t il;
		const uint8_t *id = tlv_get(a6, al, 0x42, &il);

		if (!id || caid_key(owner, true, id, il, &kvn, &kid) < 0)
			return SS_SW_ERR_REF_NOT_FOUND;
	} else if (tlv_get(a6, al, 0x42, &n)) {
		return SS_SW_ERR_DATA;
	}
	if (kid != (mutual ? SS_GP_SCP11_KID_A : SS_GP_SCP11_KID_B))
		return SS_SW_ERR_REF_NOT_FOUND;
	if (key_get(owner, kvn, kid, &sk) < 0 || sk.type != SS_GP_KT_EC_PRIV ||
	    !ref_curve(sk.ref, sk.ref_len, &curve, set)) {
		sw = SS_SW_ERR_REF_NOT_FOUND;
		goto out;
	}
	/* SCP11a: PK.OCE.ECKA of the PERFORM SECURITY OPERATION just
	 * before, with the allowlists as they were then (7.6.1) */
	if (mutual &&
	    (!st->oce || st->gen != allow_gen || st->ref_len != sk.ref_len || memcmp(st->ref, sk.ref, sk.ref_len))) {
		sw = SS_SW_ERR_CONDITIONS;
		goto out;
	}
	/* the host and card identifiers: SIN and SDIN */
	if (hostid && (!ids->sin_len || !ids->sdin_len)) {
		sw = SS_SW_ERR_REF_NOT_FOUND;
		goto out;
	}
	if (!ss_ecdsa_public_valid(&curve, eq, eql) || eq[0] != 0x04) {
		sw = SS_SW_ERR_DATA;
		goto out;
	}
	/* the ephemeral key pair of the SD; ShSee = ECKA(eSK.SD, ePK.OCE),
	 * then ShSss = ECKA(SK.SD, PK.OCE) (SCP11a) or ShSes =
	 * ECKA(SK.SD, ePK.OCE) (SCP11b) */
	r = ss_ec_keygen(&curve, esk, epk, card_rng, NULL);
	if (r < 0) {
		sw = SS_SW_ERR_MEMORY;
		goto out;
	}
	el = (size_t)r;
	r = ss_ecka(&curve, esk, curve.n_len, eq, eql, z);
	if (r < 0)
		goto out;
	zl = (size_t)r;
	r = mutual ? ss_ecka(&curve, sk.v, sk.v_len, st->q, st->q_len, z + zl) :
		     ss_ecka(&curve, sk.v, sk.v_len, eq, eql, z + zl);
	if (r < 0)
		goto out;
	zl += (size_t)r;
	/* SharedInfo: the Key Usage Qualifier, the key type, the key length,
	 * maybe HostID-LV, SIN-LV, SDIN-LV */
	ni = 0;
	info[ni++] = kuq[0];
	info[ni++] = kt[0];
	info[ni++] = kl[0];
	if (hostid) {
		if (hl > 64 || ids->sin_len > 64 || ids->sdin_len > 64)
			goto out;
		ni += lv(info + ni, host, hl);
		ni += lv(info + ni, ids->sin, ids->sin_len);
		ni += lv(info + ni, ids->sdin, ids->sdin_len);
	}
	/* the receipt key, S-ENC, S-MAC, S-RMAC, S-DEK (table 7-16) */
	ss_x963_kdf_sha256(kd, 5 * L, z, zl, info, ni);
	/* the receipt over 'A6', '5F49' ePK.OCE.ECKA, '5F49' ePK.SD.ECKA
	 * (table 7-17) */
	{
		static uint8_t in[256 + 2 * (3 + SS_GP_SCP11_Q_MAX)];
		size_t il = 0, a6_len = (size_t)(a6 - data) + al;

		if (a6_len + 2 * (3 + SS_GP_SCP11_Q_MAX) > sizeof(in))
			goto out;
		memcpy(in, data, a6_len);
		il = a6_len;
		in[il++] = 0x5F;
		in[il++] = 0x49;
		il += put_len(in + il, eql);
		memcpy(in + il, eq, eql);
		il += eql;
		in[il++] = 0x5F;
		in[il++] = 0x49;
		il += put_len(in + il, el);
		memcpy(in + il, epk, el);
		il += el;
		ss_aes_cmac(s->receipt, kd, L, in, il, NULL, 0);
		ss_memzero(in, sizeof(in));
	}
	/* the response: '5F49' ePK.SD.ECKA, '86' the receipt */
	if (max < 3 + el + 2 + 16) {
		sw = SS_SW_ERR_NO_SPACE;
		goto out;
	}
	n = 0;
	rsp[n++] = 0x5F;
	rsp[n++] = 0x49;
	n += put_len(rsp + n, el);
	memcpy(rsp + n, epk, el);
	n += el;
	rsp[n++] = 0x86;
	rsp[n++] = 16;
	memcpy(rsp + n, s->receipt, 16);
	n += 16;
	*rsp_len = n;
	/* the session: the Security Level of the Key Usage Qualifier (tables
	 * 4-3, 4-4), AUTHENTICATED when the Subject Identifier of the OCE is
	 * the owner's, ANY_AUTHENTICATED else; none for SCP11b */
	level = kuq[0] == 0x3C ? 0x33 : 0x11;
	if (mutual)
		level |= ids->owner_len && st->subject_len == ids->owner_len &&
					 !memcmp(st->subject, ids->owner, ids->owner_len) ?
				 0x80 :
				 0x40;
	s->variant = mutual ? 'a' : 'b';
	s->level = level;
	s->key_len = (uint8_t)L;
	memcpy(s->s_enc, kd + L, L);
	memcpy(s->s_mac, kd + 2 * L, L);
	memcpy(s->s_rmac, kd + 3 * L, L);
	memcpy(s->s_dek, kd + 4 * L, L);
	/* the OCE key is for this session only */
	st->oce = false;
	sw = SS_SW_OK;
out:
	ss_memzero(z, sizeof(z));
	ss_memzero(esk, sizeof(esk));
	ss_memzero(kd, sizeof(kd));
	ss_memzero(&sk, sizeof(sk));
	ss_memzero(info, sizeof(info));
	if (sw != SS_SW_OK)
		*rsp_len = 0;
	return sw;
}
