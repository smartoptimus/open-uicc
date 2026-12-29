/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * GBA_U of the USIM and the ISIM: AUTHENTICATE in the GBA security context
 * (3GPP TS 31.102 7.1.1.4, 7.1.1.5, 7.1.2.3, 7.1.2.4; TS 31.103 7.1.1.2,
 * 7.1.1.3) with the procedures of TS 33.220 (5.3.2, 5.3.3, Annex B).
 *
 * Bootstrapping Mode: the MAC of AUTN* is MAC* ⊕ Trunc(SHA-256(IK)), or
 * Trunc(SHA-1(IK)) on a card set up for SHA-1 (TS 33.220 5.3.2 step 4),
 * then AUTN is checked as in the 3G or IMS AKA context. The card keeps
 * Ks = CK || IK and puts RAND into EF.GBABP; RES goes out with its least
 * significant bit flipped.
 *
 * NAF Derivation Mode: Ks_ext_NAF = KDF(Ks, "gba-me", RAND, IMPI, NAF_Id)
 * goes out, Ks_int_NAF = KDF(Ks, "gba-u", ...) stays (TS 33.220 B.2, B.3);
 * EF.GBANL gets the NAF_ID with the B-TID of EF.GBABP, in the record of that
 * NAF_ID, a free one, or the one used least recently.
 *
 * The keys live in the internal EF a023 (40-byte records):
 *   record 1, 2: Ks of the USIM, of the ISIM: state ('01' valid, 'FF'
 *                none), Ks (32), options (b1: SHA-1 for the MAC
 *                modification instead of SHA-256)
 *   records 3..: Ks_int_NAF: application ('00' USIM, '01' ISIM, 'FF'
 *                free), record of EF.GBANL, use counter (4), Ks_int_NAF (32)
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "../crypto/ss_hash.h"
#include "../crypto/ss_sha1.h"
#include "../crypto/ss_sha256.h"
#include "../milenage/ss_milenage.h"
#include "apdu.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "sw.h"
#include "uicc_auth.h"
#include "uicc_gba.h"
#include "uicc_lchan.h"
#include "utils.h"

#define GBA_KEYS_FID 0xA023
#define GBA_REC_LEN 40
#define GBA_REC_NAF_FIRST 3
#define KS_VALID 0x01
#define KS_OPT_SHA1 0x01
#define KS_LEN 32
#define NAF_KEY_LEN 32
#define NAF_FREE 0xFF

#define USIM_GBABP_FID 0x6FD6
#define USIM_GBANL_FID 0x6FDA
#define ISIM_GBABP_FID 0x6FD5
#define ISIM_GBANL_FID 0x6FD7

#define TAG_BOOTSTRAP 0xDD
#define TAG_NAF 0xDE
#define TAG_SUCCESS 0xDB
#define TAG_SYNC_FAILURE 0xDC
#define TAG_NAF_ID 0x80
#define TAG_BTID 0x81

#define GBABP_MAX 255

/* ------------------------------------------------------------------------
 * Files
 * ---------------------------------------------------------------------- */

static int gba_path(struct ss_list *path, uint16_t fid, size_t *rec_len)
{
	struct ss_file *file;

	ss_fs_init(path);
	if (ss_fs_select(path, fid) < 0)
		return -1;
	file = ss_get_file_from_path(path);
	if (!file || !file->fcp_file_descr || file->fcp_file_descr->record_len != GBA_REC_LEN) {
		ss_path_reset(path);
		return -1;
	}
	if (rec_len)
		*rec_len = file->fcp_file_descr->record_len;
	return file->fcp_file_descr->number_of_records;
}

static int key_rec_read(unsigned int no, uint8_t rec[GBA_REC_LEN])
{
	struct ss_list path;
	struct ss_buf *b;
	int n = gba_path(&path, GBA_KEYS_FID, NULL), rc = -1;

	if (n >= (int)no) {
		b = ss_fs_read_file_record(&path, no);
		if (b && b->len == GBA_REC_LEN) {
			memcpy(rec, b->data, GBA_REC_LEN);
			rc = 0;
		}
		if (b) {
			ss_memzero(b->data, b->len);
			ss_buf_free(b);
		}
	}
	if (n >= 0)
		ss_path_reset(&path);
	return rc;
}

static int key_rec_write(unsigned int no, const uint8_t rec[GBA_REC_LEN])
{
	struct ss_list path;
	int n = gba_path(&path, GBA_KEYS_FID, NULL), rc = -1;

	if (n >= (int)no)
		rc = ss_fs_write_file_record(&path, no, rec, GBA_REC_LEN) < 0 ? -1 : 0;
	if (n >= 0)
		ss_path_reset(&path);
	return rc;
}

static int key_rec_count(void)
{
	struct ss_list path;
	int n = gba_path(&path, GBA_KEYS_FID, NULL);

	if (n >= 0)
		ss_path_reset(&path);
	return n;
}

/* An EF of the application's ADF */
static int adf_ef(const struct ss_lchan *lchan, uint16_t fid, struct ss_list *path)
{
	if (ss_fs_utils_path_select(path, &lchan->adf_path) < 0)
		return -1;
	if (ss_fs_select(path, fid) < 0) {
		ss_path_reset(path);
		return -1;
	}
	return 0;
}

/* EF.GBABP: RAND, B-TID; false if it cannot be read */
static bool gbabp_read(const struct ss_lchan *lchan, int app, uint8_t *rand, size_t *rand_len, uint8_t *btid,
		       size_t *btid_len)
{
	struct ss_list path;
	struct ss_buf *b;
	size_t len, pos;
	bool ok = false;

	if (adf_ef(lchan, app == SS_AUTH_APP_ISIM ? ISIM_GBABP_FID : USIM_GBABP_FID, &path) < 0)
		return false;
	len = ss_storage_get_file_len(&path);
	b = ss_storage_read_file(&path, 0, len);
	ss_path_reset(&path);
	if (!b)
		return false;
	pos = 0;
	if (b->len >= 1 && b->data[0] <= 16 && 1u + b->data[0] < b->len) {
		*rand_len = b->data[0];
		memcpy(rand, b->data + 1, *rand_len);
		pos = 1u + *rand_len;
		if (b->data[pos] != 0xFF && pos + 1 + b->data[pos] <= b->len) {
			*btid_len = b->data[pos];
			memcpy(btid, b->data + pos + 1, *btid_len);
			ok = true;
		}
	}
	ss_buf_free(b);
	return ok;
}

/* EF.GBABP after a bootstrapping: the new RAND; B-TID and key lifetime
 * empty until the ME writes them (TS 31.102 7.1.1.4) */
static int gbabp_write_rand(const struct ss_lchan *lchan, int app, const uint8_t rand[16])
{
	struct ss_list path;
	uint8_t buf[GBABP_MAX];
	size_t len;
	int rc = -1;

	if (adf_ef(lchan, app == SS_AUTH_APP_ISIM ? ISIM_GBABP_FID : USIM_GBABP_FID, &path) < 0)
		return -1;
	len = ss_storage_get_file_len(&path);
	if (len >= 19 && len <= sizeof(buf)) {
		memset(buf, 0xFF, len);
		buf[0] = 16;
		memcpy(buf + 1, rand, 16);
		buf[17] = 0x00;
		buf[18] = 0x00;
		rc = ss_storage_write_file(&path, buf, 0, len) < 0 ? -1 : 0;
	}
	ss_path_reset(&path);
	return rc;
}

/* ------------------------------------------------------------------------
 * KDF of TS 33.220 B.2: HMAC-SHA-256(Key, FC || P0 || L0 || P1 || L1 ...)
 * ---------------------------------------------------------------------- */

void ss_uicc_gba_kdf(const uint8_t *key, size_t key_len, uint8_t fc, const struct ss_uicc_gba_param *p, size_t n,
		     uint8_t out[32])
{
	struct ss_hmac h;
	uint8_t l[2];
	size_t i;

	ss_hmac_init(&h, SS_HASH_SHA256, key, key_len);
	ss_hmac_update(&h, &fc, 1);
	for (i = 0; i < n; i++) {
		l[0] = (uint8_t)(p[i].len >> 8);
		l[1] = (uint8_t)p[i].len;
		ss_hmac_update(&h, p[i].data, p[i].len);
		ss_hmac_update(&h, l, 2);
	}
	ss_hmac_final(&h, out);
}

/* ------------------------------------------------------------------------
 * Bootstrapping Mode
 * ---------------------------------------------------------------------- */

static void put_lv(struct ss_apdu *apdu, const uint8_t *v, size_t len)
{
	apdu->rsp[apdu->rsp_len++] = (uint8_t)len;
	memcpy(apdu->rsp + apdu->rsp_len, v, len);
	apdu->rsp_len += len;
}

static int bootstrap(struct ss_apdu *apdu, int app, const uint8_t *d, size_t len)
{
	struct ss_milenage_result res;
	uint8_t autn[16], ik[16], h[SS_SHA256_LEN], rec[GBA_REC_LEN];
	const uint8_t *rand;
	unsigned int i;
	int rc;

	/* DD L RAND L AUTN* */
	if (len < 2 || d[1] != 16 || len < 3u + 16 || d[18] != 16 || len != 3u + 16 + 16) {
		apdu->sw = SS_SW_ERR_LENGTH;
		return 0;
	}
	rand = d + 2;
	memcpy(autn, d + 19, 16);
	if (key_rec_read((unsigned int)app + 1, rec) < 0) {
		SS_LOGP(SAUTH, LERROR, "GBA: no key file\n");
		return -EINVAL;
	}
	/* MAC = MAC* ⊕ Trunc(SHA-256(IK)), or SHA-1 (TS 33.220 5.3.2) */
	if (ss_uicc_auth_ik(app, rand, ik) < 0) {
		ss_memzero(rec, sizeof(rec));
		return -EINVAL;
	}
	if (rec[33] != 0xFF && (rec[33] & KS_OPT_SHA1))
		ss_sha1(h, ik, sizeof(ik));
	else
		ss_sha256(h, ik, sizeof(ik));
	for (i = 0; i < 8; i++)
		autn[8 + i] ^= h[i];
	ss_memzero(ik, sizeof(ik));
	ss_memzero(h, sizeof(h));

	rc = ss_uicc_auth_aka(app, rand, autn, &res);
	switch (rc) {
	case SS_MILENAGE_OK:
		rec[0] = KS_VALID;
		memcpy(rec + 1, res.ck, 16);
		memcpy(rec + 17, res.ik, 16);
		if (key_rec_write((unsigned int)app + 1, rec) < 0 || gbabp_write_rand(apdu->lchan, app, rand) < 0) {
			rc = -EINVAL;
			break;
		}
		res.res[res.res_len - 1] ^= 0x01;
		apdu->rsp[0] = TAG_SUCCESS;
		apdu->rsp_len = 1;
		put_lv(apdu, res.res, res.res_len);
		SS_LOGP(SAUTH, LDEBUG, "GBA: bootstrapped\n");
		rc = 0;
		break;
	case SS_MILENAGE_SYNC_FAILURE:
		apdu->rsp[0] = TAG_SYNC_FAILURE;
		apdu->rsp_len = 1;
		put_lv(apdu, res.auts, sizeof(res.auts));
		rc = 0;
		break;
	case SS_MILENAGE_MAC_FAILURE:
		SS_LOGP(SAUTH, LERROR, "GBA: MAC wrong\n");
		apdu->sw = SS_SW_ERR_AUTH_FAILED;
		rc = -1;
		break;
	default:
		rc = -1;
		break;
	}
	ss_memzero(&res, sizeof(res));
	ss_memzero(rec, sizeof(rec));
	return rc;
}

/* ------------------------------------------------------------------------
 * NAF Derivation Mode
 * ---------------------------------------------------------------------- */

/* The record of EF.GBANL with this NAF_ID, else a free one; 0 for none */
static unsigned int gbanl_find(struct ss_list *path, int n, size_t rec_len, const uint8_t *naf, size_t naf_len,
			       unsigned int *free_rec)
{
	struct ss_buf *b;
	unsigned int r, found = 0;

	*free_rec = 0;
	for (r = 1; r <= (unsigned int)n && !found; r++) {
		b = ss_fs_read_file_record(path, r);
		if (!b)
			continue;
		if (b->len == rec_len && b->data[0] == TAG_NAF_ID && b->len >= 2u + b->data[1] &&
		    b->data[1] == naf_len && !memcmp(b->data + 2, naf, naf_len))
			found = r;
		else if (b->len && b->data[0] == 0xFF && !*free_rec)
			*free_rec = r;
		ss_buf_free(b);
	}
	return found;
}

/* The Ks_int_NAF record of a record of EF.GBANL, else a free one, else
 * the one used least recently; its number (from 1); the largest use
 * counter to *top */
static unsigned int naf_key_slot(int app, unsigned int gbanl_rec, uint32_t *top)
{
	uint8_t rec[GBA_REC_LEN];
	unsigned int r, mine = 0, free_rec = 0, oldest = 0;
	uint32_t c, oldest_c = UINT32_MAX;
	int n = key_rec_count();

	*top = 0;
	for (r = GBA_REC_NAF_FIRST; n > 0 && r <= (unsigned int)n; r++) {
		if (key_rec_read(r, rec) < 0)
			continue;
		if (rec[0] == NAF_FREE) {
			if (!free_rec)
				free_rec = r;
			continue;
		}
		c = (uint32_t)rec[2] << 24 | (uint32_t)rec[3] << 16 | (uint32_t)rec[4] << 8 | rec[5];
		if (c > *top)
			*top = c;
		if (rec[0] == (uint8_t)app && rec[1] == gbanl_rec)
			mine = r;
		if (c < oldest_c) {
			oldest_c = c;
			oldest = r;
		}
	}
	ss_memzero(rec, sizeof(rec));
	return mine ? mine : free_rec ? free_rec : oldest;
}

/* The record of EF.GBANL whose Ks_int_NAF was used least recently (TS
 * 31.102 7.1.1.5), 1 if none has a key */
static unsigned int gbanl_oldest(int app, int n)
{
	uint8_t rec[GBA_REC_LEN];
	unsigned int r, best = 1;
	uint32_t c, best_c = UINT32_MAX;
	int k = key_rec_count();

	for (r = GBA_REC_NAF_FIRST; k > 0 && r <= (unsigned int)k; r++) {
		if (key_rec_read(r, rec) < 0 || rec[0] != (uint8_t)app || rec[1] == 0 || rec[1] > n)
			continue;
		c = (uint32_t)rec[2] << 24 | (uint32_t)rec[3] << 16 | (uint32_t)rec[4] << 8 | rec[5];
		if (c < best_c) {
			best_c = c;
			best = rec[1];
		}
	}
	ss_memzero(rec, sizeof(rec));
	return best;
}

static int naf_derivation(struct ss_apdu *apdu, int app, const uint8_t *d, size_t len)
{
	static const uint8_t gba_me[] = { 'g', 'b', 'a', '-', 'm', 'e' };
	static const uint8_t gba_u[] = { 'g', 'b', 'a', '-', 'u' };
	struct ss_uicc_gba_param p[4];
	uint8_t ks[GBA_REC_LEN], rand[16], btid[GBABP_MAX], ext[32], rec[GBA_REC_LEN], nl[GBABP_MAX];
	const uint8_t *naf, *impi;
	size_t naf_len, impi_len, rand_len = 0, btid_len = 0, rec_len = 0, pos;
	unsigned int gbanl_rec, free_rec, slot;
	struct ss_list path;
	uint32_t top;
	int n, rc = -1;

	/* DE L NAF_ID L IMPI */
	if (len < 2 || len < 3u + d[1] || len != 3u + d[1] + d[2 + d[1]] || !d[1]) {
		apdu->sw = SS_SW_ERR_LENGTH;
		return 0;
	}
	naf_len = d[1];
	naf = d + 2;
	impi_len = d[2 + naf_len];
	impi = d + 3 + naf_len;

	/* the key material of the last bootstrapping, else '6985' */
	if (key_rec_read((unsigned int)app + 1, ks) < 0 || ks[0] != KS_VALID ||
	    !gbabp_read(apdu->lchan, app, rand, &rand_len, btid, &btid_len) || rand_len != 16) {
		SS_LOGP(SAUTH, LERROR, "GBA: no bootstrapped key material\n");
		ss_memzero(ks, sizeof(ks));
		apdu->sw = SS_SW_ERR_CONDITIONS;
		return 0;
	}

	/* EF.GBANL: the record of the NAF_ID, a free one, or the one of the
	 * least recently used Ks_int_NAF */
	if (adf_ef(apdu->lchan, app == SS_AUTH_APP_ISIM ? ISIM_GBANL_FID : USIM_GBANL_FID, &path) < 0) {
		ss_memzero(ks, sizeof(ks));
		return -EINVAL;
	}
	{
		struct ss_file *f = ss_get_file_from_path(&path);

		n = f && f->fcp_file_descr ? f->fcp_file_descr->number_of_records : 0;
		rec_len = f && f->fcp_file_descr ? f->fcp_file_descr->record_len : 0;
	}
	if (n <= 0 || rec_len > sizeof(nl) || 4u + naf_len + btid_len > rec_len || naf_len > 127 || btid_len > 127) {
		SS_LOGP(SAUTH, LERROR, "GBA: NAF_ID and B-TID do not fit EF.GBANL\n");
		apdu->sw = SS_SW_ERR_NO_SPACE;
		rc = 0;
		goto out;
	}
	gbanl_rec = gbanl_find(&path, n, rec_len, naf, naf_len, &free_rec);
	if (!gbanl_rec)
		gbanl_rec = free_rec ? free_rec : gbanl_oldest(app, n);

	p[0].data = gba_me;
	p[0].len = sizeof(gba_me);
	p[1].data = rand;
	p[1].len = 16;
	p[2].data = impi;
	p[2].len = impi_len;
	p[3].data = naf;
	p[3].len = naf_len;
	ss_uicc_gba_kdf(ks + 1, KS_LEN, 0x01, p, 4, ext);

	/* Ks_int_NAF in the key file, with the newest use counter */
	slot = naf_key_slot(app, gbanl_rec, &top);
	if (!slot)
		goto out;
	p[0].data = gba_u;
	p[0].len = sizeof(gba_u);
	memset(rec, 0xFF, sizeof(rec));
	rec[0] = (uint8_t)app;
	rec[1] = (uint8_t)gbanl_rec;
	top++;
	rec[2] = (uint8_t)(top >> 24);
	rec[3] = (uint8_t)(top >> 16);
	rec[4] = (uint8_t)(top >> 8);
	rec[5] = (uint8_t)top;
	ss_uicc_gba_kdf(ks + 1, KS_LEN, 0x01, p, 4, rec + 6);
	/* a key of another record of EF.GBANL for this slot goes */
	if (key_rec_write(slot, rec) < 0)
		goto out;

	/* EF.GBANL: NAF_ID '80', B-TID '81' */
	memset(nl, 0xFF, rec_len);
	pos = 0;
	nl[pos++] = TAG_NAF_ID;
	nl[pos++] = (uint8_t)naf_len;
	memcpy(nl + pos, naf, naf_len);
	pos += naf_len;
	nl[pos++] = TAG_BTID;
	nl[pos++] = (uint8_t)btid_len;
	memcpy(nl + pos, btid, btid_len);
	if (ss_fs_write_file_record(&path, gbanl_rec, nl, rec_len) < 0)
		goto out;

	apdu->rsp[0] = TAG_SUCCESS;
	apdu->rsp_len = 1;
	put_lv(apdu, ext, sizeof(ext));
	rc = 0;
out:
	ss_path_reset(&path);
	ss_memzero(ks, sizeof(ks));
	ss_memzero(ext, sizeof(ext));
	ss_memzero(rec, sizeof(rec));
	return rc;
}

int ss_uicc_gba_authenticate(struct ss_apdu *apdu, int app)
{
	if (apdu->lc < 1) {
		apdu->sw = SS_SW_ERR_LENGTH;
		return 0;
	}
	switch (apdu->cmd[0]) {
	case TAG_BOOTSTRAP:
		return bootstrap(apdu, app, apdu->cmd, apdu->lc);
	case TAG_NAF:
		return naf_derivation(apdu, app, apdu->cmd, apdu->lc);
	default:
		apdu->sw = SS_SW_ERR_DATA;
		return 0;
	}
}

int ss_uicc_gba_ks_int_naf(int app, const uint8_t *naf, size_t naf_len, uint8_t key[32], uint8_t *btid,
			   size_t *btid_len, const struct ss_lchan *lchan)
{
	struct ss_list path;
	struct ss_buf *b;
	uint8_t rec[GBA_REC_LEN];
	unsigned int gbanl_rec, free_rec, r;
	size_t rec_len;
	int n, k, rc = -1;

	if (adf_ef(lchan, app == SS_AUTH_APP_ISIM ? ISIM_GBANL_FID : USIM_GBANL_FID, &path) < 0)
		return -1;
	{
		struct ss_file *f = ss_get_file_from_path(&path);

		n = f && f->fcp_file_descr ? f->fcp_file_descr->number_of_records : 0;
		rec_len = f && f->fcp_file_descr ? f->fcp_file_descr->record_len : 0;
	}
	gbanl_rec = n > 0 ? gbanl_find(&path, n, rec_len, naf, naf_len, &free_rec) : 0;
	if (gbanl_rec && btid && btid_len) {
		b = ss_fs_read_file_record(&path, gbanl_rec);
		*btid_len = 0;
		if (b && b->len > 3u + b->data[1] && b->data[2 + b->data[1]] == TAG_BTID &&
		    3u + b->data[1] + b->data[3 + b->data[1]] < b->len) {
			*btid_len = b->data[3 + b->data[1]];
			memcpy(btid, b->data + 4 + b->data[1], *btid_len);
		}
		ss_buf_free(b);
	}
	ss_path_reset(&path);
	k = key_rec_count();
	for (r = GBA_REC_NAF_FIRST; gbanl_rec && k > 0 && r <= (unsigned int)k; r++) {
		uint32_t top;

		if (key_rec_read(r, rec) < 0 || rec[0] != (uint8_t)app || rec[1] != gbanl_rec)
			continue;
		memcpy(key, rec + 6, 32);
		/* the key used last (TS 31.102 7.1.1.5) */
		naf_key_slot(app, gbanl_rec, &top);
		top++;
		rec[2] = (uint8_t)(top >> 24);
		rec[3] = (uint8_t)(top >> 16);
		rec[4] = (uint8_t)(top >> 8);
		rec[5] = (uint8_t)top;
		rc = key_rec_write(r, rec) < 0 ? -1 : 0;
		break;
	}
	ss_memzero(rec, sizeof(rec));
	return rc;
}

/* ------------------------------------------------------------------------
 * MBMS (uicc_mbms.c): the MUK is the Ks_int_NAF of the BM-SC, identified
 * by the FQDN of the BM-SC (NAF_ID without the 5 bytes of the Ua security
 * protocol identifier) and the B-TID (TS 33.246 6.1)
 * ---------------------------------------------------------------------- */

#define UA_ID_LEN 5

/* The record of EF.GBANL whose NAF_ID is fqdn and a Ua security protocol
 * identifier; its B-TID to btid (255 bytes) */
static unsigned int gbanl_find_fqdn(const struct ss_lchan *lchan, int app, const uint8_t *fqdn, size_t fqdn_len,
				    uint8_t *btid, size_t *btid_len)
{
	struct ss_list path;
	struct ss_buf *b;
	unsigned int r, found = 0;
	int n;

	*btid_len = 0;
	if (adf_ef(lchan, app == SS_AUTH_APP_ISIM ? ISIM_GBANL_FID : USIM_GBANL_FID, &path) < 0)
		return 0;
	{
		struct ss_file *f = ss_get_file_from_path(&path);

		n = f && f->fcp_file_descr ? f->fcp_file_descr->number_of_records : 0;
	}
	for (r = 1; r <= (unsigned int)n && !found; r++) {
		b = ss_fs_read_file_record(&path, r);
		if (!b)
			continue;
		if (b->len >= 2 && b->data[0] == TAG_NAF_ID && b->data[1] == fqdn_len + UA_ID_LEN &&
		    b->len >= 4u + b->data[1] && !memcmp(b->data + 2, fqdn, fqdn_len) &&
		    b->data[2 + b->data[1]] == TAG_BTID && 4u + b->data[1] + b->data[3 + b->data[1]] <= b->len) {
			found = r;
			*btid_len = b->data[3 + b->data[1]];
			memcpy(btid, b->data + 4 + b->data[1], *btid_len);
		}
		ss_buf_free(b);
	}
	ss_path_reset(&path);
	return found;
}

int ss_uicc_gba_muk(const struct ss_lchan *lchan, int app, const uint8_t *fqdn, size_t fqdn_len, const uint8_t *btid,
		    size_t btid_len, uint8_t key[32])
{
	uint8_t rec[GBA_REC_LEN], b[255];
	unsigned int gbanl_rec, r;
	size_t bl;
	int k, rc = -1;

	gbanl_rec = gbanl_find_fqdn(lchan, app, fqdn, fqdn_len, b, &bl);
	if (!gbanl_rec)
		return -1;
	if (bl != btid_len || memcmp(b, btid, bl))
		return 1;
	k = key_rec_count();
	for (r = GBA_REC_NAF_FIRST; k > 0 && r <= (unsigned int)k; r++) {
		uint32_t top;

		if (key_rec_read(r, rec) < 0 || rec[0] != (uint8_t)app || rec[1] != gbanl_rec)
			continue;
		memcpy(key, rec + 6, 32);
		naf_key_slot(app, gbanl_rec, &top);
		top++;
		rec[2] = (uint8_t)(top >> 24);
		rec[3] = (uint8_t)(top >> 16);
		rec[4] = (uint8_t)(top >> 8);
		rec[5] = (uint8_t)top;
		rc = key_rec_write(r, rec) < 0 ? -1 : 0;
		break;
	}
	ss_memzero(rec, sizeof(rec));
	return rc;
}

void ss_uicc_gba_delete_muk(const struct ss_lchan *lchan, int app, const uint8_t *fqdn, size_t fqdn_len,
			    const uint8_t *btid, size_t btid_len)
{
	uint8_t rec[GBA_REC_LEN], b[255], rand[16], cur[255];
	unsigned int gbanl_rec, r;
	size_t bl, rl = 0, cl = 0;
	struct ss_list path;
	int k;

	/* the Ks_int_NAF of the NAF_ID and its record of EF.GBANL */
	gbanl_rec = gbanl_find_fqdn(lchan, app, fqdn, fqdn_len, b, &bl);
	if (gbanl_rec) {
		k = key_rec_count();
		for (r = GBA_REC_NAF_FIRST; k > 0 && r <= (unsigned int)k; r++) {
			if (key_rec_read(r, rec) < 0 || rec[0] != (uint8_t)app || rec[1] != gbanl_rec)
				continue;
			memset(rec, 0xFF, sizeof(rec));
			key_rec_write(r, rec);
		}
		if (adf_ef(lchan, app == SS_AUTH_APP_ISIM ? ISIM_GBANL_FID : USIM_GBANL_FID, &path) == 0) {
			struct ss_file *f = ss_get_file_from_path(&path);
			uint8_t ff[255];

			if (f && f->fcp_file_descr && f->fcp_file_descr->record_len <= sizeof(ff)) {
				memset(ff, 0xFF, sizeof(ff));
				ss_fs_write_file_record(&path, gbanl_rec, ff, f->fcp_file_descr->record_len);
			}
			ss_path_reset(&path);
		}
	}
	/* Ks of the same B-TID, and EF.GBABP */
	if (gbabp_read(lchan, app, rand, &rl, cur, &cl) && cl == btid_len && !memcmp(cur, btid, cl) &&
	    key_rec_read((unsigned int)app + 1, rec) == 0) {
		memset(rec, 0xFF, 33);
		key_rec_write((unsigned int)app + 1, rec);
		if (adf_ef(lchan, app == SS_AUTH_APP_ISIM ? ISIM_GBABP_FID : USIM_GBABP_FID, &path) == 0) {
			size_t len = ss_storage_get_file_len(&path);
			uint8_t ff[GBABP_MAX];

			if (len <= sizeof(ff)) {
				memset(ff, 0xFF, len);
				ss_storage_write_file(&path, ff, 0, len);
			}
			ss_path_reset(&path);
		}
	}
	ss_memzero(rec, sizeof(rec));
}
