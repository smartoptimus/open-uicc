/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * GBA-based Local Key Establishment of the USIM and the ISIM (3GPP TS
 * 31.102 7.1.1.11, 7.1.1.12, 7.1.2.6; TS 31.103 7.1.1.5, 7.1.1.6, 7.1.2.5;
 * TS 33.110 5, Annex A): AUTHENTICATE (ODD) in the Local Key Establishment
 * context, data object '73'.
 *
 * Key Derivation mode: control '80' '01', Counter Limit '81', request MAC
 * '82', Key Identifier 'A0' { NAF_ID '83', Terminal_ID '84',
 * Terminal_appli_ID '85', UICC_appli_ID '86', RANDx '87' }. With the
 * Ks_int_NAF of the NAF_ID and the B-TID of its record of EF.GBANL:
 *   Ks_local = KDF(Ks_int_NAF, B-TID, Terminal_ID, ICCID, Terminal_appli_ID,
 *                  UICC_appli_ID, RANDx, Counter Limit)        (FC '01')
 *   MAC = HMAC-SHA-256(Ks_local, NAF_ID || Terminal_ID || ICCID ||
 *         Terminal_appli_ID || UICC_appli_ID || RANDx || Counter Limit),
 *         its first 16 bytes
 * the response: control 'DB' and the MAC of "verification successful".
 * This card authorizes every Terminal_appli_ID/UICC_appli_ID association
 * and Terminal_ID (TS 33.110 5 step 12 leaves this to a local policy).
 *
 * Key Availability Check mode: control '02' and the Key Identifier; control
 * 'DB' when the Ks_local is there, else '6A88'.
 *
 * The keys live in the internal EF a024 (120-byte records, the least
 * recently used one replaced when all are taken):
 *   application ('00' USIM, '01' ISIM, 'FF' free), use counter (4),
 *   SHA-256 of the Key Identifier (32), Ks_local (32), Counter Limit (16),
 *   SHA-256 of the Ks_Local_Ref of TS 102 484 5.1.4 (32), the Master SAs
 *   made with it (2, uicc_sc.c), 'FF'
 * One Ks_local per Ks_Local_Ref (TS 102 484 5.1.4.1): a new one takes the
 * record of the old, whose secure channels end with it (uicc_sc.c).
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "../crypto/ss_aes.h"
#include "../crypto/ss_hash.h"
#include "../crypto/ss_sha256.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "sw.h"
#include "uicc_auth.h"
#include "uicc_gba.h"
#include "uicc_lchan.h"
#include "uicc_lke.h"
#include "uicc_sc.h"
#include "utils.h"

#define LKE_FID 0xA024
#define LKE_REC_LEN 120
#define ICCID_FID 0x2FE2
#define ICCID_LEN 10

#define TAG_CONTROL 0x80
#define TAG_COUNTER_LIMIT 0x81
#define TAG_MAC 0x82
#define TAG_KEY_ID 0xA0
#define TAG_NAF_ID 0x83
#define TAG_TERMINAL_ID 0x84
#define TAG_TERMINAL_APPLI 0x85
#define TAG_UICC_APPLI 0x86
#define TAG_RANDX 0x87
#define MODE_DERIVATION 0x01
#define MODE_AVAILABILITY 0x02
#define STATUS_OK 0xDB

#define MAC_LEN 16
#define COUNTER_LIMIT_LEN 16
#define KEY_ID_PARTS 5

/* the value of the first TLV with a one-byte tag in d; NULL if none or the
 * coding is wrong */
static const uint8_t *find(const uint8_t *d, size_t n, uint8_t tag, size_t *len)
{
	size_t pos = 0, l, h;

	while (pos + 2 <= n) {
		if (d[pos + 1] < 0x80) {
			l = d[pos + 1];
			h = 2;
		} else if (d[pos + 1] == 0x81 && pos + 3 <= n) {
			l = d[pos + 2];
			h = 3;
		} else {
			return NULL;
		}
		if (pos + h + l > n)
			return NULL;
		if (d[pos] == tag) {
			*len = l;
			return d + pos + h;
		}
		pos += h + l;
	}
	return NULL;
}

struct key_id {
	const uint8_t *v[KEY_ID_PARTS];
	size_t len[KEY_ID_PARTS];
};

/* NAF_ID, Terminal_ID, Terminal_appli_ID, UICC_appli_ID, RANDx of 'A0',
 * all present, of the lengths of TS 33.110 A.2 */
static bool key_id_parse(const uint8_t *d, size_t n, struct key_id *k)
{
	static const uint8_t tags[KEY_ID_PARTS] = { TAG_NAF_ID, TAG_TERMINAL_ID, TAG_TERMINAL_APPLI, TAG_UICC_APPLI,
						    TAG_RANDX };
	static const size_t max[KEY_ID_PARTS] = { 255, 10, 32, 16, 16 };
	unsigned int i;

	for (i = 0; i < KEY_ID_PARTS; i++) {
		k->v[i] = find(d, n, tags[i], &k->len[i]);
		if (!k->v[i] || k->len[i] > max[i])
			return false;
	}
	return true;
}

/* SHA-256 over the parts, each with its length on two bytes */
static void key_id_digest(const struct key_id *k, uint8_t out[32])
{
	struct ss_sha256_ctx c;
	uint8_t l[2];
	unsigned int i;

	ss_sha256_init(&c);
	for (i = 0; i < KEY_ID_PARTS; i++) {
		l[0] = (uint8_t)(k->len[i] >> 8);
		l[1] = (uint8_t)k->len[i];
		ss_sha256_update(&c, l, 2);
		ss_sha256_update(&c, k->v[i], k->len[i]);
	}
	ss_sha256_final(&c, out);
}

static int lke_path(struct ss_list *path)
{
	struct ss_file *file;

	ss_fs_init(path);
	if (ss_fs_select(path, LKE_FID) < 0)
		return -1;
	file = ss_get_file_from_path(path);
	if (!file || !file->fcp_file_descr || file->fcp_file_descr->record_len != LKE_REC_LEN) {
		ss_path_reset(path);
		return -1;
	}
	return file->fcp_file_descr->number_of_records;
}

/* The record of this application and digest (from 1), 0 if none; the
 * record to take for a new one (a free one, else the least recently used)
 * to *spare, the largest use counter to *top */
static unsigned int lke_find(struct ss_list *path, int n, int app, const uint8_t digest[32], unsigned int *spare,
			     uint32_t *top, uint8_t *found)
{
	struct ss_buf *b;
	unsigned int r, hit = 0, free_rec = 0, oldest = 0;
	uint32_t c, oldest_c = UINT32_MAX;

	*top = 0;
	for (r = 1; r <= (unsigned int)n; r++) {
		b = ss_fs_read_file_record(path, r);
		if (!b || b->len != LKE_REC_LEN) {
			ss_buf_free(b);
			continue;
		}
		if (b->data[0] == 0xFF) {
			if (!free_rec)
				free_rec = r;
		} else {
			c = (uint32_t)b->data[1] << 24 | (uint32_t)b->data[2] << 16 | (uint32_t)b->data[3] << 8 |
			    b->data[4];
			if (c > *top)
				*top = c;
			if (c < oldest_c) {
				oldest_c = c;
				oldest = r;
			}
			if (b->data[0] == (uint8_t)app && !hit && ss_ct_memcmp(b->data + 5, digest, 32) == 0) {
				hit = r;
				if (found)
					memcpy(found, b->data, LKE_REC_LEN);
			}
		}
		ss_memzero(b->data, b->len);
		ss_buf_free(b);
	}
	*spare = free_rec ? free_rec : oldest;
	return hit;
}

/* The record of a Ks_Local_Ref digest, 0 for none */
static unsigned int lke_find_ref(struct ss_list *path, int n, const uint8_t ref[32])
{
	struct ss_buf *b;
	unsigned int no, hit = 0;

	for (no = 1; no <= (unsigned int)n && !hit; no++) {
		b = ss_fs_read_file_record(path, no);
		if (b && b->len == LKE_REC_LEN && b->data[0] != 0xFF && !memcmp(b->data + 85, ref, 32))
			hit = no;
		if (b) {
			ss_memzero(b->data, b->len);
			ss_buf_free(b);
		}
	}
	return hit;
}

static int read_iccid(uint8_t iccid[ICCID_LEN])
{
	struct ss_list path;
	struct ss_buf *b;
	int rc = -1;

	ss_fs_init(&path);
	if (ss_fs_select(&path, ICCID_FID) == 0) {
		b = ss_storage_read_file(&path, 0, ICCID_LEN);
		if (b && b->len == ICCID_LEN) {
			memcpy(iccid, b->data, ICCID_LEN);
			rc = 0;
		}
		ss_buf_free(b);
	}
	ss_path_reset(&path);
	return rc;
}

static void put_tlv(uint8_t *out, size_t *pos, uint8_t tag, const uint8_t *v, size_t len)
{
	out[(*pos)++] = tag;
	out[(*pos)++] = (uint8_t)len;
	memcpy(out + *pos, v, len);
	*pos += len;
}

static uint16_t derive(const struct ss_lchan *lchan, int app, const uint8_t *in, size_t in_len, uint8_t *out,
		       size_t *out_len)
{
	static const char ok[] = "verification successful";
	struct ss_uicc_gba_param p[7];
	struct key_id k;
	struct ss_hmac h;
	struct ss_list path;
	uint8_t ks_int[32], btid[255], iccid[ICCID_LEN], ks_local[32], mac[32], rec[LKE_REC_LEN], digest[32], ref[32],
		status;
	const uint8_t *kid, *limit, *req_mac;
	size_t kid_len = 0, limit_len = 0, mac_len = 0, btid_len = 0, pos = 0;
	unsigned int spare, hit;
	uint32_t top;
	uint16_t sw = SS_SW_OK;
	int n;

	kid = find(in, in_len, TAG_KEY_ID, &kid_len);
	limit = find(in, in_len, TAG_COUNTER_LIMIT, &limit_len);
	req_mac = find(in, in_len, TAG_MAC, &mac_len);
	if (!kid || !limit || !req_mac || limit_len != COUNTER_LIMIT_LEN || mac_len != MAC_LEN ||
	    !key_id_parse(kid, kid_len, &k))
		return SS_SW_ERR_DATA;
	/* the Ks_int_NAF of the NAF Key Centre, else '6A88' */
	if (ss_uicc_gba_ks_int_naf(app, k.v[0], k.len[0], ks_int, btid, &btid_len, lchan) < 0) {
		SS_LOGP(SAUTH, LERROR, "LKE: no Ks_int_NAF of the NAF_ID\n");
		return SS_SW_ERR_REF_NOT_FOUND;
	}
	if (read_iccid(iccid) < 0) {
		ss_memzero(ks_int, sizeof(ks_int));
		return SS_SW_ERR_MEMORY;
	}
	p[0].data = btid;
	p[0].len = btid_len;
	p[1].data = k.v[1];
	p[1].len = k.len[1];
	p[2].data = iccid;
	p[2].len = ICCID_LEN;
	p[3].data = k.v[2];
	p[3].len = k.len[2];
	p[4].data = k.v[3];
	p[4].len = k.len[3];
	p[5].data = k.v[4];
	p[5].len = k.len[4];
	p[6].data = limit;
	p[6].len = COUNTER_LIMIT_LEN;
	ss_uicc_gba_kdf(ks_int, sizeof(ks_int), 0x01, p, 7, ks_local);
	ss_memzero(ks_int, sizeof(ks_int));

	/* the request MAC, else '9862' */
	ss_hmac_init(&h, SS_HASH_SHA256, ks_local, sizeof(ks_local));
	ss_hmac_update(&h, k.v[0], k.len[0]);
	ss_hmac_update(&h, k.v[1], k.len[1]);
	ss_hmac_update(&h, iccid, ICCID_LEN);
	ss_hmac_update(&h, k.v[2], k.len[2]);
	ss_hmac_update(&h, k.v[3], k.len[3]);
	ss_hmac_update(&h, k.v[4], k.len[4]);
	ss_hmac_update(&h, limit, COUNTER_LIMIT_LEN);
	ss_hmac_final(&h, mac);
	if (ss_ct_memcmp(mac, req_mac, MAC_LEN) != 0) {
		SS_LOGP(SAUTH, LERROR, "LKE: request MAC wrong\n");
		sw = SS_SW_ERR_AUTH_FAILED;
		goto out;
	}

	/* Ks_local stored: the record of this key identifier, a free one, or
	 * the least recently used */
	key_id_digest(&k, digest);
	n = lke_path(&path);
	if (n <= 0) {
		sw = SS_SW_ERR_MEMORY;
		goto out;
	}
	ss_uicc_sc_ref_digest(k.v[1], k.len[1], k.v[2], k.len[2], iccid, ICCID_LEN, k.v[3], k.len[3], ref);
	hit = lke_find(&path, n, app, digest, &spare, &top, NULL);
	if (!hit)
		hit = lke_find_ref(&path, n, ref);
	top++;
	memset(rec, 0xFF, sizeof(rec));
	rec[0] = (uint8_t)app;
	rec[1] = (uint8_t)(top >> 24);
	rec[2] = (uint8_t)(top >> 16);
	rec[3] = (uint8_t)(top >> 8);
	rec[4] = (uint8_t)top;
	memcpy(rec + 5, digest, 32);
	memcpy(rec + 37, ks_local, 32);
	memcpy(rec + 69, limit, COUNTER_LIMIT_LEN);
	memcpy(rec + 85, ref, sizeof(ref));
	rec[117] = 0;
	rec[118] = 0;
	if (ss_fs_write_file_record(&path, hit ? hit : spare, rec, sizeof(rec)) < 0)
		sw = SS_SW_ERR_MEMORY;
	ss_path_reset(&path);
	if (sw != SS_SW_OK)
		goto out;

	/* control 'DB', the response MAC */
	ss_hmac_init(&h, SS_HASH_SHA256, ks_local, sizeof(ks_local));
	ss_hmac_update(&h, (const uint8_t *)ok, sizeof(ok) - 1);
	ss_hmac_final(&h, mac);
	if (*out_len < 3 + 2 + MAC_LEN) {
		sw = SS_SW_ERR_MEMORY;
		goto out;
	}
	status = STATUS_OK;
	put_tlv(out, &pos, TAG_CONTROL, &status, 1);
	put_tlv(out, &pos, TAG_MAC, mac, MAC_LEN);
	*out_len = pos;
out:
	ss_memzero(ks_local, sizeof(ks_local));
	ss_memzero(mac, sizeof(mac));
	ss_memzero(rec, sizeof(rec));
	return sw;
}

static uint16_t availability(int app, const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len)
{
	struct key_id k;
	struct ss_list path;
	const uint8_t *kid;
	uint8_t digest[32], status = STATUS_OK;
	size_t kid_len, pos = 0;
	unsigned int spare, hit;
	uint32_t top;
	int n;

	kid = find(in, in_len, TAG_KEY_ID, &kid_len);
	if (!kid || !key_id_parse(kid, kid_len, &k))
		return SS_SW_ERR_DATA;
	key_id_digest(&k, digest);
	n = lke_path(&path);
	if (n <= 0)
		return SS_SW_ERR_REF_NOT_FOUND;
	hit = lke_find(&path, n, app, digest, &spare, &top, NULL);
	ss_path_reset(&path);
	if (!hit)
		return SS_SW_ERR_REF_NOT_FOUND;
	if (*out_len < 3)
		return SS_SW_ERR_MEMORY;
	put_tlv(out, &pos, TAG_CONTROL, &status, 1);
	*out_len = pos;
	return SS_SW_OK;
}

uint16_t ss_uicc_lke_run(const struct ss_lchan *lchan, int app, const uint8_t *in, size_t in_len, uint8_t *out,
			 size_t *out_len)
{
	const uint8_t *mode;
	size_t len;

	mode = find(in, in_len, TAG_CONTROL, &len);
	if (!mode || len != 1)
		return SS_SW_ERR_DATA;
	switch (mode[0]) {
	case MODE_DERIVATION:
		return derive(lchan, app, in, in_len, out, out_len);
	case MODE_AVAILABILITY:
		return availability(app, in, in_len, out, out_len);
	default:
		return SS_SW_ERR_DATA;
	}
}
