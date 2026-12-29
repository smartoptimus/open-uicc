/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * MBMS security context of the USIM (3GPP TS 31.102 7.1.1.6 to 7.1.1.10,
 * 7.1.2.5; TS 33.246 6.3 to 6.5): the MGV-F on the UICC. AUTHENTICATE
 * (ODD) with the data object '53': a mode, then a MIKEY message (RFC 3830,
 * the pre-shared key method; the Key ID extension of RFC 4563) or the
 * identifiers of keys to delete.
 *
 * MSK Update Mode ('01'): the MUK is the Ks_int_NAF of the BM-SC (IDi, its
 * FQDN) and the B-TID (IDr) (uicc_gba.c). The MAC (HMAC-SHA-1-160) and the
 * key of AES-CM-128 come from the PRF of RFC 3830 4.1.2 with the MUK, the
 * CSB ID and RAND (4.1.4). A message protected with another MUK than the
 * last one bootstrapped for the BM-SC is checked with the last MUK used
 * ('9865' when it verifies, '9862' when not), otherwise '6A88'; '6985'
 * without a key of the BM-SC. The MSK, MIKEY-RAND and the MTK ID interval
 * (SEQl, SEQu) are kept, EF.MSK and EF.MUK updated ('9866', '9867' without
 * room). With the V bit the response is the verification message
 * HDR || T || IDr || V, its MAC over the message, IDi, IDr and the
 * timestamp (TS 33.246 6.4.5.2).
 *
 * MTK Generation Mode ('02'): the MSK of the Key Domain ID and MSK ID of the
 * EXT ('6A88'), '6985' when SEQl > SEQu, '9865' when the MTK ID is not
 * above SEQl or above SEQu, '9862' for a wrong MAC; the MTK and the salt
 * out, SEQl the MTK ID, the timestamp into EF.MSK.
 *
 * MSK Deletion ('03'): Key Domain ID and Key Group part; MUK Deletion
 * ('04'): the MUK ID TLV; '6A88' when none matches.
 *
 * A message whose timestamp is not above the one of its key is a replay:
 * '9865'.
 *
 * The keys live in the internal EF a025 (72-byte records):
 *   record 1:  the last MUK used: state ('01'), MUK (32), SHA-256 of the
 *              MUK ID (Idr and Idi after their lengths) (32)
 *   records 2..: an MSK: state ('01', 'FF' free), Key Domain ID (3), MSK ID
 *              (4), MSK (16), MIKEY-RAND length (1) and value (16), SEQl
 *              (4), SEQu (4)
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
#include "../crypto/ss_sha1.h"
#include "../crypto/ss_sha256.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "sw.h"
#include "uicc_auth.h"
#include "uicc_gba.h"
#include "uicc_lchan.h"
#include "uicc_mbms.h"
#include "utils.h"

#define MBMS_FID 0xA025
#define MBMS_REC_LEN 72
#define MSK_FID 0x6FD7
#define MUK_FID 0x6FD8

#define MODE_MSK_UPDATE 0x01
#define MODE_MTK 0x02
#define MODE_MSK_DELETE 0x03
#define MODE_MUK_DELETE 0x04
#define STATUS_OK 0xDB

#define SW_KEY_FRESHNESS 0x9865
#define SW_NO_SPACE_MSK 0x9866
#define SW_NO_SPACE_MUK 0x9867

/* MIKEY (RFC 3830 6) */
#define PT_LAST 0
#define PT_KEMAC 1
#define PT_T 5
#define PT_ID 6
#define PT_V 9
#define PT_SP 10
#define PT_RAND 11
#define PT_EXT 21
#define DT_PSK 0
#define DT_PSK_VER 1
#define TS_COUNTER 2
#define ENCR_AES_CM_128 1
#define MAC_HMAC_SHA1_160 1
#define MAC_LEN 20
#define EXT_KEY_ID 3
#define KID_DOMAIN 0
#define KID_MSK 1
#define KID_MTK 2
#define KT_TEK 2
#define KT_TEK_SALT 3
#define KV_NULL 0
#define KV_INTERVAL 2
#define CMAP_SRTP 0
#define CMAP_EMPTY 1

#define C_ENCR 0x150533E1u
#define C_AUTH 0x2D22AC75u
#define C_SALT 0x29B88916u

#define RAND_MAX_LEN 16
#define KEY_MAX 32

/* records of a025 */
#define R_STATE 0
#define R_MUK 1
#define R_MUK_ID 33
#define R_KDID 1
#define R_MSK_ID 4
#define R_MSK 8
#define R_RAND_LEN 24
#define R_RAND 25
#define R_SEQL 41
#define R_SEQU 45

struct mikey {
	const uint8_t *msg;
	size_t mac_off;
	bool v;
	uint8_t csb_id[4];
	uint8_t ts[8];
	uint32_t ts_counter;
	bool has_ts;
	const uint8_t *rand;
	size_t rand_len;
	const uint8_t *idi, *idr;
	size_t idi_len, idr_len;
	const uint8_t *kdid, *msk_id, *mtk_id;
	size_t mtk_id_len;
	const uint8_t *encr;
	size_t encr_len;
	const uint8_t *mac;
};

static uint16_t get16(const uint8_t *p)
{
	return (uint16_t)(p[0] << 8 | p[1]);
}

static uint32_t get32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

/* the Key ID sub-payloads of an EXT of type 3 (RFC 4563 4) */
static bool ext_parse(struct mikey *m, const uint8_t *d, size_t n)
{
	size_t pos = 0, l;

	while (pos < n) {
		if (pos + 2 > n || pos + 2 + d[pos + 1] > n)
			return false;
		l = d[pos + 1];
		if (d[pos] == KID_DOMAIN && l == 3)
			m->kdid = d + pos + 2;
		else if (d[pos] == KID_MSK && l == 4)
			m->msk_id = d + pos + 2;
		else if (d[pos] == KID_MTK && l >= 1 && l <= 4) {
			m->mtk_id = d + pos + 2;
			m->mtk_id_len = l;
		}
		pos += 2 + l;
	}
	return true;
}

/* A MIKEY message of the pre-shared key method: the header and the
 * payloads up to the KEMAC, the last one */
static bool mikey_parse(struct mikey *m, const uint8_t *msg, size_t len)
{
	size_t pos, l;
	uint8_t next;
	int ids = 0;

	memset(m, 0, sizeof(*m));
	m->msg = msg;
	/* HDR (6.1): version, data type, next payload, V | PRF, CSB ID, #CS,
	 * CS ID map type, CS ID map info */
	if (len < 10 || msg[0] != 0x01 || msg[1] != DT_PSK || (msg[3] & 0x7F) != 0)
		return false;
	next = msg[2];
	m->v = msg[3] & 0x80;
	memcpy(m->csb_id, msg + 4, 4);
	if (msg[9] == CMAP_SRTP)
		pos = 10u + 9u * msg[8];
	else if (msg[9] == CMAP_EMPTY && msg[8] == 0)
		pos = 10;
	else
		return false;
	while (next != PT_LAST) {
		if (pos + 2 > len)
			return false;
		switch (next) {
		case PT_T:
			/* the counter (type 2), padded to 64 bits for the IV */
			if (msg[pos + 1] != TS_COUNTER || pos + 6 > len)
				return false;
			memset(m->ts, 0, 4);
			memcpy(m->ts + 4, msg + pos + 2, 4);
			m->ts_counter = get32(msg + pos + 2);
			m->has_ts = true;
			next = msg[pos];
			pos += 6;
			break;
		case PT_RAND:
			l = msg[pos + 1];
			if (!l || l > RAND_MAX_LEN || pos + 2 + l > len)
				return false;
			m->rand = msg + pos + 2;
			m->rand_len = l;
			next = msg[pos];
			pos += 2 + l;
			break;
		case PT_ID:
			if (pos + 4 > len)
				return false;
			l = get16(msg + pos + 2);
			if (pos + 4 + l > len)
				return false;
			/* IDi, then IDr; the ID type is not looked at (TS 33.246
			 * 6.4.5.1) */
			if (ids == 0) {
				m->idi = msg + pos + 4;
				m->idi_len = l;
			} else if (ids == 1) {
				m->idr = msg + pos + 4;
				m->idr_len = l;
			}
			ids++;
			next = msg[pos];
			pos += 4 + l;
			break;
		case PT_EXT:
			if (pos + 4 > len)
				return false;
			l = get16(msg + pos + 2);
			if (pos + 4 + l > len)
				return false;
			/* other extensions are opaque (TS 33.246 6.5.3) */
			if (msg[pos + 1] == EXT_KEY_ID && !ext_parse(m, msg + pos + 4, l))
				return false;
			next = msg[pos];
			pos += 4 + l;
			break;
		case PT_SP:
			/* next, policy no, protocol type, length, parameters */
			if (pos + 5 > len)
				return false;
			l = get16(msg + pos + 3);
			if (pos + 5 + l > len)
				return false;
			next = msg[pos];
			pos += 5 + l;
			break;
		case PT_KEMAC:
			/* next, encr alg, encr data len, encr data, MAC alg, MAC;
			 * the last payload */
			if (pos + 4 > len || msg[pos] != PT_LAST || msg[pos + 1] != ENCR_AES_CM_128)
				return false;
			l = get16(msg + pos + 2);
			if (pos + 4 + l + 1 + MAC_LEN != len || msg[pos + 4 + l] != MAC_HMAC_SHA1_160)
				return false;
			m->encr = msg + pos + 4;
			m->encr_len = l;
			m->mac_off = pos + 4 + l + 1;
			m->mac = msg + m->mac_off;
			next = PT_LAST;
			break;
		default:
			return false;
		}
	}
	return m->mac && m->has_ts && m->kdid && m->msk_id;
}

/* PRF of RFC 3830 4.1.2 for an inkey of up to 256 bits (n = 1):
 * P(inkey, label, m) of HMAC-SHA-1, the first out_len bytes; label =
 * constant || 0xFF || CSB ID || RAND (4.1.4) */
static void prf(const uint8_t *inkey, size_t inkey_len, uint32_t constant, const uint8_t csb_id[4], const uint8_t *rand,
		size_t rand_len, uint8_t *out, size_t out_len)
{
	uint8_t label[9 + RAND_MAX_LEN], a[SS_SHA1_LEN], blk[SS_SHA1_LEN];
	struct ss_hmac h;
	size_t ll = 9 + rand_len, n;

	put32(label, constant);
	label[4] = 0xFF;
	memcpy(label + 5, csb_id, 4);
	memcpy(label + 9, rand, rand_len);
	/* A_1 = HMAC(s, label) */
	ss_hmac_init(&h, SS_HASH_SHA1, inkey, inkey_len);
	ss_hmac_update(&h, label, ll);
	ss_hmac_final(&h, a);
	while (out_len) {
		ss_hmac_init(&h, SS_HASH_SHA1, inkey, inkey_len);
		ss_hmac_update(&h, a, sizeof(a));
		ss_hmac_update(&h, label, ll);
		ss_hmac_final(&h, blk);
		n = out_len < sizeof(blk) ? out_len : sizeof(blk);
		memcpy(out, blk, n);
		out += n;
		out_len -= n;
		/* A_(i+1) = HMAC(s, A_i) */
		ss_hmac_init(&h, SS_HASH_SHA1, inkey, inkey_len);
		ss_hmac_update(&h, a, sizeof(a));
		ss_hmac_final(&h, a);
	}
	ss_memzero(blk, sizeof(blk));
	ss_memzero(a, sizeof(a));
}

static bool mac_ok(const struct mikey *m, const uint8_t *key, size_t key_len, const uint8_t *rand, size_t rand_len)
{
	uint8_t auth[MAC_LEN], mac[SS_SHA1_LEN];
	struct ss_hmac h;
	bool ok;

	prf(key, key_len, C_AUTH, m->csb_id, rand, rand_len, auth, sizeof(auth));
	ss_hmac_init(&h, SS_HASH_SHA1, auth, sizeof(auth));
	ss_hmac_update(&h, m->msg, m->mac_off);
	ss_hmac_final(&h, mac);
	ok = ss_ct_memcmp(mac, m->mac, MAC_LEN) == 0;
	ss_memzero(auth, sizeof(auth));
	return ok;
}

/* AES-CM-128 of RFC 3830 4.2.3 (RFC 3711 4.1.1) in place: IV = (S XOR
 * (0x0000 || CSB ID || T)) || 0x0000 */
static void kemac_decrypt(const struct mikey *m, const uint8_t *key, size_t key_len, const uint8_t *rand,
			  size_t rand_len, uint8_t *data, size_t len)
{
	uint8_t ek[16], salt[14], iv[16];
	struct ss_aes_ctx aes;
	size_t i;

	prf(key, key_len, C_ENCR, m->csb_id, rand, rand_len, ek, sizeof(ek));
	prf(key, key_len, C_SALT, m->csb_id, rand, rand_len, salt, sizeof(salt));
	memset(iv, 0, sizeof(iv));
	memcpy(iv + 2, m->csb_id, 4);
	memcpy(iv + 6, m->ts, 8);
	for (i = 0; i < 14; i++)
		iv[i] ^= salt[i];
	/* the counter in the last 16 bits, which a message of fewer than 2^16
	 * blocks does not carry over */
	ss_aes_setkey(&aes, ek, sizeof(ek));
	ss_aes_ctr(&aes, iv, data, len);
	ss_aes_clear(&aes);
	ss_memzero(ek, sizeof(ek));
	ss_memzero(salt, sizeof(salt));
}

struct key_data {
	uint8_t key[KEY_MAX];
	size_t key_len;
	uint8_t salt[KEY_MAX];
	size_t salt_len;
	bool interval;
	uint32_t vf, vt;
};

/* one Key data sub-payload (6.13, 6.14) of the decrypted KEMAC: a TEK, its
 * salt, an interval of up to 4-byte values */
static bool key_data_parse(const uint8_t *d, size_t n, struct key_data *k)
{
	size_t pos = 4, l, i;
	uint8_t type, kv;

	memset(k, 0, sizeof(*k));
	if (n < 4 || d[0] != PT_LAST)
		return false;
	type = d[1] >> 4;
	kv = d[1] & 0x0F;
	l = get16(d + 2);
	if ((type != KT_TEK && type != KT_TEK_SALT) || l == 0 || l > KEY_MAX || pos + l > n)
		return false;
	memcpy(k->key, d + pos, l);
	k->key_len = l;
	pos += l;
	if (type == KT_TEK_SALT) {
		if (pos + 2 > n)
			return false;
		l = get16(d + pos);
		if (l > KEY_MAX || pos + 2 + l > n)
			return false;
		memcpy(k->salt, d + pos + 2, l);
		k->salt_len = l;
		pos += 2 + l;
	}
	if (kv == KV_INTERVAL) {
		if (pos + 1 > n || d[pos] > 4 || pos + 1 + d[pos] + 1 > n)
			return false;
		for (i = 0; i < d[pos]; i++)
			k->vf = k->vf << 8 | d[pos + 1 + i];
		pos += 1 + d[pos];
		if (d[pos] > 4 || pos + 1 + d[pos] > n)
			return false;
		for (i = 0; i < d[pos]; i++)
			k->vt = k->vt << 8 | d[pos + 1 + i];
		pos += 1 + d[pos];
		k->interval = true;
	} else if (kv != KV_NULL) {
		return false;
	}
	return pos == n;
}

/* ------------------------------------------------------------------------
 * Files
 * ---------------------------------------------------------------------- */

static int key_path(struct ss_list *path)
{
	struct ss_file *f;

	ss_fs_init(path);
	if (ss_fs_select(path, MBMS_FID) < 0)
		return -1;
	f = ss_get_file_from_path(path);
	if (!f || !f->fcp_file_descr || f->fcp_file_descr->record_len != MBMS_REC_LEN) {
		ss_path_reset(path);
		return -1;
	}
	return f->fcp_file_descr->number_of_records;
}

static int key_read(unsigned int no, uint8_t rec[MBMS_REC_LEN])
{
	struct ss_list path;
	struct ss_buf *b;
	int n = key_path(&path), rc = -1;

	if (n >= (int)no) {
		b = ss_fs_read_file_record(&path, no);
		if (b && b->len == MBMS_REC_LEN) {
			memcpy(rec, b->data, MBMS_REC_LEN);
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

static int key_write(unsigned int no, const uint8_t rec[MBMS_REC_LEN])
{
	struct ss_list path;
	int n = key_path(&path), rc = -1;

	if (n >= (int)no)
		rc = ss_fs_write_file_record(&path, no, rec, MBMS_REC_LEN) < 0 ? -1 : 0;
	if (n >= 0)
		ss_path_reset(&path);
	return rc;
}

static int key_count(void)
{
	struct ss_list path;
	int n = key_path(&path);

	if (n >= 0)
		ss_path_reset(&path);
	return n;
}

/* the record of an MSK (from 2), 0 for none; a free one to *free_rec */
static unsigned int msk_find(const uint8_t kdid[3], const uint8_t msk_id[4], uint8_t rec[MBMS_REC_LEN],
			     unsigned int *free_rec)
{
	unsigned int r;
	int n = key_count();

	if (free_rec)
		*free_rec = 0;
	for (r = 2; n > 0 && r <= (unsigned int)n; r++) {
		if (key_read(r, rec) < 0)
			continue;
		if (rec[R_STATE] != 0x01) {
			if (free_rec && !*free_rec)
				*free_rec = r;
			continue;
		}
		if (!memcmp(rec + R_KDID, kdid, 3) && !memcmp(rec + R_MSK_ID, msk_id, 4))
			return r;
	}
	return 0;
}

static void msk_delete(const uint8_t kdid[3], const uint8_t msk_id[4])
{
	uint8_t rec[MBMS_REC_LEN];
	unsigned int r = msk_find(kdid, msk_id, rec, NULL);

	if (r) {
		memset(rec, 0xFF, sizeof(rec));
		key_write(r, rec);
	}
	ss_memzero(rec, sizeof(rec));
}

static void muk_id_digest(const uint8_t *idr, size_t idr_len, const uint8_t *idi, size_t idi_len, uint8_t out[32])
{
	struct ss_sha256_ctx c;
	uint8_t l[2];

	ss_sha256_init(&c);
	l[0] = (uint8_t)(idr_len >> 8);
	l[1] = (uint8_t)idr_len;
	ss_sha256_update(&c, l, 2);
	ss_sha256_update(&c, idr, idr_len);
	l[0] = (uint8_t)(idi_len >> 8);
	l[1] = (uint8_t)idi_len;
	ss_sha256_update(&c, l, 2);
	ss_sha256_update(&c, idi, idi_len);
	ss_sha256_final(&c, out);
}

/* an EF of ADF.USIM: its path and records */
static int usim_ef(const struct ss_lchan *lchan, uint16_t fid, struct ss_list *path, size_t *rec_len)
{
	struct ss_file *f;

	if (ss_fs_utils_path_select(path, &lchan->adf_path) < 0)
		return -1;
	if (ss_fs_select(path, fid) < 0) {
		ss_path_reset(path);
		return -1;
	}
	f = ss_get_file_from_path(path);
	if (!f || !f->fcp_file_descr || f->fcp_file_descr->record_len > 255) {
		ss_path_reset(path);
		return -1;
	}
	*rec_len = f->fcp_file_descr->record_len;
	return f->fcp_file_descr->number_of_records;
}

/* EF.MUK: 'A0' { '80' Idr, '82' Idi } '81' TS */
static size_t muk_tlv(uint8_t *out, const uint8_t *idr, size_t idr_len, const uint8_t *idi, size_t idi_len)
{
	size_t pos = 0;

	out[pos++] = 0xA0;
	out[pos++] = (uint8_t)(4 + idr_len + idi_len);
	out[pos++] = 0x80;
	out[pos++] = (uint8_t)idr_len;
	memcpy(out + pos, idr, idr_len);
	pos += idr_len;
	out[pos++] = 0x82;
	out[pos++] = (uint8_t)idi_len;
	memcpy(out + pos, idi, idi_len);
	return pos + idi_len;
}

/* the Idi of a record of EF.MUK */
static bool muk_rec_idi(const uint8_t *rec, size_t len, const uint8_t **idi, size_t *idi_len)
{
	size_t p;

	if (len < 4 || rec[0] != 0xA0 || 2u + rec[1] > len || rec[2] != 0x80)
		return false;
	p = 4u + rec[3];
	if (p + 2 > 2u + rec[1] || rec[p] != 0x82 || p + 2 + rec[p + 1] > 2u + rec[1])
		return false;
	*idi = rec + p + 2;
	*idi_len = rec[p + 1];
	return true;
}

/* ------------------------------------------------------------------------
 * MSK Update Mode (TS 31.102 7.1.1.6)
 * ---------------------------------------------------------------------- */

static uint16_t verification(const struct mikey *m, const uint8_t *muk, uint8_t *out, size_t *out_len)
{
	uint8_t auth[MAC_LEN];
	struct ss_hmac h;
	size_t pos = 1, start;

	if (*out_len < 1 + 10 + 6 + 4 + m->idr_len + 2 + MAC_LEN)
		return SS_SW_ERR_MEMORY;
	out[0] = STATUS_OK;
	start = pos;
	/* HDR: version 1, PSK verification, next T, V 0 and PRF 0, the CSB
	 * ID, no CS, the empty map (RFC 4563 5) */
	out[pos++] = 0x01;
	out[pos++] = DT_PSK_VER;
	out[pos++] = PT_T;
	out[pos++] = 0x00;
	memcpy(out + pos, m->csb_id, 4);
	pos += 4;
	out[pos++] = 0x00;
	out[pos++] = CMAP_EMPTY;
	/* T: the timestamp of the message */
	out[pos++] = PT_ID;
	out[pos++] = TS_COUNTER;
	memcpy(out + pos, m->ts + 4, 4);
	pos += 4;
	/* IDr, type NAI */
	out[pos++] = PT_V;
	out[pos++] = 0x00;
	out[pos++] = (uint8_t)(m->idr_len >> 8);
	out[pos++] = (uint8_t)m->idr_len;
	memcpy(out + pos, m->idr, m->idr_len);
	pos += m->idr_len;
	/* V: HMAC-SHA-1 over the message, IDi, IDr and the timestamp
	 * (RFC 3830 5.2) */
	out[pos++] = PT_LAST;
	out[pos++] = MAC_HMAC_SHA1_160;
	prf(muk, 32, C_AUTH, m->csb_id, m->rand, m->rand_len, auth, sizeof(auth));
	ss_hmac_init(&h, SS_HASH_SHA1, auth, sizeof(auth));
	ss_hmac_update(&h, out + start, pos - start);
	ss_hmac_update(&h, m->idi, m->idi_len);
	ss_hmac_update(&h, m->idr, m->idr_len);
	ss_hmac_update(&h, m->ts + 4, 4);
	ss_hmac_final(&h, out + pos);
	pos += MAC_LEN;
	ss_memzero(auth, sizeof(auth));
	*out_len = pos;
	return SS_SW_OK;
}

/* EF.MSK after an MSK (6.3.2 rules of 7.1.1.6): the record of the Key
 * Domain ID and Key Group part, else a free one; the MSK that drops out
 * to *gone (FF if none) */
static uint16_t msk_list_update(const struct ss_lchan *lchan, const uint8_t kdid[3], const uint8_t msk_id[4],
				uint8_t gone[4])
{
	struct ss_list path;
	struct ss_buf *b;
	uint8_t rec[255];
	unsigned int r, hit = 0, free_rec = 0;
	size_t rl;
	int n = usim_ef(lchan, MSK_FID, &path, &rl);
	uint16_t sw = SS_SW_OK;

	memset(gone, 0xFF, 4);
	if (n <= 0 || rl < 20)
		return SS_SW_ERR_MEMORY;
	for (r = 1; r <= (unsigned int)n && !hit; r++) {
		b = ss_fs_read_file_record(&path, r);
		if (!b)
			continue;
		if (b->data[0] == 0xFF && b->data[1] == 0xFF && b->data[2] == 0xFF) {
			if (!free_rec)
				free_rec = r;
		} else if (!memcmp(b->data, kdid, 3) && b->data[3] >= 1 && !memcmp(b->data + 4, msk_id, 2)) {
			hit = r;
			memcpy(rec, b->data, rl);
		}
		ss_buf_free(b);
	}
	if (hit) {
		uint8_t id1[4], ts1[4], id2[4], ts2[4];
		bool two = rec[3] >= 2;

		memcpy(id1, rec + 4, 4);
		memcpy(ts1, rec + 8, 4);
		memcpy(id2, rec + 12, 4);
		memcpy(ts2, rec + 16, 4);
		if (!memcmp(id1, msk_id, 4)) {
			/* the newest already */
		} else if (two && !memcmp(id2, msk_id, 4)) {
			memcpy(rec + 4, id2, 4);
			memcpy(rec + 8, ts2, 4);
			memcpy(rec + 12, id1, 4);
			memcpy(rec + 16, ts1, 4);
		} else {
			/* a new one: the older of two goes */
			if (two)
				memcpy(gone, id2, 4);
			memcpy(rec + 12, id1, 4);
			memcpy(rec + 16, ts1, 4);
			memcpy(rec + 4, msk_id, 4);
			memset(rec + 8, 0x00, 4);
			rec[3] = 2;
		}
	} else if (free_rec) {
		hit = free_rec;
		memset(rec, 0xFF, rl);
		memcpy(rec, kdid, 3);
		rec[3] = 1;
		memcpy(rec + 4, msk_id, 4);
		memset(rec + 8, 0x00, 4);
	} else {
		sw = SW_NO_SPACE_MSK;
	}
	if (sw == SS_SW_OK && ss_fs_write_file_record(&path, hit, rec, rl) < 0)
		sw = SS_SW_ERR_MEMORY;
	ss_path_reset(&path);
	return sw;
}

/* EF.MUK: the record of the Idi gets the MUK ID and the timestamp; a free
 * one else ('9867' without) */
static uint16_t muk_list_update(const struct ss_lchan *lchan, const struct mikey *m, bool check, uint32_t *last_ts,
				bool *same_muk)
{
	struct ss_list path;
	struct ss_buf *b;
	uint8_t rec[255], tlv[255];
	unsigned int r, hit = 0, free_rec = 0;
	size_t rl, tl, pos;
	int n = usim_ef(lchan, MUK_FID, &path, &rl);
	uint16_t sw = SS_SW_OK;
	const uint8_t *idi;
	size_t idi_len;

	*last_ts = 0;
	*same_muk = false;
	if (n <= 0)
		return SS_SW_ERR_MEMORY;
	tl = muk_tlv(tlv, m->idr, m->idr_len, m->idi, m->idi_len);
	for (r = 1; r <= (unsigned int)n && !hit; r++) {
		b = ss_fs_read_file_record(&path, r);
		if (!b)
			continue;
		if (b->data[0] == 0xFF) {
			if (!free_rec)
				free_rec = r;
		} else if (muk_rec_idi(b->data, b->len, &idi, &idi_len) && idi_len == m->idi_len &&
			   !memcmp(idi, m->idi, idi_len)) {
			hit = r;
			*same_muk = b->len >= tl && !memcmp(b->data, tlv, tl);
			pos = 2u + b->data[1];
			if (*same_muk && pos + 6 <= b->len && b->data[pos] == 0x81 && b->data[pos + 1] == 4)
				*last_ts = get32(b->data + pos + 2);
		}
		ss_buf_free(b);
	}
	if (!hit && !free_rec)
		sw = SW_NO_SPACE_MUK;
	else if (tl + 6 > rl)
		sw = SS_SW_ERR_MEMORY;
	if (sw == SS_SW_OK && !check) {
		memset(rec, 0xFF, rl);
		memcpy(rec, tlv, tl);
		rec[tl] = 0x81;
		rec[tl + 1] = 4;
		put32(rec + tl + 2, m->ts_counter);
		if (ss_fs_write_file_record(&path, hit ? hit : free_rec, rec, rl) < 0)
			sw = SS_SW_ERR_MEMORY;
	}
	ss_path_reset(&path);
	return sw;
}

static uint16_t msk_update(const struct ss_lchan *lchan, const uint8_t *msg, size_t len, uint8_t *out, size_t *out_len)
{
	struct mikey m;
	struct key_data k;
	uint8_t muk[32], last[MBMS_REC_LEN], digest[32], rec[MBMS_REC_LEN], data[256], gone[4];
	uint32_t last_ts;
	bool same_muk;
	unsigned int r, free_rec;
	uint16_t sw = SS_SW_OK;
	int found;

	if (!mikey_parse(&m, msg, len) || !m.idi || !m.idr || !m.rand)
		return SS_SW_ERR_DATA;
	muk_id_digest(m.idr, m.idr_len, m.idi, m.idi_len, digest);
	found = ss_uicc_gba_muk(lchan, SS_AUTH_APP_USIM, m.idi, m.idi_len, m.idr, m.idr_len, muk);
	if (found < 0) {
		/* no Ks_int_NAF of the BM-SC */
		SS_LOGP(SAUTH, LERROR, "MBMS: no MUK of the BM-SC\n");
		return SS_SW_ERR_CONDITIONS;
	}
	if (found > 0) {
		/* not the last MUK generated: the last one used? */
		if (key_read(1, last) == 0 && last[R_STATE] == 0x01 && !ss_ct_memcmp(last + R_MUK_ID, digest, 32)) {
			sw = mac_ok(&m, last + R_MUK, 32, m.rand, m.rand_len) ? SW_KEY_FRESHNESS :
										SS_SW_ERR_AUTH_FAILED;
		} else {
			sw = SS_SW_ERR_REF_NOT_FOUND;
		}
		ss_memzero(last, sizeof(last));
		return sw;
	}
	if (!mac_ok(&m, muk, sizeof(muk), m.rand, m.rand_len)) {
		sw = SS_SW_ERR_AUTH_FAILED;
		goto out;
	}
	/* replay (TS 33.246 6.4.3), room in EF.MUK */
	sw = muk_list_update(lchan, &m, true, &last_ts, &same_muk);
	if (sw != SS_SW_OK)
		goto out;
	if (same_muk && (int32_t)(m.ts_counter - last_ts) <= 0) {
		SS_LOGP(SAUTH, LERROR, "MBMS: MSK message replayed\n");
		sw = SW_KEY_FRESHNESS;
		goto out;
	}
	/* the MSK and its validity */
	memset(&k, 0, sizeof(k));
	if (m.encr_len) {
		if (m.encr_len > sizeof(data)) {
			sw = SS_SW_ERR_DATA;
			goto out;
		}
		memcpy(data, m.encr, m.encr_len);
		kemac_decrypt(&m, muk, sizeof(muk), m.rand, m.rand_len, data, m.encr_len);
		if (!key_data_parse(data, m.encr_len, &k) || k.key_len != 16 || !k.interval) {
			sw = SS_SW_ERR_DATA;
			goto out;
		}
	}
	/* Key Number part 0: a solicited pull, no MSK (TS 33.246 6.3.2.2.4) */
	if (m.encr_len && (m.msk_id[2] || m.msk_id[3])) {
		r = msk_find(m.kdid, m.msk_id, rec, &free_rec);
		if (!r) {
			sw = msk_list_update(lchan, m.kdid, m.msk_id, gone);
			if (sw != SS_SW_OK)
				goto out;
			if (gone[0] != 0xFF || gone[1] != 0xFF)
				msk_delete(m.kdid, gone);
			r = msk_find(m.kdid, m.msk_id, rec, &free_rec);
			if (!r)
				r = free_rec;
		} else {
			sw = msk_list_update(lchan, m.kdid, m.msk_id, gone);
			if (sw != SS_SW_OK)
				goto out;
		}
		if (!r) {
			sw = SW_NO_SPACE_MSK;
			goto out;
		}
		memset(rec, 0xFF, sizeof(rec));
		rec[R_STATE] = 0x01;
		memcpy(rec + R_KDID, m.kdid, 3);
		memcpy(rec + R_MSK_ID, m.msk_id, 4);
		memcpy(rec + R_MSK, k.key, 16);
		rec[R_RAND_LEN] = (uint8_t)m.rand_len;
		memcpy(rec + R_RAND, m.rand, m.rand_len);
		put32(rec + R_SEQL, k.vf);
		put32(rec + R_SEQU, k.vt);
		if (key_write(r, rec) < 0) {
			sw = SS_SW_ERR_MEMORY;
			goto out;
		}
	}
	sw = muk_list_update(lchan, &m, false, &last_ts, &same_muk);
	if (sw != SS_SW_OK)
		goto out;
	/* the last MUK used */
	memset(last, 0xFF, sizeof(last));
	last[R_STATE] = 0x01;
	memcpy(last + R_MUK, muk, 32);
	memcpy(last + R_MUK_ID, digest, 32);
	if (key_write(1, last) < 0) {
		sw = SS_SW_ERR_MEMORY;
		goto out;
	}
	if (m.v) {
		sw = verification(&m, muk, out, out_len);
	} else {
		out[0] = STATUS_OK;
		*out_len = 1;
	}
out:
	ss_memzero(muk, sizeof(muk));
	ss_memzero(&k, sizeof(k));
	ss_memzero(rec, sizeof(rec));
	ss_memzero(last, sizeof(last));
	ss_memzero(data, sizeof(data));
	return sw;
}

/* ------------------------------------------------------------------------
 * MTK Generation Mode (7.1.1.8)
 * ---------------------------------------------------------------------- */

/* the timestamp of an MSK in EF.MSK: read (set false) or written */
static int msk_ts(const struct ss_lchan *lchan, const uint8_t kdid[3], const uint8_t msk_id[4], uint32_t *ts, bool set)
{
	struct ss_list path;
	struct ss_buf *b;
	unsigned int r;
	size_t rl;
	int n = usim_ef(lchan, MSK_FID, &path, &rl), rc = -1, i;

	for (r = 1; n > 0 && r <= (unsigned int)n && rc < 0; r++) {
		b = ss_fs_read_file_record(&path, r);
		if (!b || b->len < 20 || memcmp(b->data, kdid, 3)) {
			ss_buf_free(b);
			continue;
		}
		for (i = 0; i < 2 && i < b->data[3]; i++) {
			if (memcmp(b->data + 4 + 8 * i, msk_id, 4))
				continue;
			if (set) {
				put32(b->data + 8 + 8 * i, *ts);
				rc = ss_fs_write_file_record(&path, r, b->data, b->len) < 0 ? -1 : 0;
			} else {
				*ts = get32(b->data + 8 + 8 * i);
				rc = 0;
			}
			break;
		}
		ss_buf_free(b);
	}
	if (n > 0)
		ss_path_reset(&path);
	return rc;
}

static uint16_t mtk(const struct ss_lchan *lchan, const uint8_t *msg, size_t len, uint8_t *out, size_t *out_len)
{
	struct mikey m;
	struct key_data k;
	uint8_t rec[MBMS_REC_LEN], data[256];
	uint32_t seql, sequ, seqp = 0, ts;
	unsigned int r;
	size_t i;
	uint16_t sw = SS_SW_OK;

	if (!mikey_parse(&m, msg, len) || !m.mtk_id || !m.encr_len || m.encr_len > sizeof(data))
		return SS_SW_ERR_DATA;
	r = msk_find(m.kdid, m.msk_id, rec, NULL);
	if (!r) {
		SS_LOGP(SAUTH, LERROR, "MBMS: no MSK\n");
		return SS_SW_ERR_REF_NOT_FOUND;
	}
	seql = get32(rec + R_SEQL);
	sequ = get32(rec + R_SEQU);
	for (i = 0; i < m.mtk_id_len; i++)
		seqp = seqp << 8 | m.mtk_id[i];
	if (seql > sequ) {
		sw = SS_SW_ERR_CONDITIONS;
		goto out;
	}
	if (seqp <= seql || seqp > sequ) {
		sw = SW_KEY_FRESHNESS;
		goto out;
	}
	if (!mac_ok(&m, rec + R_MSK, 16, rec + R_RAND, rec[R_RAND_LEN])) {
		sw = SS_SW_ERR_AUTH_FAILED;
		goto out;
	}
	memcpy(data, m.encr, m.encr_len);
	kemac_decrypt(&m, rec + R_MSK, 16, rec + R_RAND, rec[R_RAND_LEN], data, m.encr_len);
	if (!key_data_parse(data, m.encr_len, &k) || k.interval || *out_len < 1 + k.key_len + k.salt_len) {
		sw = SS_SW_ERR_DATA;
		goto out;
	}
	put32(rec + R_SEQL, seqp);
	if (key_write(r, rec) < 0) {
		sw = SS_SW_ERR_MEMORY;
		goto out;
	}
	ts = m.ts_counter;
	msk_ts(lchan, m.kdid, m.msk_id, &ts, true);
	out[0] = STATUS_OK;
	memcpy(out + 1, k.key, k.key_len);
	memcpy(out + 1 + k.key_len, k.salt, k.salt_len);
	*out_len = 1 + k.key_len + k.salt_len;
out:
	ss_memzero(rec, sizeof(rec));
	ss_memzero(data, sizeof(data));
	ss_memzero(&k, sizeof(k));
	return sw;
}

/* ------------------------------------------------------------------------
 * MSK and MUK Deletion Modes (7.1.1.9, 7.1.1.10)
 * ---------------------------------------------------------------------- */

static uint16_t msk_deletion(const struct ss_lchan *lchan, const uint8_t *d, size_t len, uint8_t *out, size_t *out_len)
{
	struct ss_list path;
	struct ss_buf *b;
	unsigned int r, hit = 0;
	uint8_t ff[255];
	size_t rl;
	int n, i;

	if (len != 5)
		return SS_SW_ERR_DATA;
	n = usim_ef(lchan, MSK_FID, &path, &rl);
	for (r = 1; n > 0 && r <= (unsigned int)n && !hit; r++) {
		b = ss_fs_read_file_record(&path, r);
		if (b && b->len >= 20 && !memcmp(b->data, d, 3) && b->data[3] >= 1 && b->data[3] <= 2 &&
		    !memcmp(b->data + 4, d + 3, 2)) {
			hit = r;
			for (i = 0; i < b->data[3]; i++)
				msk_delete(d, b->data + 4 + 8 * i);
		}
		ss_buf_free(b);
	}
	if (hit) {
		memset(ff, 0xFF, rl);
		ss_fs_write_file_record(&path, hit, ff, rl);
	}
	if (n > 0)
		ss_path_reset(&path);
	if (!hit)
		return SS_SW_ERR_REF_NOT_FOUND;
	out[0] = STATUS_OK;
	*out_len = 1;
	return SS_SW_OK;
}

static uint16_t muk_deletion(const struct ss_lchan *lchan, const uint8_t *d, size_t len, uint8_t *out, size_t *out_len)
{
	struct ss_list path;
	struct ss_buf *b;
	unsigned int r, hit = 0;
	uint8_t ff[255], last[MBMS_REC_LEN], digest[32];
	const uint8_t *idr, *idi;
	size_t rl, idr_len, idi_len, p;
	int n;

	/* 'A0' { '80' Idr, '82' Idi } */
	if (len < 6 || d[0] != 0xA0 || 2u + d[1] != len || d[2] != 0x80)
		return SS_SW_ERR_DATA;
	idr = d + 4;
	idr_len = d[3];
	p = 4 + idr_len;
	if (p + 2 > len || d[p] != 0x82 || p + 2 + d[p + 1] != len)
		return SS_SW_ERR_DATA;
	idi = d + p + 2;
	idi_len = d[p + 1];
	n = usim_ef(lchan, MUK_FID, &path, &rl);
	for (r = 1; n > 0 && r <= (unsigned int)n && !hit; r++) {
		b = ss_fs_read_file_record(&path, r);
		if (b && b->len >= len && !memcmp(b->data, d, len))
			hit = r;
		ss_buf_free(b);
	}
	if (hit) {
		memset(ff, 0xFF, rl);
		ss_fs_write_file_record(&path, hit, ff, rl);
	}
	if (n > 0)
		ss_path_reset(&path);
	if (!hit)
		return SS_SW_ERR_REF_NOT_FOUND;
	/* the MUK, the Ks_int_NAF of the NAF_ID, the Ks of the B-TID */
	muk_id_digest(idr, idr_len, idi, idi_len, digest);
	if (key_read(1, last) == 0 && last[R_STATE] == 0x01 && !memcmp(last + R_MUK_ID, digest, 32)) {
		memset(last, 0xFF, sizeof(last));
		key_write(1, last);
	}
	ss_memzero(last, sizeof(last));
	ss_uicc_gba_delete_muk(lchan, SS_AUTH_APP_USIM, idi, idi_len, idr, idr_len);
	out[0] = STATUS_OK;
	*out_len = 1;
	return SS_SW_OK;
}

uint16_t ss_uicc_mbms_run(const struct ss_lchan *lchan, const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len)
{
	if (in_len < 1 || *out_len < 1)
		return SS_SW_ERR_DATA;
	switch (in[0]) {
	case MODE_MSK_UPDATE:
		return msk_update(lchan, in + 1, in_len - 1, out, out_len);
	case MODE_MTK:
		return mtk(lchan, in + 1, in_len - 1, out, out_len);
	case MODE_MSK_DELETE:
		return msk_deletion(lchan, in + 1, in_len - 1, out, out_len);
	case MODE_MUK_DELETE:
		return muk_deletion(lchan, in + 1, in_len - 1, out, out_len);
	default:
		return SS_SW_ERR_DATA;
	}
}
