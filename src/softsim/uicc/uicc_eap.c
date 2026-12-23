/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * EAP clients of the UICC applications (ETSI TS 102 310 V9.1.0) with the
 * methods EAP-SIM (RFC 4186, type 18), EAP-AKA (RFC 4187, type 23) and
 * EAP-AKA' (RFC 9048, type 50), on the keys of the application (USIM or
 * ISIM; EAP-SIM with its GSM context, c2/c3 of TS 33.102 6.8.1.2).
 *
 * An application offers its EAP clients in its record of EF.DIR (5.2: the
 * discretionary template '73' with 'A0', the EAP types '80', the DF_EAPs
 * '81', a label '82'). AUTHENTICATE with the current directory in such a
 * DF_EAP takes an EAP packet (6.1): a Request of the DF's method, an
 * EAP-Request/Identity, an EAP-Response/Identity (the identity the
 * terminal sent, kept for the keys), Success or Failure. The answer is the
 * EAP response packet, nothing for Success (the keys go to EF.EAPKEYS),
 * '9862' for Failure, '6200' for a packet the client silently discards.
 * Packets of more than 255 bytes come with the ODD instruction code (TS
 * 102 221 11.1.16): data object '53', chained in blocks.
 *
 * Files of a DF_EAP (7): EF.EAPKEYS '4F01' (MSK '80', EMSK '81'),
 * EF.EAPSTATUS '4F02', EF.PUId '4F03' (the permanent user name), EF.Ps
 * '4F04' (pseudonym), EF.CurID '4F20' (the identity last used), EF.ReID
 * '4F21' (fast re-authentication identity and counter), EF.Realm '4F22'.
 * The keys of the last full authentication, for a fast re-authentication,
 * are in the secret EF 3F00/A017 (docs/configuration.md); without it the
 * client takes no fast re-authentication identity.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/crypto.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_sha1.h"
#include "crypto/ss_sha256.h"
#include "milenage/ss_milenage.h"
#include "apdu.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "sw.h"
#include "uicc_auth.h"
#include "uicc_eap.h"
#include "uicc_lchan.h"
#include "utils.h"

/* EAP types (RFC 3748, IANA) */
#define EAP_TYPE_IDENTITY 1
#define EAP_TYPE_SIM 18
#define EAP_TYPE_AKA 23
#define EAP_TYPE_AKA_PRIME 50

/* EAP codes */
#define EAP_REQUEST 1
#define EAP_RESPONSE 2
#define EAP_SUCCESS 3
#define EAP_FAILURE 4

/* Subtypes (RFC 4187 11) */
#define ST_AKA_CHALLENGE 1
#define ST_AKA_AUTH_REJECT 2
#define ST_AKA_SYNC_FAILURE 4
#define ST_AKA_IDENTITY 5
#define ST_SIM_START 10
#define ST_SIM_CHALLENGE 11
#define ST_NOTIFICATION 12
#define ST_REAUTH 13
#define ST_CLIENT_ERROR 14

/* Attributes (RFC 4187 11, RFC 9048) */
#define AT_RAND 1
#define AT_AUTN 2
#define AT_RES 3
#define AT_AUTS 4
#define AT_PADDING 6
#define AT_NONCE_MT 7
#define AT_PERMANENT_ID_REQ 10
#define AT_MAC 11
#define AT_NOTIFICATION 12
#define AT_ANY_ID_REQ 13
#define AT_IDENTITY 14
#define AT_VERSION_LIST 15
#define AT_SELECTED_VERSION 16
#define AT_FULLAUTH_ID_REQ 17
#define AT_COUNTER 19
#define AT_COUNTER_TOO_SMALL 20
#define AT_NONCE_S 21
#define AT_CLIENT_ERROR_CODE 22
#define AT_KDF_INPUT 23
#define AT_KDF 24
#define AT_IV 129
#define AT_ENCR_DATA 130
#define AT_NEXT_PSEUDONYM 132
#define AT_NEXT_REAUTH_ID 133
#define AT_CHECKCODE 134
#define AT_RESULT_IND 135
#define AT_BIDDING 136

/* Files of a DF_EAP (TS 102 310 7) */
#define EF_EAPKEYS 0x4F01
#define EF_EAPSTATUS 0x4F02
#define EF_PUID 0x4F03
#define EF_PS 0x4F04
#define EF_CURID 0x4F20
#define EF_REID 0x4F21
#define EF_REALM 0x4F22

#define EAP_STATUS_NONE 0x00
#define EAP_STATUS_AUTHENTICATING 0x01
#define EAP_STATUS_AUTHENTICATED 0x02
#define EAP_STATUS_HELD 0x03

#define ID_PERMANENT 0x00
#define ID_PSEUDONYM 0x01
#define ID_REAUTH 0x02

/* 3F00/A017: one record for each DF_EAP with fast re-authentication keys */
#define REAUTH_FID 0xA017
#define REAUTH_REC_LEN 128

#define EAP_MAX 1024
#define ID_MAX 253
#define DF_EAP_MAX 8

/* status words of the ODD AUTHENTICATE (TS 102 221 11.1.16) */
#define SW_MORE_DATA_EXPECTED 0x63F1
#define SW_DATA_COMPLETE 0x62F3
#define SW_MORE_DATA 0x62F1

struct ss_uicc_eap {
	/* the DF_EAP: application AID, DF FID, method */
	uint8_t aid[16];
	uint8_t aid_len;
	uint16_t df;
	uint8_t type;
	int app;

	/* ODD AUTHENTICATE: data received, response to send */
	uint8_t in[EAP_MAX];
	size_t in_len, in_need, in_last_block;
	bool in_complete, in_first_last;
	uint8_t out[EAP_MAX];
	size_t out_len, out_pos, out_last_block;
	uint16_t out_sw;

	/* the identity of the exchange (AT_IDENTITY sent, or the
	 * EAP-Response/Identity the terminal passed on) */
	uint8_t identity[ID_MAX];
	size_t identity_len;
	bool identity_known;
	uint8_t identity_kind;

	/* AT_CHECKCODE: the AKA-Identity messages of the exchange */
	struct ss_sha1_ctx check1;
	struct ss_sha256_ctx check256;
	bool identity_round;

	/* EAP-SIM: NONCE_MT, version list of the server */
	uint8_t nonce_mt[16];
	uint8_t version_list[32];
	size_t version_list_len;
	bool started;

	/* EAP-AKA': the AT_KDF list of the last challenge, a requested
	 * change */
	uint16_t kdf[8];
	size_t kdf_n;
	bool kdf_requested;

	/* keys of the exchange */
	bool keys;
	uint8_t mk[SS_SHA1_LEN];
	uint8_t k_encr[16];
	uint8_t k_aut[32];
	uint8_t k_re[32];
	uint8_t msk[64];
	uint8_t emsk[64];
	bool result_ind;
	bool challenge_done;
	bool reauth;
	uint16_t counter;
	uint8_t nonce_s[16];
};

/* ------------------------------------------------------------------------
 * DF_EAPs of the application (EF.DIR, TS 102 310 5.2)
 * ---------------------------------------------------------------------- */

struct tl {
	uint8_t tag;
	size_t len;
	const uint8_t *val;
};

/* One TLV of one tag byte and a BER length; bytes used or 0 */
static size_t tl_get(const uint8_t *p, size_t n, struct tl *t)
{
	size_t i = 2;

	if (n < 2)
		return 0;
	t->tag = p[0];
	if (p[1] < 0x80) {
		t->len = p[1];
	} else if (p[1] == 0x81 && n >= 3) {
		t->len = p[2];
		i = 3;
	} else {
		return 0;
	}
	if (t->len > n - i)
		return 0;
	t->val = p + i;
	return i + t->len;
}

/* The value of tag in the TLVs p..p+n, NULL if absent */
static const uint8_t *tl_find(const uint8_t *p, size_t n, uint8_t tag, size_t *len)
{
	struct tl t;
	size_t used;

	while (n && *p != 0xFF && (used = tl_get(p, n, &t))) {
		if (t.tag == tag) {
			*len = t.len;
			return t.val;
		}
		p += used;
		n -= used;
	}
	return NULL;
}

struct df_eap {
	uint16_t df;
	uint8_t type;
};

/* The DF_EAPs that the EF.DIR record of the application aid names */
static size_t dir_eap_list(const uint8_t *aid, size_t aid_len, struct df_eap *list, size_t max)
{
	struct ss_list path;
	struct ss_file *dir;
	struct ss_buf *rec;
	const uint8_t *app, *v, *dt, *a0, *types, *dfs;
	size_t app_len = 0, v_len = 0, dt_len = 0, a0_len = 0, types_len = 0, dfs_len = 0, n = 0, i, t;
	unsigned int r;

	ss_fs_init(&path);
	if (ss_fs_select(&path, 0x2F00) < 0) {
		ss_path_reset(&path);
		return 0;
	}
	dir = ss_get_file_from_path(&path);
	for (r = 1; dir && r <= dir->fcp_file_descr->number_of_records && !n; r++) {
		rec = ss_fs_read_file_record(&path, r);
		if (!rec)
			continue;
		app = tl_find(rec->data, rec->len, 0x61, &app_len);
		v = app ? tl_find(app, app_len, 0x4F, &v_len) : NULL;
		dt = app ? tl_find(app, app_len, 0x73, &dt_len) : NULL;
		a0 = dt ? tl_find(dt, dt_len, 0xA0, &a0_len) : NULL;
		types = a0 ? tl_find(a0, a0_len, 0x80, &types_len) : NULL;
		dfs = a0 ? tl_find(a0, a0_len, 0x81, &dfs_len) : NULL;
		if (v && v_len == aid_len && !memcmp(v, aid, aid_len) && types && dfs) {
			/* types of one byte, an expanded type ('FE') of 8;
			 * one DF for each type */
			for (i = 0, t = 0; i < types_len && t + 2 <= dfs_len && n < max; t += 2) {
				list[n].type = types[i];
				list[n].df = (uint16_t)(dfs[t] << 8 | dfs[t + 1]);
				n++;
				i += types[i] == 0xFE ? 8 : 1;
			}
		}
		ss_buf_free(rec);
	}
	ss_path_reset(&path);
	return n;
}

/* The application AID and the DF of the channel if the current directory
 * (the DF of the current file) is a DF_EAP of the selected application */
static bool current(const struct ss_lchan *lchan, uint8_t *aid, size_t *aid_len, uint16_t *df, uint8_t *type)
{
	const struct ss_file *file, *dir = NULL;
	struct df_eap list[DF_EAP_MAX];
	struct ss_buf name = { 0 };
	bool in_adf = false;
	size_t n, i;

	if (ss_list_empty(&lchan->adf_path) || !ss_fs_utils_path_starts_with(&lchan->fs_path, &lchan->adf_path))
		return false;
	SS_LIST_FOR_EACH(&lchan->fs_path, file, const struct ss_file, list) {
		struct ss_buf v;

		if (!file->fcp_file_descr || file->fcp_file_descr->type != SS_FCP_DF_OR_ADF)
			continue;
		if (file->fci && ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_DF_NAME, 1, &v) == 0 &&
		    v.len <= 16) {
			name = v;
			in_adf = true;
			dir = NULL;
			continue;
		}
		if (in_adf)
			dir = file;
	}
	/* a DF below the ADF */
	if (!dir || !name.len)
		return false;
	n = dir_eap_list(name.data, name.len, list, DF_EAP_MAX);
	for (i = 0; i < n; i++) {
		if (list[i].df == dir->fid) {
			if (aid) {
				memcpy(aid, name.data, name.len);
				*aid_len = name.len;
			}
			if (df)
				*df = list[i].df;
			if (type)
				*type = list[i].type;
			return true;
		}
	}
	return false;
}

bool ss_uicc_eap_current(const struct ss_lchan *lchan, uint8_t *type)
{
	return lchan && current(lchan, NULL, NULL, NULL, type);
}

void ss_uicc_eap_free(struct ss_lchan *lchan)
{
	if (!lchan || !lchan->eap)
		return;
	ss_memzero(lchan->eap, sizeof(*lchan->eap));
	SS_FREE(lchan->eap);
	lchan->eap = NULL;
}

/* ------------------------------------------------------------------------
 * Files of the DF_EAP
 * ---------------------------------------------------------------------- */

/* Path to an EF of the channel's DF_EAP */
static int ef_path(const struct ss_lchan *lchan, uint16_t fid, struct ss_list *path)
{
	struct ss_file *cur = ss_get_file_from_path(&lchan->fs_path);

	if (ss_fs_utils_path_select(path, &lchan->fs_path) < 0)
		return -1;
	if (cur && cur->fcp_file_descr->type != SS_FCP_DF_OR_ADF)
		ss_fs_select_parent(path);
	if (ss_fs_select(path, fid) < 0) {
		ss_path_reset(path);
		return -1;
	}
	return 0;
}

/* An EF's content up to max bytes; its length or -1 */
static int ef_read(const struct ss_lchan *lchan, uint16_t fid, uint8_t *out, size_t max)
{
	struct ss_list path;
	struct ss_buf *data;
	size_t len;
	int rc = -1;

	if (ef_path(lchan, fid, &path) < 0)
		return -1;
	len = ss_storage_get_file_len(&path);
	if (len > max)
		len = max;
	data = ss_storage_read_file(&path, 0, len);
	if (data && data->len == len) {
		memcpy(out, data->data, len);
		rc = (int)len;
	}
	ss_buf_free(data);
	ss_path_reset(&path);
	return rc;
}

/* Write data to an EF, padded with 'FF' to its length */
static int ef_write(const struct ss_lchan *lchan, uint16_t fid, const uint8_t *data, size_t len)
{
	struct ss_list path;
	uint8_t buf[256];
	size_t size;
	int rc = -1;

	if (ef_path(lchan, fid, &path) < 0)
		return -1;
	size = ss_storage_get_file_len(&path);
	if (size <= sizeof(buf) && len <= size) {
		memset(buf, 0xFF, size);
		memcpy(buf, data, len);
		rc = ss_storage_write_file(&path, buf, 0, size) < 0 ? -1 : 0;
	}
	ss_memzero(buf, sizeof(buf));
	ss_path_reset(&path);
	return rc;
}

static void set_status(const struct ss_lchan *lchan, uint8_t status)
{
	ef_write(lchan, EF_EAPSTATUS, &status, 1);
}

/* A name of an EF: the bytes before the 'FF' padding */
static size_t name_of(const uint8_t *data, int len)
{
	size_t n = 0;

	while (len > 0 && n < (size_t)len && data[n] != 0xFF)
		n++;
	return n;
}

/* The realm (EF.Realm: length, realm), 0 if none */
static size_t realm_of(const struct ss_lchan *lchan, uint8_t *out, size_t max)
{
	uint8_t raw[128];
	int len = ef_read(lchan, EF_REALM, raw, sizeof(raw));

	if (len < 1 || raw[0] == 0xFF || raw[0] == 0 || (size_t)raw[0] + 1 > (size_t)len || raw[0] > max)
		return 0;
	memcpy(out, raw + 1, raw[0]);
	return raw[0];
}

/* user@realm from a user name and EF.Realm */
static size_t nai(const struct ss_lchan *lchan, const uint8_t *user, size_t user_len, uint8_t *out)
{
	uint8_t realm[128];
	size_t rl = realm_of(lchan, realm, sizeof(realm)), n = user_len;

	if (n > ID_MAX)
		return 0;
	memcpy(out, user, n);
	if (rl && !memchr(user, '@', user_len) && n + 1 + rl <= ID_MAX) {
		out[n++] = '@';
		memcpy(out + n, realm, rl);
		n += rl;
	}
	return n;
}

static size_t permanent_id(const struct ss_lchan *lchan, uint8_t *out)
{
	uint8_t raw[128];
	int len = ef_read(lchan, EF_PUID, raw, sizeof(raw));

	return len > 0 ? nai(lchan, raw, name_of(raw, len), out) : 0;
}

static size_t pseudonym_id(const struct ss_lchan *lchan, uint8_t *out)
{
	uint8_t raw[128];
	int len = ef_read(lchan, EF_PS, raw, sizeof(raw));
	size_t n = len > 0 ? name_of(raw, len) : 0;

	return n ? nai(lchan, raw, n, out) : 0;
}

/* EF.ReID: '80' identity, '81' counter, each with a length byte (TS
 * 102 310 7.6) */
static size_t reauth_id(const struct ss_lchan *lchan, uint8_t *out, uint16_t *counter)
{
	uint8_t raw[256];
	int len = ef_read(lchan, EF_REID, raw, sizeof(raw));
	size_t id_len, c;

	if (len < 2 || raw[0] != 0x80)
		return 0;
	id_len = raw[1];
	c = 2 + id_len;
	if (!id_len || c + 2 > (size_t)len || raw[c] != 0x81 || !raw[c + 1] || raw[c + 1] > 2 ||
	    c + 2 + raw[c + 1] > (size_t)len)
		return 0;
	memcpy(out, raw + 2, id_len);
	if (counter)
		*counter = raw[c + 1] == 2 ? (uint16_t)(raw[c + 2] << 8 | raw[c + 3]) : raw[c + 2];
	return id_len;
}

static void set_reauth_id(const struct ss_lchan *lchan, const uint8_t *id, size_t id_len, uint16_t counter)
{
	uint8_t raw[ID_MAX + 6];
	size_t n = 0;

	if (id_len > ID_MAX)
		return;
	if (id_len) {
		raw[n++] = 0x80;
		raw[n++] = (uint8_t)id_len;
		memcpy(raw + n, id, id_len);
		n += id_len;
		raw[n++] = 0x81;
		raw[n++] = 0x02;
		raw[n++] = (uint8_t)(counter >> 8);
		raw[n++] = (uint8_t)counter;
	}
	ef_write(lchan, EF_REID, raw, n);
}

static void set_current_id(const struct ss_lchan *lchan, uint8_t kind, const uint8_t *id, size_t id_len)
{
	uint8_t raw[ID_MAX + 2];

	raw[0] = kind;
	raw[1] = (uint8_t)id_len;
	memcpy(raw + 2, id, id_len);
	ef_write(lchan, EF_CURID, raw, id_len + 2);
}

/* ------------------------------------------------------------------------
 * Keys of the last full authentication (3F00/A017)
 *
 * record: application (1), DF (2), type (1), counter (2), MK (20),
 * K_encr (16), K_aut (32), K_re (32), 'FF' padding; '00' application: free
 * ---------------------------------------------------------------------- */

static int reauth_path(struct ss_list *path)
{
	struct ss_file *f;

	ss_fs_init(path);
	if (ss_fs_select(path, REAUTH_FID) < 0)
		return -1;
	f = ss_get_file_from_path(path);
	if (!f || f->fcp_file_descr->record_len != REAUTH_REC_LEN)
		return -1;
	return f->fcp_file_descr->number_of_records;
}

/* Record of the DF_EAP (or a free one with *free_rec), 0 if none */
static unsigned int reauth_find(struct ss_uicc_eap *e, struct ss_list *path, int n, uint8_t *rec,
				unsigned int *free_rec)
{
	struct ss_buf *b;
	unsigned int r, found = 0;

	if (free_rec)
		*free_rec = 0;
	for (r = 1; r <= (unsigned int)n && !found; r++) {
		b = ss_fs_read_file_record(path, r);
		if (!b)
			continue;
		if (b->len == REAUTH_REC_LEN && b->data[0] == (uint8_t)(e->app + 1) &&
		    b->data[1] == (uint8_t)(e->df >> 8) && b->data[2] == (uint8_t)e->df && b->data[3] == e->type) {
			found = r;
			if (rec)
				memcpy(rec, b->data, REAUTH_REC_LEN);
		} else if (free_rec && !*free_rec && (b->data[0] == 0x00 || b->data[0] == 0xFF)) {
			*free_rec = r;
		}
		ss_memzero(b->data, b->len);
		ss_buf_free(b);
	}
	return found;
}

/* Keep the keys for a fast re-authentication; false without A017 */
static bool reauth_store(struct ss_uicc_eap *e)
{
	uint8_t rec[REAUTH_REC_LEN];
	struct ss_list path;
	unsigned int r, free_rec;
	int n = reauth_path(&path);
	bool ok = false;

	if (n > 0) {
		r = reauth_find(e, &path, n, NULL, &free_rec);
		if (!r)
			r = free_rec;
		if (r) {
			memset(rec, 0xFF, sizeof(rec));
			rec[0] = (uint8_t)(e->app + 1);
			rec[1] = (uint8_t)(e->df >> 8);
			rec[2] = (uint8_t)e->df;
			rec[3] = e->type;
			rec[4] = (uint8_t)(e->counter >> 8);
			rec[5] = (uint8_t)e->counter;
			memcpy(rec + 6, e->mk, 20);
			memcpy(rec + 26, e->k_encr, 16);
			memcpy(rec + 42, e->k_aut, 32);
			memcpy(rec + 74, e->k_re, 32);
			ok = ss_fs_write_file_record(&path, r, rec, sizeof(rec)) == 0;
			ss_memzero(rec, sizeof(rec));
		}
	}
	ss_path_reset(&path);
	return ok;
}

static bool reauth_load(struct ss_uicc_eap *e)
{
	uint8_t rec[REAUTH_REC_LEN];
	struct ss_list path;
	int n = reauth_path(&path);
	bool ok = false;

	if (n > 0 && reauth_find(e, &path, n, rec, NULL)) {
		e->counter = (uint16_t)(rec[4] << 8 | rec[5]);
		memcpy(e->mk, rec + 6, 20);
		memcpy(e->k_encr, rec + 26, 16);
		memcpy(e->k_aut, rec + 42, 32);
		memcpy(e->k_re, rec + 74, 32);
		ok = true;
	}
	ss_memzero(rec, sizeof(rec));
	ss_path_reset(&path);
	return ok;
}

static void reauth_counter_store(struct ss_uicc_eap *e)
{
	uint8_t c[2] = { (uint8_t)(e->counter >> 8), (uint8_t)e->counter };
	uint8_t rec[REAUTH_REC_LEN];
	struct ss_list path;
	unsigned int r;
	int n = reauth_path(&path);

	if (n > 0 && (r = reauth_find(e, &path, n, rec, NULL))) {
		memcpy(rec + 4, c, 2);
		ss_fs_write_file_record(&path, r, rec, sizeof(rec));
	}
	ss_memzero(rec, sizeof(rec));
	ss_path_reset(&path);
}

/* ------------------------------------------------------------------------
 * Key derivation
 * ---------------------------------------------------------------------- */

/* PRF' of RFC 9048 3.4 (prf+ of IKEv2 with HMAC-SHA-256) */
static void prf_prime(uint8_t *out, size_t out_len, const uint8_t *key, size_t key_len, const uint8_t *s, size_t s_len)
{
	uint8_t buf[SS_SHA256_LEN + 300], t[SS_SHA256_LEN];
	size_t pos = 0, n, t_len = 0;
	uint8_t i = 1;

	while (pos < out_len && s_len <= 300 - 1) {
		memcpy(buf, t, t_len);
		memcpy(buf + t_len, s, s_len);
		buf[t_len + s_len] = i++;
		ss_hmac_sha256(t, key, key_len, buf, t_len + s_len + 1);
		t_len = SS_SHA256_LEN;
		n = out_len - pos < SS_SHA256_LEN ? out_len - pos : SS_SHA256_LEN;
		memcpy(out + pos, t, n);
		pos += n;
	}
	ss_memzero(buf, sizeof(buf));
	ss_memzero(t, sizeof(t));
}

/* CK' and IK' (TS 33.402 A.2 with the KDF of TS 33.220 B.2) */
static void ck_ik_prime(uint8_t ckp[16], uint8_t ikp[16], const uint8_t ck[16], const uint8_t ik[16],
			const uint8_t *name, size_t name_len, const uint8_t sqn_ak[6])
{
	uint8_t key[32], s[1 + 255 + 2 + 6 + 2], out[SS_SHA256_LEN];
	size_t n = 0;

	memcpy(key, ck, 16);
	memcpy(key + 16, ik, 16);
	s[n++] = 0x20;
	memcpy(s + n, name, name_len);
	n += name_len;
	s[n++] = (uint8_t)(name_len >> 8);
	s[n++] = (uint8_t)name_len;
	memcpy(s + n, sqn_ak, 6);
	n += 6;
	s[n++] = 0x00;
	s[n++] = 0x06;
	ss_hmac_sha256(out, key, sizeof(key), s, n);
	memcpy(ckp, out, 16);
	memcpy(ikp, out + 16, 16);
	ss_memzero(key, sizeof(key));
	ss_memzero(out, sizeof(out));
}

/* K_encr, K_aut, MSK, EMSK from MK (RFC 4187 7) */
static void keys_from_mk(struct ss_uicc_eap *e)
{
	uint8_t x[160];

	ss_fips186_2_prf(x, sizeof(x), e->mk);
	memcpy(e->k_encr, x, 16);
	memcpy(e->k_aut, x + 16, 16);
	memcpy(e->msk, x + 32, 64);
	memcpy(e->emsk, x + 96, 64);
	ss_memzero(x, sizeof(x));
}

static size_t mac_key_len(const struct ss_uicc_eap *e)
{
	return e->type == EAP_TYPE_AKA_PRIME ? 32 : 16;
}

/* The 16-byte AT_MAC value over data (the packet with the MAC zero, and
 * the extra data) */
static void mac_of(const struct ss_uicc_eap *e, uint8_t out[16], const uint8_t *data, size_t len)
{
	uint8_t full[SS_SHA256_LEN];

	if (e->type == EAP_TYPE_AKA_PRIME)
		ss_hmac_sha256(full, e->k_aut, 32, data, len);
	else
		ss_hmac_sha1(full, e->k_aut, 16, data, len);
	memcpy(out, full, 16);
	ss_memzero(full, sizeof(full));
}

/* ------------------------------------------------------------------------
 * Packets
 * ---------------------------------------------------------------------- */

/* the attributes this client knows, by a small index (aidx()) */
#define ATTRS_KNOWN 28

struct attrs {
	const uint8_t *at[ATTRS_KNOWN];
	size_t len[ATTRS_KNOWN];
	/* AT_MAC value position in the packet */
	size_t mac_pos;
	/* AT_KDF values in order */
	uint16_t kdf[8];
	size_t kdf_n;
	bool kdf_overflow;
};

/* Index of a known attribute in struct attrs, ATTRS_KNOWN - 1 for others */
static unsigned int aidx(uint8_t t)
{
	static const uint8_t known[ATTRS_KNOWN - 1] = {
		AT_RAND,
		AT_AUTN,
		AT_RES,
		AT_AUTS,
		AT_PADDING,
		AT_NONCE_MT,
		AT_PERMANENT_ID_REQ,
		AT_MAC,
		AT_NOTIFICATION,
		AT_ANY_ID_REQ,
		AT_IDENTITY,
		AT_VERSION_LIST,
		AT_SELECTED_VERSION,
		AT_FULLAUTH_ID_REQ,
		AT_COUNTER,
		AT_COUNTER_TOO_SMALL,
		AT_NONCE_S,
		AT_CLIENT_ERROR_CODE,
		AT_KDF_INPUT,
		AT_KDF,
		AT_IV,
		AT_ENCR_DATA,
		AT_NEXT_PSEUDONYM,
		AT_NEXT_REAUTH_ID,
		AT_CHECKCODE,
		AT_RESULT_IND,
		AT_BIDDING,
	};
	unsigned int i;

	for (i = 0; i < SS_ARRAY_SIZE(known); i++)
		if (known[i] == t)
			return i;
	return ATTRS_KNOWN - 1;
}

#define ATV(a, t) ((a)->at[aidx(t)])
#define ATL(a, t) ((a)->len[aidx(t)])

/* Attributes of an EAP-SIM/AKA packet from its byte 8; false for a wrong
 * coding or an unknown non-skippable attribute (RFC 4187 8.1) */
static bool attrs_parse(const uint8_t *pkt, size_t len, size_t start, struct attrs *a)
{
	size_t pos = start, l;
	uint8_t t;

	memset(a, 0, sizeof(*a));
	while (pos < len) {
		if (len - pos < 4)
			return false;
		t = pkt[pos];
		l = (size_t)pkt[pos + 1] * 4;
		if (!l || l > len - pos)
			return false;
		switch (t) {
		case AT_RAND:
		case AT_AUTN:
		case AT_RES:
		case AT_AUTS:
		case AT_PADDING:
		case AT_NONCE_MT:
		case AT_PERMANENT_ID_REQ:
		case AT_MAC:
		case AT_NOTIFICATION:
		case AT_ANY_ID_REQ:
		case AT_IDENTITY:
		case AT_VERSION_LIST:
		case AT_SELECTED_VERSION:
		case AT_FULLAUTH_ID_REQ:
		case AT_COUNTER:
		case AT_COUNTER_TOO_SMALL:
		case AT_NONCE_S:
		case AT_CLIENT_ERROR_CODE:
		case AT_KDF_INPUT:
			break;
		case AT_KDF:
			if (a->kdf_n < SS_ARRAY_SIZE(a->kdf))
				a->kdf[a->kdf_n++] = (uint16_t)(pkt[pos + 2] << 8 | pkt[pos + 3]);
			else
				a->kdf_overflow = true;
			break;
		default:
			/* skippable attributes are ignored */
			if (t < 128)
				return false;
			break;
		}
		if (t == AT_MAC)
			a->mac_pos = pos + 4;
		/* the first of a kind (AT_KDF repeats) */
		if (aidx(t) < ATTRS_KNOWN - 1 && !ATV(a, t)) {
			ATV(a, t) = pkt + pos + 2;
			ATL(a, t) = l - 2;
		}
		pos += l;
	}
	return true;
}

/* A response packet being built */
struct pkt {
	uint8_t *buf;
	size_t len, max;
	bool overflow;
};

static void pkt_start(struct pkt *p, uint8_t *buf, size_t max, uint8_t id, uint8_t type, uint8_t subtype)
{
	p->buf = buf;
	p->max = max;
	p->overflow = false;
	buf[0] = EAP_RESPONSE;
	buf[1] = id;
	buf[4] = type;
	buf[5] = subtype;
	buf[6] = buf[7] = 0;
	p->len = 8;
}

/* An attribute: type, length, the value v of n bytes (with its reserved
 * or length bytes), padded with zeros to a multiple of 4; the position of
 * the value */
static size_t pkt_attr(struct pkt *p, uint8_t type, const uint8_t *v, size_t n)
{
	size_t l = (2 + n + 3) / 4 * 4, pos = p->len + 2;

	if (p->len + l > p->max || l / 4 > 255) {
		p->overflow = true;
		return 0;
	}
	memset(p->buf + p->len, 0, l);
	p->buf[p->len] = type;
	p->buf[p->len + 1] = (uint8_t)(l / 4);
	if (v && n)
		memcpy(p->buf + pos, v, n);
	p->len += l;
	return pos;
}

/* An attribute with a 2-byte actual length before the value */
static void pkt_attr_lv(struct pkt *p, uint8_t type, const uint8_t *v, size_t n)
{
	uint8_t buf[300];

	if (n > sizeof(buf) - 2) {
		p->overflow = true;
		return;
	}
	buf[0] = (uint8_t)(n >> 8);
	buf[1] = (uint8_t)n;
	memcpy(buf + 2, v, n);
	pkt_attr(p, type, buf, n + 2);
}

static void pkt_attr16(struct pkt *p, uint8_t type, uint16_t v)
{
	uint8_t b[2] = { (uint8_t)(v >> 8), (uint8_t)v };

	pkt_attr(p, type, b, 2);
}

static void pkt_finish(struct pkt *p)
{
	p->buf[2] = (uint8_t)(p->len >> 8);
	p->buf[3] = (uint8_t)p->len;
}

/* AT_MAC as the last attribute, over the packet and extra data */
static void pkt_mac(struct pkt *p, const struct ss_uicc_eap *e, const uint8_t *extra, size_t extra_len)
{
	uint8_t data[EAP_MAX + 64], mac[16];
	size_t pos = pkt_attr(p, AT_MAC, NULL, 18);

	if (!pos || p->len + extra_len > sizeof(data)) {
		p->overflow = true;
		return;
	}
	pkt_finish(p);
	memcpy(data, p->buf, p->len);
	if (extra_len)
		memcpy(data + p->len, extra, extra_len);
	mac_of(e, mac, data, p->len + extra_len);
	memcpy(p->buf + pos + 2, mac, 16);
	ss_memzero(data, sizeof(data));
}

/* Whether the AT_MAC of a request is right (MAC value zero in the
 * computation, then the extra data) */
static bool mac_ok(const struct ss_uicc_eap *e, const uint8_t *pkt, size_t len, const struct attrs *a,
		   const uint8_t *extra, size_t extra_len)
{
	uint8_t data[EAP_MAX + 64], mac[16];
	bool ok;

	if (!ATV(a, AT_MAC) || ATL(a, AT_MAC) != 18 || len + extra_len > sizeof(data))
		return false;
	memcpy(data, pkt, len);
	memset(data + a->mac_pos, 0, 16);
	if (extra_len)
		memcpy(data + len, extra, extra_len);
	mac_of(e, mac, data, len + extra_len);
	ok = ss_ct_memcmp(mac, pkt + a->mac_pos, 16) == 0;
	ss_memzero(data, sizeof(data));
	ss_memzero(mac, sizeof(mac));
	return ok;
}

/* ------------------------------------------------------------------------
 * Identity
 * ---------------------------------------------------------------------- */

/* The identity to send for an identity request (RFC 4187 4.1.6): the
 * fast re-authentication identity for AT_ANY_ID_REQ, else the pseudonym,
 * else the permanent identity */
static size_t choose_identity(struct ss_uicc_eap *e, const struct ss_lchan *lchan, uint8_t req, uint8_t *out,
			      uint8_t *kind)
{
	size_t n = 0;

	if (req == AT_ANY_ID_REQ && reauth_load(e)) {
		n = reauth_id(lchan, out, NULL);
		*kind = ID_REAUTH;
	}
	if (!n && req != AT_PERMANENT_ID_REQ) {
		n = pseudonym_id(lchan, out);
		*kind = ID_PSEUDONYM;
	}
	if (!n) {
		n = permanent_id(lchan, out);
		*kind = ID_PERMANENT;
	}
	return n;
}

static void use_identity(struct ss_uicc_eap *e, const struct ss_lchan *lchan, const uint8_t *id, size_t n, uint8_t kind)
{
	memcpy(e->identity, id, n);
	e->identity_len = n;
	e->identity_known = true;
	e->identity_kind = kind;
	set_current_id(lchan, kind, id, n);
}

/* The identity of the keys when none was exchanged: the permanent one */
static void default_identity(struct ss_uicc_eap *e, const struct ss_lchan *lchan)
{
	if (e->identity_known)
		return;
	e->identity_len = permanent_id(lchan, e->identity);
	e->identity_kind = ID_PERMANENT;
	e->identity_known = true;
}

/* The AKA-Identity messages for AT_CHECKCODE (RFC 4187 10.13) */
static void checkcode_add(struct ss_uicc_eap *e, const uint8_t *pkt, size_t len)
{
	if (!e->identity_round) {
		ss_sha1_init(&e->check1);
		ss_sha256_init(&e->check256);
		e->identity_round = true;
	}
	ss_sha1_update(&e->check1, pkt, len);
	ss_sha256_update(&e->check256, pkt, len);
}

/* The checkcode of this side: empty without identity messages */
static size_t checkcode(struct ss_uicc_eap *e, uint8_t *out)
{
	struct ss_sha1_ctx c1;
	struct ss_sha256_ctx c256;

	if (!e->identity_round)
		return 0;
	if (e->type == EAP_TYPE_AKA_PRIME) {
		c256 = e->check256;
		ss_sha256_final(&c256, out);
		return SS_SHA256_LEN;
	}
	c1 = e->check1;
	ss_sha1_final(&c1, out);
	return SS_SHA1_LEN;
}

/* ------------------------------------------------------------------------
 * Encrypted data (AT_IV, AT_ENCR_DATA)
 * ---------------------------------------------------------------------- */

/* Decrypt AT_ENCR_DATA into out; its length or -1 */
static int decrypt(const struct ss_uicc_eap *e, const struct attrs *a, uint8_t *out, size_t max)
{
	struct ss_aes_ctx aes;
	size_t n;

	if (!ATV(a, AT_IV) || ATL(a, AT_IV) != 18 || !ATV(a, AT_ENCR_DATA) || ATL(a, AT_ENCR_DATA) < 2)
		return -1;
	n = ATL(a, AT_ENCR_DATA) - 2;
	if (!n || n % 16 || n > max)
		return -1;
	memcpy(out, ATV(a, AT_ENCR_DATA) + 2, n);
	if (ss_aes_setkey(&aes, e->k_encr, 16) < 0)
		return -1;
	ss_aes_cbc_decrypt(&aes, ATV(a, AT_IV) + 2, out, n);
	ss_aes_clear(&aes);
	return (int)n;
}

/* AT_IV and AT_ENCR_DATA with the attributes in plain (padded with
 * AT_PADDING to a multiple of 16) */
static void pkt_encrypted(struct pkt *p, const struct ss_uicc_eap *e, const uint8_t *plain, size_t len)
{
	uint8_t iv[2 + 16], buf[2 + 256];
	struct ss_aes_ctx aes;
	size_t pad = (16 - len % 16) % 16;

	memset(iv, 0, sizeof(iv));
	memset(buf, 0, sizeof(buf));
	if (len + pad > sizeof(buf) - 2 || ss_utils_random(iv + 2, 16) != 0 || ss_aes_setkey(&aes, e->k_encr, 16) < 0) {
		p->overflow = true;
		return;
	}
	memcpy(buf + 2, plain, len);
	if (pad) {
		buf[2 + len] = AT_PADDING;
		buf[2 + len + 1] = (uint8_t)(pad / 4);
	}
	ss_aes_cbc_encrypt(&aes, iv + 2, buf + 2, len + pad);
	ss_aes_clear(&aes);
	pkt_attr(p, AT_IV, iv, sizeof(iv));
	pkt_attr(p, AT_ENCR_DATA, buf, 2 + len + pad);
	ss_memzero(buf, sizeof(buf));
}

/* An attribute in a plain buffer (encrypted attributes) */
static size_t plain_attr16(uint8_t *out, uint8_t type, uint16_t v)
{
	out[0] = type;
	out[1] = 1;
	out[2] = (uint8_t)(v >> 8);
	out[3] = (uint8_t)v;
	return 4;
}

/* The pseudonym and the fast re-authentication identity the server
 * sends encrypted (RFC 4187 10.11, 10.12) */
static void next_identities(struct ss_uicc_eap *e, const struct ss_lchan *lchan, const uint8_t *plain, size_t n)
{
	struct attrs in;
	const uint8_t *v;
	size_t l;

	if (!attrs_parse(plain, n, 0, &in))
		return;
	v = ATV(&in, AT_NEXT_PSEUDONYM);
	if (v && ATL(&in, AT_NEXT_PSEUDONYM) >= 2) {
		l = (size_t)(v[0] << 8 | v[1]);
		if (l && l <= ATL(&in, AT_NEXT_PSEUDONYM) - 2)
			ef_write(lchan, EF_PS, v + 2, l);
	}
	v = ATV(&in, AT_NEXT_REAUTH_ID);
	if (v && ATL(&in, AT_NEXT_REAUTH_ID) >= 2) {
		l = (size_t)(v[0] << 8 | v[1]);
		/* the keys must stay with the identity */
		if (l && l <= ID_MAX && l <= ATL(&in, AT_NEXT_REAUTH_ID) - 2 && reauth_store(e))
			set_reauth_id(lchan, v + 2, l, e->counter);
	}
}

/* ------------------------------------------------------------------------
 * Requests
 * ---------------------------------------------------------------------- */

/* The answer of a request: the response packet in e->out and '9000', or
 * a status word without a packet */
struct answer {
	uint16_t sw;
};

static void client_error(struct ss_uicc_eap *e, uint8_t id, struct pkt *p)
{
	pkt_start(p, e->out, sizeof(e->out), id, e->type, ST_CLIENT_ERROR);
	/* 0: unable to process packet */
	pkt_attr16(p, AT_CLIENT_ERROR_CODE, 0);
	pkt_finish(p);
	e->keys = false;
}

static void auth_reject(struct ss_uicc_eap *e, uint8_t id, struct pkt *p)
{
	pkt_start(p, e->out, sizeof(e->out), id, e->type, ST_AKA_AUTH_REJECT);
	pkt_finish(p);
	e->keys = false;
}

/* AKA-Identity (RFC 4187 9.2, 9.3) and the identity requests of SIM-Start */
static uint8_t id_request(const struct attrs *a)
{
	if (ATV(a, AT_PERMANENT_ID_REQ))
		return AT_PERMANENT_ID_REQ;
	if (ATV(a, AT_FULLAUTH_ID_REQ))
		return AT_FULLAUTH_ID_REQ;
	if (ATV(a, AT_ANY_ID_REQ))
		return AT_ANY_ID_REQ;
	return 0;
}

static void aka_identity(struct ss_uicc_eap *e, const struct ss_lchan *lchan, const uint8_t *pkt, size_t len,
			 const struct attrs *a, struct pkt *p)
{
	uint8_t id[ID_MAX], kind;
	uint8_t req = id_request(a);
	size_t n;

	pkt_start(p, e->out, sizeof(e->out), pkt[1], e->type, ST_AKA_IDENTITY);
	if (!req) {
		client_error(e, pkt[1], p);
		return;
	}
	checkcode_add(e, pkt, len);
	n = choose_identity(e, lchan, req, id, &kind);
	if (!n) {
		client_error(e, pkt[1], p);
		return;
	}
	pkt_attr_lv(p, AT_IDENTITY, id, n);
	pkt_finish(p);
	if (p->overflow) {
		client_error(e, pkt[1], p);
		return;
	}
	use_identity(e, lchan, id, n, kind);
	checkcode_add(e, p->buf, p->len);
}

/* AKA-Challenge, AKA'-Challenge (RFC 4187 9.4, RFC 9048 3) */
static void aka_challenge(struct ss_uicc_eap *e, const struct ss_lchan *lchan, const uint8_t *pkt, size_t len,
			  const struct attrs *a, struct pkt *p)
{
	struct ss_milenage_result res;
	uint8_t s[16 + ID_MAX], cc[SS_SHA256_LEN], res_attr[2 + 16], plain[EAP_MAX];
	uint8_t id = pkt[1];
	size_t cc_len;
	int rc, plain_len;
	bool prime = e->type == EAP_TYPE_AKA_PRIME;

	if (!ATV(a, AT_RAND) || ATL(a, AT_RAND) != 18 || !ATV(a, AT_AUTN) || ATL(a, AT_AUTN) != 18 || !ATV(a, AT_MAC)) {
		client_error(e, id, p);
		return;
	}
	if (prime) {
		/* AT_KDF: the first offered value is used if it is 1; else
		 * a change to 1 is asked for once (RFC 9048 3.2) */
		size_t i, j;

		if (!a->kdf_n || a->kdf_overflow || !ATV(a, AT_KDF_INPUT)) {
			auth_reject(e, id, p);
			return;
		}
		if (e->kdf_requested) {
			/* the list must be the old one with 1 put first */
			bool same = a->kdf_n == e->kdf_n + 1 && a->kdf[0] == 1;

			for (i = 0; same && i < e->kdf_n; i++)
				same = a->kdf[i + 1] == e->kdf[i];
			e->kdf_requested = false;
			if (!same) {
				client_error(e, id, p);
				return;
			}
		} else {
			for (i = 0; i < a->kdf_n; i++)
				for (j = i + 1; j < a->kdf_n; j++)
					if (a->kdf[i] == a->kdf[j]) {
						auth_reject(e, id, p);
						return;
					}
			if (a->kdf[0] != 1) {
				for (i = 1; i < a->kdf_n && a->kdf[i] != 1; i++)
					;
				if (i == a->kdf_n) {
					auth_reject(e, id, p);
					return;
				}
				memcpy(e->kdf, a->kdf, a->kdf_n * sizeof(a->kdf[0]));
				e->kdf_n = a->kdf_n;
				e->kdf_requested = true;
				pkt_start(p, e->out, sizeof(e->out), id, e->type, ST_AKA_CHALLENGE);
				pkt_attr16(p, AT_KDF, 1);
				pkt_finish(p);
				return;
			}
		}
		/* the AMF separation bit (RFC 9048 3.3) */
		if (!(ATV(a, AT_AUTN)[2 + 6] & 0x80)) {
			auth_reject(e, id, p);
			return;
		}
		memcpy(e->kdf, a->kdf, a->kdf_n * sizeof(a->kdf[0]));
		e->kdf_n = a->kdf_n;
	}

	rc = ss_uicc_auth_aka(e->app, ATV(a, AT_RAND) + 2, ATV(a, AT_AUTN) + 2, &res);
	if (rc == SS_MILENAGE_SYNC_FAILURE) {
		size_t i;

		pkt_start(p, e->out, sizeof(e->out), id, e->type, ST_AKA_SYNC_FAILURE);
		pkt_attr(p, AT_AUTS, res.auts, 14);
		/* EAP-AKA': the AT_KDF list again (RFC 9048 3.2) */
		for (i = 0; prime && i < e->kdf_n; i++)
			pkt_attr16(p, AT_KDF, e->kdf[i]);
		pkt_finish(p);
		ss_memzero(&res, sizeof(res));
		return;
	}
	if (rc != SS_MILENAGE_OK) {
		ss_memzero(&res, sizeof(res));
		auth_reject(e, id, p);
		return;
	}

	default_identity(e, lchan);
	if (prime) {
		uint8_t ckp[16], ikp[16], key[32], mk[208];
		const uint8_t *in = ATV(a, AT_KDF_INPUT);
		size_t name_len = (size_t)(in[0] << 8 | in[1]);

		if (name_len > ATL(a, AT_KDF_INPUT) - 2 || name_len > 255) {
			ss_memzero(&res, sizeof(res));
			client_error(e, id, p);
			return;
		}
		ck_ik_prime(ckp, ikp, res.ck, res.ik, in + 2, name_len, ATV(a, AT_AUTN) + 2);
		memcpy(key, ikp, 16);
		memcpy(key + 16, ckp, 16);
		memcpy(s, "EAP-AKA'", 8);
		memcpy(s + 8, e->identity, e->identity_len);
		prf_prime(mk, sizeof(mk), key, sizeof(key), s, 8 + e->identity_len);
		memcpy(e->k_encr, mk, 16);
		memcpy(e->k_aut, mk + 16, 32);
		memcpy(e->k_re, mk + 48, 32);
		memcpy(e->msk, mk + 80, 64);
		memcpy(e->emsk, mk + 144, 64);
		memset(e->mk, 0, sizeof(e->mk));
		ss_memzero(ckp, sizeof(ckp));
		ss_memzero(ikp, sizeof(ikp));
		ss_memzero(key, sizeof(key));
		ss_memzero(mk, sizeof(mk));
	} else {
		struct ss_sha1_ctx c;

		ss_sha1_init(&c);
		ss_sha1_update(&c, e->identity, e->identity_len);
		ss_sha1_update(&c, res.ik, 16);
		ss_sha1_update(&c, res.ck, 16);
		ss_sha1_final(&c, e->mk);
		keys_from_mk(e);
	}
	if (!mac_ok(e, pkt, len, a, NULL, 0)) {
		ss_memzero(&res, sizeof(res));
		client_error(e, id, p);
		return;
	}
	/* AT_CHECKCODE: the server's value must be this side's (RFC 4187
	 * 10.13) */
	cc_len = checkcode(e, cc);
	if (ATV(a, AT_CHECKCODE) &&
	    (ATL(a, AT_CHECKCODE) != 2 + cc_len || ss_ct_memcmp(ATV(a, AT_CHECKCODE) + 2, cc, cc_len))) {
		ss_memzero(&res, sizeof(res));
		client_error(e, id, p);
		return;
	}
	/* bidding down (RFC 9048 4): this application offers EAP-AKA' too */
	if (!prime && ATV(a, AT_BIDDING) && (ATV(a, AT_BIDDING)[0] & 0x80)) {
		uint8_t aid[16], t;
		size_t aid_len;
		uint16_t df;
		struct df_eap list[DF_EAP_MAX];
		size_t i, k;

		if (current(lchan, aid, &aid_len, &df, &t)) {
			k = dir_eap_list(aid, aid_len, list, DF_EAP_MAX);
			for (i = 0; i < k; i++) {
				if (list[i].type == EAP_TYPE_AKA_PRIME) {
					ss_memzero(&res, sizeof(res));
					auth_reject(e, id, p);
					return;
				}
			}
		}
	}
	e->keys = true;
	e->challenge_done = true;
	e->reauth = false;
	e->counter = 0;
	e->result_ind = ATV(a, AT_RESULT_IND) != NULL;
	plain_len = ATV(a, AT_ENCR_DATA) ? decrypt(e, a, plain, sizeof(plain)) : 0;
	if (plain_len > 0)
		next_identities(e, lchan, plain, (size_t)plain_len);

	pkt_start(p, e->out, sizeof(e->out), id, e->type, ST_AKA_CHALLENGE);
	res_attr[0] = (uint8_t)((res.res_len * 8) >> 8);
	res_attr[1] = (uint8_t)(res.res_len * 8);
	memcpy(res_attr + 2, res.res, res.res_len);
	pkt_attr(p, AT_RES, res_attr, 2 + res.res_len);
	if (ATV(a, AT_CHECKCODE)) {
		uint8_t v[2 + SS_SHA256_LEN] = { 0 };

		memcpy(v + 2, cc, cc_len);
		pkt_attr(p, AT_CHECKCODE, v, 2 + cc_len);
	}
	if (e->result_ind)
		pkt_attr(p, AT_RESULT_IND, NULL, 2);
	pkt_mac(p, e, NULL, 0);
	ss_memzero(&res, sizeof(res));
	ss_memzero(plain, sizeof(plain));
	ss_memzero(s, sizeof(s));
}

/* SIM-Start (RFC 4186 9.1, 9.2): the version, a nonce for a full
 * authentication and the requested identity */
static void sim_start(struct ss_uicc_eap *e, const struct ss_lchan *lchan, const uint8_t *pkt, const struct attrs *a,
		      struct pkt *p)
{
	const uint8_t *vl = ATV(a, AT_VERSION_LIST);
	uint8_t id[ID_MAX], kind = ID_PERMANENT, sel[2] = { 0x00, 0x01 };
	uint8_t req = id_request(a);
	size_t vl_len, i, n = 0;
	bool v1 = false;

	if (!vl || ATL(a, AT_VERSION_LIST) < 2) {
		client_error(e, pkt[1], p);
		return;
	}
	vl_len = (size_t)(vl[0] << 8 | vl[1]);
	if (vl_len > ATL(a, AT_VERSION_LIST) - 2 || vl_len > sizeof(e->version_list) || vl_len % 2) {
		client_error(e, pkt[1], p);
		return;
	}
	for (i = 0; i < vl_len; i += 2)
		v1 |= vl[2 + i] == 0x00 && vl[3 + i] == 0x01;
	if (!v1) {
		pkt_start(p, e->out, sizeof(e->out), pkt[1], e->type, ST_CLIENT_ERROR);
		/* 2: no supported version */
		pkt_attr16(p, AT_CLIENT_ERROR_CODE, 2);
		pkt_finish(p);
		return;
	}
	if (req) {
		n = choose_identity(e, lchan, req, id, &kind);
		if (!n) {
			client_error(e, pkt[1], p);
			return;
		}
	}
	pkt_start(p, e->out, sizeof(e->out), pkt[1], e->type, ST_SIM_START);
	/* a fast re-authentication identity: no full authentication, so no
	 * nonce and no version (RFC 4186 9.2) */
	if (!(n && kind == ID_REAUTH)) {
		uint8_t v[18] = { 0 };

		if (ss_utils_random(e->nonce_mt, sizeof(e->nonce_mt)) != 0) {
			client_error(e, pkt[1], p);
			return;
		}
		memcpy(e->version_list, vl + 2, vl_len);
		e->version_list_len = vl_len;
		e->started = true;
		/* two reserved bytes, the nonce */
		memcpy(v + 2, e->nonce_mt, 16);
		pkt_attr(p, AT_NONCE_MT, v, sizeof(v));
		pkt_attr(p, AT_SELECTED_VERSION, sel, 2);
	}
	if (n) {
		pkt_attr_lv(p, AT_IDENTITY, id, n);
		use_identity(e, lchan, id, n, kind);
	}
	pkt_finish(p);
}

/* SIM-Challenge (RFC 4186 9.3, 9.4) */
static void sim_challenge(struct ss_uicc_eap *e, const struct ss_lchan *lchan, const uint8_t *pkt, size_t len,
			  const struct attrs *a, struct pkt *p)
{
	uint8_t sres[3 * 4], kc[3 * 8], plain[EAP_MAX], sel[2] = { 0x00, 0x01 };
	struct ss_sha1_ctx c;
	size_t n, i, j;
	int plain_len;
	uint8_t id = pkt[1];

	if (!e->started || !ATV(a, AT_RAND) || !ATV(a, AT_MAC) ||
	    (ATL(a, AT_RAND) != 2 + 32 && ATL(a, AT_RAND) != 2 + 48)) {
		client_error(e, id, p);
		return;
	}
	n = (ATL(a, AT_RAND) - 2) / 16;
	/* the RANDs must differ (RFC 4186 10.9) */
	for (i = 0; i < n; i++)
		for (j = i + 1; j < n; j++)
			if (!memcmp(ATV(a, AT_RAND) + 2 + 16 * i, ATV(a, AT_RAND) + 2 + 16 * j, 16)) {
				client_error(e, id, p);
				return;
			}
	for (i = 0; i < n; i++) {
		if (ss_uicc_auth_gsm(e->app, ATV(a, AT_RAND) + 2 + 16 * i, sres + 4 * i, kc + 8 * i) < 0) {
			client_error(e, id, p);
			return;
		}
	}
	default_identity(e, lchan);
	/* MK = SHA1(Identity|n*Kc|NONCE_MT|Version List|Selected Version) */
	ss_sha1_init(&c);
	ss_sha1_update(&c, e->identity, e->identity_len);
	ss_sha1_update(&c, kc, 8 * n);
	ss_sha1_update(&c, e->nonce_mt, 16);
	ss_sha1_update(&c, e->version_list, e->version_list_len);
	ss_sha1_update(&c, sel, 2);
	ss_sha1_final(&c, e->mk);
	keys_from_mk(e);
	if (!mac_ok(e, pkt, len, a, e->nonce_mt, 16)) {
		client_error(e, id, p);
		goto out;
	}
	e->keys = true;
	e->challenge_done = true;
	e->reauth = false;
	e->counter = 0;
	e->result_ind = ATV(a, AT_RESULT_IND) != NULL;
	plain_len = ATV(a, AT_ENCR_DATA) ? decrypt(e, a, plain, sizeof(plain)) : 0;
	if (plain_len > 0)
		next_identities(e, lchan, plain, (size_t)plain_len);
	pkt_start(p, e->out, sizeof(e->out), id, e->type, ST_SIM_CHALLENGE);
	if (e->result_ind)
		pkt_attr(p, AT_RESULT_IND, NULL, 2);
	pkt_mac(p, e, sres, 4 * n);
out:
	ss_memzero(sres, sizeof(sres));
	ss_memzero(kc, sizeof(kc));
	ss_memzero(plain, sizeof(plain));
}

/* Re-authentication (RFC 4187 9.7, 9.8; RFC 4186 9.5, 9.6; RFC 9048 3.3) */
static void reauthenticate(struct ss_uicc_eap *e, const struct ss_lchan *lchan, const uint8_t *pkt, size_t len,
			   const struct attrs *a, struct pkt *p)
{
	uint8_t plain[EAP_MAX], enc[8], id_buf[ID_MAX];
	uint8_t id = pkt[1];
	struct attrs in;
	uint16_t counter;
	size_t id_len, k;
	int plain_len;

	id_len = reauth_id(lchan, id_buf, NULL);
	if (!id_len || !reauth_load(e) || !ATV(a, AT_MAC)) {
		client_error(e, id, p);
		return;
	}
	if (!mac_ok(e, pkt, len, a, NULL, 0)) {
		client_error(e, id, p);
		return;
	}
	plain_len = decrypt(e, a, plain, sizeof(plain));
	if (plain_len <= 0 || !attrs_parse(plain, (size_t)plain_len, 0, &in) || !ATV(&in, AT_COUNTER) ||
	    ATL(&in, AT_COUNTER) != 2 || !ATV(&in, AT_NONCE_S) || ATL(&in, AT_NONCE_S) != 18) {
		client_error(e, id, p);
		goto out;
	}
	counter = (uint16_t)(ATV(&in, AT_COUNTER)[0] << 8 | ATV(&in, AT_COUNTER)[1]);
	memcpy(e->nonce_s, ATV(&in, AT_NONCE_S) + 2, 16);
	pkt_start(p, e->out, sizeof(e->out), id, e->type, ST_REAUTH);
	k = plain_attr16(enc, AT_COUNTER, counter);
	if (counter <= e->counter) {
		/* the counter is too small: answered, and no new keys (RFC
		 * 4187 5.4) */
		enc[k++] = AT_COUNTER_TOO_SMALL;
		enc[k++] = 1;
		enc[k++] = 0;
		enc[k++] = 0;
		pkt_encrypted(p, e, enc, k);
		pkt_mac(p, e, e->nonce_s, 16);
		e->keys = false;
		goto out;
	}
	e->counter = counter;
	/* the identity of the keys: the fast re-authentication identity */
	memcpy(e->identity, id_buf, id_len);
	e->identity_len = id_len;
	e->identity_known = true;
	if (e->type == EAP_TYPE_AKA_PRIME) {
		uint8_t s[16 + ID_MAX + 2 + 16], mk[128];
		size_t n = 0;

		memcpy(s, "EAP-AKA' re-auth", 16);
		n = 16;
		memcpy(s + n, id_buf, id_len);
		n += id_len;
		s[n++] = (uint8_t)(counter >> 8);
		s[n++] = (uint8_t)counter;
		memcpy(s + n, e->nonce_s, 16);
		n += 16;
		prf_prime(mk, sizeof(mk), e->k_re, 32, s, n);
		memcpy(e->msk, mk, 64);
		memcpy(e->emsk, mk + 64, 64);
		ss_memzero(mk, sizeof(mk));
		ss_memzero(s, sizeof(s));
	} else {
		/* XKEY' = SHA1(Identity|counter|NONCE_S|MK) */
		uint8_t xkey[SS_SHA1_LEN], x[160], c[2] = { (uint8_t)(counter >> 8), (uint8_t)counter };
		struct ss_sha1_ctx h;

		ss_sha1_init(&h);
		ss_sha1_update(&h, id_buf, id_len);
		ss_sha1_update(&h, c, 2);
		ss_sha1_update(&h, e->nonce_s, 16);
		ss_sha1_update(&h, e->mk, SS_SHA1_LEN);
		ss_sha1_final(&h, xkey);
		ss_fips186_2_prf(x, sizeof(x), xkey);
		memcpy(e->msk, x, 64);
		memcpy(e->emsk, x + 64, 64);
		ss_memzero(xkey, sizeof(xkey));
		ss_memzero(x, sizeof(x));
	}
	reauth_counter_store(e);
	set_current_id(lchan, ID_REAUTH, id_buf, id_len);
	/* a new fast re-authentication identity with the same keys */
	if (ATV(&in, AT_NEXT_REAUTH_ID))
		next_identities(e, lchan, plain, (size_t)plain_len);
	else
		set_reauth_id(lchan, id_buf, id_len, counter);
	e->keys = true;
	e->challenge_done = true;
	e->reauth = true;
	e->result_ind = ATV(a, AT_RESULT_IND) != NULL;
	pkt_encrypted(p, e, enc, k);
	if (e->result_ind)
		pkt_attr(p, AT_RESULT_IND, NULL, 2);
	pkt_mac(p, e, e->nonce_s, 16);
out:
	ss_memzero(plain, sizeof(plain));
}

/* Notification (RFC 4187 9.10, 9.11) */
static void notification(struct ss_uicc_eap *e, const uint8_t *pkt, size_t len, const struct attrs *a, struct pkt *p)
{
	const uint8_t *v = ATV(a, AT_NOTIFICATION);
	uint16_t code;
	uint8_t id = pkt[1];
	bool after;

	if (!v || ATL(a, AT_NOTIFICATION) != 2) {
		client_error(e, id, p);
		return;
	}
	code = (uint16_t)(v[0] << 8 | v[1]);
	/* the P bit zero: only after a successful challenge or
	 * re-authentication round (RFC 4187 10.19) */
	after = (code & 0x4000) == 0;
	pkt_start(p, e->out, sizeof(e->out), id, e->type, ST_NOTIFICATION);
	if (after) {
		/* a notification after the authentication: protected, and
		 * only after a successful one */
		if (!e->challenge_done || !mac_ok(e, pkt, len, a, NULL, 0)) {
			client_error(e, id, p);
			return;
		}
		if (e->reauth) {
			uint8_t enc[4];

			pkt_encrypted(p, e, enc, plain_attr16(enc, AT_COUNTER, e->counter));
		}
		pkt_mac(p, e, NULL, 0);
	} else {
		pkt_finish(p);
	}
	/* a failure notification: no keys */
	if (!(code & 0x8000))
		e->keys = false;
}

/* EF.EAPKEYS: MSK '80', EMSK '81' (TS 102 310 7.1) */
static void store_keys(const struct ss_lchan *lchan, const struct ss_uicc_eap *e)
{
	uint8_t raw[2 + 64 + 2 + 64];

	raw[0] = 0x80;
	raw[1] = 64;
	memcpy(raw + 2, e->msk, 64);
	raw[66] = 0x81;
	raw[67] = 64;
	memcpy(raw + 68, e->emsk, 64);
	ef_write(lchan, EF_EAPKEYS, raw, sizeof(raw));
	ss_memzero(raw, sizeof(raw));
}

/* A new exchange: nothing of the last one but the keys for a fast
 * re-authentication, which are in 3F00/A017 */
static void exchange_reset(struct ss_uicc_eap *e)
{
	e->identity_known = false;
	e->identity_round = false;
	e->started = false;
	e->kdf_requested = false;
	e->challenge_done = false;
	e->reauth = false;
	e->keys = false;
	ss_memzero(e->mk, sizeof(e->mk));
	ss_memzero(e->k_encr, sizeof(e->k_encr));
	ss_memzero(e->k_aut, sizeof(e->k_aut));
	ss_memzero(e->k_re, sizeof(e->k_re));
	ss_memzero(e->msk, sizeof(e->msk));
	ss_memzero(e->emsk, sizeof(e->emsk));
}

/* One EAP packet; the answer in e->out/e->out_len with the status word */
static uint16_t process(struct ss_uicc_eap *e, struct ss_lchan *lchan, const uint8_t *in, size_t in_len)
{
	struct attrs a;
	struct pkt p;
	size_t len;

	e->out_len = 0;
	if (in_len < 4)
		return SS_SW_ERR_DATA;
	len = (size_t)(in[2] << 8 | in[3]);
	/* method data may follow the packet (TS 102 310 6.1.1.1) */
	if (len < 4 || len > in_len)
		return SS_SW_ERR_DATA;
	memset(&p, 0, sizeof(p));

	switch (in[0]) {
	case EAP_SUCCESS:
		if (!e->keys)
			return SS_SW_WARN_UNCHANGED;
		store_keys(lchan, e);
		set_status(lchan, EAP_STATUS_AUTHENTICATED);
		exchange_reset(e);
		return SS_SW_OK;
	case EAP_FAILURE:
		exchange_reset(e);
		set_status(lchan, EAP_STATUS_HELD);
		return SS_SW_ERR_AUTH_FAILED;
	case EAP_RESPONSE:
		/* the identity the terminal sent (6.1.1) */
		if (len < 5 || in[4] != EAP_TYPE_IDENTITY || len - 5 > ID_MAX)
			return SS_SW_WARN_UNCHANGED;
		memcpy(e->identity, in + 5, len - 5);
		e->identity_len = len - 5;
		e->identity_known = true;
		e->identity_kind = ID_PERMANENT;
		return SS_SW_OK;
	case EAP_REQUEST:
		break;
	default:
		return SS_SW_WARN_UNCHANGED;
	}

	if (len >= 5 && in[4] == EAP_TYPE_IDENTITY) {
		/* EAP-Request/Identity: the identity of this client */
		uint8_t id[ID_MAX], kind;
		size_t n;

		exchange_reset(e);
		n = choose_identity(e, lchan, AT_ANY_ID_REQ, id, &kind);

		if (!n || 5 + n > sizeof(e->out))
			return SS_SW_ERR_DATA;
		e->out[0] = EAP_RESPONSE;
		e->out[1] = in[1];
		e->out[2] = (uint8_t)((5 + n) >> 8);
		e->out[3] = (uint8_t)(5 + n);
		e->out[4] = EAP_TYPE_IDENTITY;
		memcpy(e->out + 5, id, n);
		e->out_len = 5 + n;
		use_identity(e, lchan, id, n, kind);
		return SS_SW_OK;
	}
	if (len < 8 || in[4] != e->type)
		return SS_SW_WARN_UNCHANGED;
	set_status(lchan, EAP_STATUS_AUTHENTICATING);
	if (!attrs_parse(in, len, 8, &a)) {
		client_error(e, in[1], &p);
		goto done;
	}
	switch (in[5]) {
	case ST_AKA_IDENTITY:
		if (e->type == EAP_TYPE_SIM)
			client_error(e, in[1], &p);
		else
			aka_identity(e, lchan, in, len, &a, &p);
		break;
	case ST_AKA_CHALLENGE:
		if (e->type == EAP_TYPE_SIM)
			client_error(e, in[1], &p);
		else
			aka_challenge(e, lchan, in, len, &a, &p);
		break;
	case ST_SIM_START:
		if (e->type != EAP_TYPE_SIM)
			client_error(e, in[1], &p);
		else
			sim_start(e, lchan, in, &a, &p);
		break;
	case ST_SIM_CHALLENGE:
		if (e->type != EAP_TYPE_SIM)
			client_error(e, in[1], &p);
		else
			sim_challenge(e, lchan, in, len, &a, &p);
		break;
	case ST_REAUTH:
		reauthenticate(e, lchan, in, len, &a, &p);
		break;
	case ST_NOTIFICATION:
		notification(e, in, len, &a, &p);
		break;
	default:
		client_error(e, in[1], &p);
		break;
	}
done:
	if (p.overflow) {
		memset(&p, 0, sizeof(p));
		client_error(e, in[1], &p);
	}
	e->out_len = p.len;
	return SS_SW_OK;
}

/* ------------------------------------------------------------------------
 * AUTHENTICATE
 * ---------------------------------------------------------------------- */

/* The client state of the channel's DF_EAP (a new one after a change of
 * the DF); NULL with the status word in *sw */
static struct ss_uicc_eap *client(struct ss_apdu *apdu, uint16_t *sw)
{
	struct ss_lchan *lchan = apdu->lchan;
	struct ss_uicc_eap *e = lchan->eap;
	uint8_t aid[16], type;
	size_t aid_len;
	uint16_t df;
	int app, rc;

	if (!current(lchan, aid, &aid_len, &df, &type)) {
		*sw = SS_SW_ERR_CONDITIONS;
		return NULL;
	}
	rc = ss_uicc_auth_app(lchan, &app);
	if (rc) {
		*sw = (uint16_t)rc;
		return NULL;
	}
	if (type != EAP_TYPE_SIM && type != EAP_TYPE_AKA && type != EAP_TYPE_AKA_PRIME) {
		*sw = SS_SW_ERR_FUNCTION_NOT_SUPPORTED;
		return NULL;
	}
	if (e && (e->df != df || e->aid_len != aid_len || memcmp(e->aid, aid, aid_len)))
		ss_uicc_eap_free(lchan);
	if (!lchan->eap) {
		e = SS_ALLOC(*e);
		if (!e) {
			*sw = SS_SW_ERR_MEMORY;
			return NULL;
		}
		memset(e, 0, sizeof(*e));
		memcpy(e->aid, aid, aid_len);
		e->aid_len = (uint8_t)aid_len;
		e->df = df;
		e->type = type;
		e->app = app;
		lchan->eap = e;
	}
	return lchan->eap;
}

static void out_block(struct ss_apdu *apdu, struct ss_uicc_eap *e, size_t max)
{
	size_t n = e->out_len - e->out_pos;

	if (n > max)
		n = max;
	memcpy(apdu->rsp, e->out + e->out_pos, n);
	apdu->rsp_len = n;
	e->out_last_block = e->out_pos;
	e->out_pos += n;
	apdu->sw = e->out_pos < e->out_len ? SW_MORE_DATA : SS_SW_OK;
}

/* AUTHENTICATE with the EVEN instruction code: P1 '00', P2 '00' or
 * specific reference data; the packet, the answer packet */
int ss_uicc_eap_cmd_authenticate(struct ss_apdu *apdu, bool odd)
{
	struct ss_uicc_eap *e;
	uint16_t sw;

	(void)odd;
	apdu->rsp_len = 0;
	if (apdu->hdr.p1 != 0x00 || (apdu->hdr.p2 & 0x60)) {
		apdu->sw = SS_SW_ERR_P1P2;
		return 0;
	}
	e = client(apdu, &sw);
	if (!e) {
		apdu->sw = sw;
		return 0;
	}
	sw = process(e, apdu->lchan, apdu->cmd, apdu->lc);
	if (sw == SS_SW_OK && e->out_len) {
		if (e->out_len > sizeof(apdu->rsp)) {
			/* longer answers need the ODD instruction code */
			e->out_len = 0;
			sw = SS_SW_ERR_LENGTH;
		} else {
			memcpy(apdu->rsp, e->out, e->out_len);
			apdu->rsp_len = e->out_len;
		}
	}
	apdu->sw = sw;
	return 0;
}

enum ss_command_case ss_uicc_eap_authenticate_odd_case(const struct ss_apdu *apdu)
{
	/* b6: authentication response data */
	return (apdu->hdr.p1 & 0x20) ? SS_COMMAND_CASE_2 : SS_COMMAND_CASE_3;
}

/* AUTHENTICATE with the ODD instruction code (TS 102 221 11.1.16): the
 * data object '53' with the packet in blocks, then the answer '53' in
 * blocks */
int ss_uicc_eap_cmd_authenticate_odd(struct ss_apdu *apdu)
{
	struct ss_uicc_eap *e;
	uint8_t p1 = apdu->hdr.p1 & 0xE0;
	uint16_t sw;
	size_t hdr, need;

	apdu->rsp_len = 0;
	if ((apdu->hdr.p1 & 0x1F) || (apdu->hdr.p2 & 0x60)) {
		apdu->sw = SS_SW_ERR_P1P2;
		return 0;
	}
	e = client(apdu, &sw);
	if (!e) {
		apdu->sw = sw;
		return 0;
	}
	/* a retransmitted first block is a first block again */
	if (p1 == 0x40 && e->in_first_last)
		p1 = 0x80;
	switch (p1) {
	case 0x80:
		/* first block of the authentication data: '53' L */
		e->in_len = 0;
		e->in_complete = false;
		e->out_len = e->out_pos = 0;
		if (apdu->lc < 2 || apdu->cmd[0] != 0x53) {
			apdu->sw = SS_SW_ERR_DATA;
			return 0;
		}
		if (apdu->cmd[1] < 0x80) {
			need = apdu->cmd[1];
			hdr = 2;
		} else if (apdu->cmd[1] == 0x81 && apdu->lc >= 3) {
			need = apdu->cmd[2];
			hdr = 3;
		} else if (apdu->cmd[1] == 0x82 && apdu->lc >= 4) {
			need = (size_t)(apdu->cmd[2] << 8 | apdu->cmd[3]);
			hdr = 4;
		} else {
			apdu->sw = SS_SW_ERR_DATA;
			return 0;
		}
		if (need > sizeof(e->in) || apdu->lc - hdr > need) {
			apdu->sw = need > sizeof(e->in) ? SS_SW_ERR_MEMORY : SS_SW_ERR_DATA;
			return 0;
		}
		e->in_need = need;
		e->in_last_block = 0;
		e->in_first_last = true;
		memcpy(e->in, apdu->cmd + hdr, apdu->lc - hdr);
		e->in_len = apdu->lc - hdr;
		break;
	case 0x00:
	case 0x40:
		/* next block, or the previous one again */
		if (!e->in_need || (e->in_complete && p1 == 0x00)) {
			apdu->sw = SS_SW_ERR_CONDITIONS;
			return 0;
		}
		if (p1 == 0x40)
			e->in_len = e->in_last_block;
		e->in_first_last = false;
		e->in_complete = false;
		if (apdu->lc > e->in_need - e->in_len) {
			apdu->sw = SS_SW_ERR_DATA;
			return 0;
		}
		e->in_last_block = e->in_len;
		memcpy(e->in + e->in_len, apdu->cmd, apdu->lc);
		e->in_len += apdu->lc;
		break;
	case 0xA0:
		/* first block of the response: the command runs */
		if (!e->in_complete) {
			apdu->sw = SS_SW_ERR_CONDITIONS;
			return 0;
		}
		sw = process(e, apdu->lchan, e->in, e->in_len);
		e->in_complete = false;
		e->in_need = 0;
		if (sw != SS_SW_OK) {
			e->out_len = 0;
			apdu->sw = sw;
			return 0;
		}
		{
			/* '53' with the packet */
			size_t n = e->out_len, h = n < 0x80 ? 2 : n < 0x100 ? 3 : 4;

			if (!n) {
				apdu->sw = SS_SW_OK;
				return 0;
			}
			memmove(e->out + h, e->out, n);
			e->out[0] = 0x53;
			if (h == 2) {
				e->out[1] = (uint8_t)n;
			} else if (h == 3) {
				e->out[1] = 0x81;
				e->out[2] = (uint8_t)n;
			} else {
				e->out[1] = 0x82;
				e->out[2] = (uint8_t)(n >> 8);
				e->out[3] = (uint8_t)n;
			}
			e->out_len = n + h;
			e->out_pos = 0;
		}
		out_block(apdu, e, apdu->le ? apdu->le : sizeof(apdu->rsp));
		return 0;
	case 0x20:
	case 0x60:
		/* next block of the response, or the previous one again */
		if (p1 == 0x60 && e->out_len)
			e->out_pos = e->out_last_block;
		if (e->out_pos >= e->out_len) {
			apdu->sw = SS_SW_ERR_CONDITIONS;
			return 0;
		}
		out_block(apdu, e, apdu->le ? apdu->le : sizeof(apdu->rsp));
		return 0;
	default:
		apdu->sw = SS_SW_ERR_P1P2;
		return 0;
	}
	if (e->in_len == e->in_need) {
		e->in_complete = true;
		apdu->sw = SW_DATA_COMPLETE;
	} else {
		apdu->sw = SW_MORE_DATA_EXPECTED;
	}
	return 0;
}
