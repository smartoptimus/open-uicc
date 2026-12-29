/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * APDU secure channels between the UICC and a terminal (ETSI TS 102 484
 * 5, 7, 9.1, 10, 11; TS 102 221 8.9, 11.1.20, 11.1.21).
 *
 * MANAGE SECURE CHANNEL: the command data in blocks (P2 '80' first, '00'
 * next, '40' the last one again; '63F1' while more is expected, '62F3'
 * when a response waits, else '9000'), the response in blocks (P2 'A0',
 * '20', '60'; '62F1' while more is there):
 *
 * - Retrieve UICC Endpoints ('00'): '73' { '81' ICCID, '82' the platform
 *   endpoint, '82' an application endpoint for each application of EF.DIR }
 *   (TS 102 221 11.1.20.2);
 * - Establish SA - Master SA ('01'): the key agreement mechanisms '87' and
 *   the Ks_Local_Ref '83' Terminal_ID, '84' Terminal_appli_ID, '85' UICC_ID
 *   (the ICCID), '86' UICC_appli_ID: "platform" for the Platform to
 *   Platform channel (on the basic channel), else the AID of the application
 *   selected on the logical channel. The strong pre-shared key of the
 *   Ks_Local_Ref: of the GBA-based Local Key Establishment (a024,
 *   uicc_lke.c) or pre-agreed (a027); the master secret MS =
 *   HMAC-SHA-256(PSK, MSA_ID) (TS 102 484 7.2). '6400' without a key or
 *   when the counter of Master SAs of the key reached its limit (the key
 *   goes then); weak keys and certificates (a TLS handshake) are not
 *   supported. The response: '73' { '87' the mechanism with b8 "pre-shared
 *   key exists", '88' MSA_ID };
 * - Establish SA - Connection SA ('02'): '89' TSCA TSIM, '88' MSA_ID, '8A'
 *   Tnonce; the card takes AES-128 CBC, else 3DES with 3 keys, else with 2
 *   keys, and AES CMAC, else the retail MAC, else CRC32; KMaterial =
 *   Kexp(MS, Unonce || Tnonce) (clause 11), K_MAC its first 16 bytes; the
 *   response '73' { '89' UCA UIM, '8B' CSA_ID, '8C' Unonce, '8F' CSAMAC }
 *   (7.3);
 * - Start Secure Channel ('03'): '89', '8B', '8D' SSCMAC ('9862' when
 *   wrong), '8E' the container size; the ciphering and integrity keys
 *   from the rest of KMaterial; the response '53' the session number;
 * - Terminate secure channel SA ('04'): '88' MSA_ID || MAC or '8B' CSA_ID
 *   || MAC (7.5; '9862' for a wrong MAC, an SA that is not there is ended
 *   already).
 *
 * TRANSACT DATA (TS 102 221 11.1.21, TS 102 484 10): P1 the session, b3
 * command data, b2 abort, b1 the last response again; P2 the blocks still
 * to come. The data '80' L the container (of the size of Start Secure
 * Channel), the encrypted blob '81' L across the containers, '00' after it.
 * Deciphered: nonce (8), counter (8), '82' L C-APDU, padding, checksum (8)
 * of the agreed integrity mechanism over what comes before ('9862' when
 * wrong or the counter is not the last one + 1). The C-APDU runs as one of
 * the terminal; the R-APDU goes back in '83' the same way with the counter
 * + 1. '92 XX': b4 a proactive command waits, b3 b2 the session, b1 more
 * blocks to fetch. The Counter Limit of the key bounds the Connection SAs
 * of a Master SA and the transactions of a Connection SA ('9863').
 *
 * With CRC32 the checksum is the CRC in its first four bytes and '00' in
 * the other four (TS 102 484 asks for an 8-byte checksum).
 *
 * Master SAs live in the internal EF a028 (96-byte records): state ('01'
 * platform, '02' application, 'FF' free), key source ('01' GBA, '02'
 * pre-agreed), key record, MSA_ID (16), MS (32), Connection SAs made (4),
 * their limit (4), the transactions of each (8), the first 8 bytes of
 * SHA-256 of the key, UICC_appli_ID length and value (16), 'FF' (4). The
 * pre-agreed keys in a027 (84-byte records): state ('01' strong, '02' weak,
 * 'FF' free), Counter Limit (16), PSK (32), SHA-256 of the Ks_Local_Ref
 * (32), Master SAs made (2), 'FF'. Connection SAs are RAM.
 */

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
#include "crypto/ss_des.h"
#include "crypto/ss_hash.h"
#include "crypto/ss_sha256.h"
#include "apdu.h"
#include "context.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "proactive.h"
#include "sw.h"
#include "uicc_ins.h"
#include "uicc_lchan.h"
#include "uicc_sc.h"
#include "utils.h"

#define SW_MORE_DATA_EXPECTED 0x63F1
#define SW_DATA_COMPLETE 0x62F3
#define SW_MORE_DATA 0x62F1
#define SW_NO_INFO 0x6400
#define SW_WRONG_MAC 0x9862
#define SW_EXPIRED 0x9863

#define P1_ENDPOINTS 0x00
#define P1_MASTER_SA 0x01
#define P1_CONNECTION_SA 0x02
#define P1_START 0x03
#define P1_TERMINATE 0x04

#define TAG_BER 0x73
#define TAG_DATA 0x53

#define ICCID_FID 0x2FE2
#define ICCID_LEN 10
#define DIR_FID 0x2F00
#define MSA_FID 0xA028
#define MSA_REC_LEN 96
#define PSK_FID 0xA027
#define PSK_REC_LEN 84
#define LKE_FID 0xA024
#define LKE_REC_LEN 120

/* key agreement mechanisms */
#define KAM_GBA 0x01
#define KAM_STRONG 0x02
#define KAM_PSK_EXISTS 0x80
/* ciphering algorithms and integrity mechanisms */
#define CA_3DES2 0x01
#define CA_3DES3 0x02
#define CA_AES 0x04
#define IM_CRC32 0x01
#define IM_DES_MAC 0x02
#define IM_CMAC 0x04

#define N_CSA 4
#define MSC_MAX 300
/* the largest container: '80' '81' L with 252 bytes in 255 */
#define CONTAINER_MAX 252
#define CONTAINER_MIN 16
#define BLOB_MAX 400

static const uint8_t platform[] = { 'p', 'l', 'a', 't', 'f', 'o', 'r', 'm' };

struct csa {
	bool used, started;
	uint8_t channel;
	uint8_t msa_rec;
	uint8_t msa_id[16];
	uint8_t id[16];
	uint8_t unonce[16], csamac[16];
	uint8_t uca, uim;
	uint8_t kmac[16], kic[24], kid[16];
	size_t kic_len;
	uint8_t session;
	uint8_t container;
	uint64_t counter, transactions, limit;
	/* the encrypted blob coming in, the one going out */
	uint8_t in[BLOB_MAX];
	size_t in_len, in_need;
	uint8_t out[BLOB_MAX];
	size_t out_len, out_pos, out_last;
};

struct ss_uicc_sc {
	struct csa csa[N_CSA];
	/* MANAGE SECURE CHANNEL in blocks */
	uint8_t p1, channel;
	uint8_t in[MSC_MAX];
	size_t in_len, in_need, in_last;
	bool in_complete;
	uint8_t out[MSC_MAX];
	size_t out_len, out_pos, out_last;
};

/* ------------------------------------------------------------- helpers */

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static uint32_t get32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static uint64_t get64(const uint8_t *p)
{
	return (uint64_t)get32(p) << 32 | get32(p + 4);
}

static void put64(uint8_t *p, uint64_t v)
{
	put32(p, (uint32_t)(v >> 32));
	put32(p + 4, (uint32_t)v);
}

/* BER length at d: its value to *len, the bytes it takes, 0 for a wrong one */
static size_t ber_len(const uint8_t *d, size_t n, size_t *len)
{
	if (n >= 1 && d[0] < 0x80) {
		*len = d[0];
		return 1;
	}
	if (n >= 2 && d[0] == 0x81 && d[1] >= 0x80) {
		*len = d[1];
		return 2;
	}
	if (n >= 3 && d[0] == 0x82 && (d[1] || d[2] >= 0x80)) {
		*len = (size_t)d[1] << 8 | d[2];
		return 3;
	}
	return 0;
}

static size_t put_ber_len(uint8_t *p, size_t len)
{
	if (len < 0x80) {
		p[0] = (uint8_t)len;
		return 1;
	}
	if (len < 0x100) {
		p[0] = 0x81;
		p[1] = (uint8_t)len;
		return 2;
	}
	p[0] = 0x82;
	p[1] = (uint8_t)(len >> 8);
	p[2] = (uint8_t)len;
	return 3;
}

static size_t put_tlv(uint8_t *p, uint8_t tag, const uint8_t *v, size_t len)
{
	size_t n = 1;

	p[0] = tag;
	n += put_ber_len(p + 1, len);
	memcpy(p + n, v, len);
	return n + len;
}

/* The value of the TLV with tag (one byte) at index nth among those of
 * d; NULL if none or the coding is wrong */
static const uint8_t *find(const uint8_t *d, size_t n, uint8_t tag, unsigned int nth, size_t *len)
{
	size_t pos = 0, l, h;

	while (pos + 2 <= n) {
		h = ber_len(d + pos + 1, n - pos - 1, &l);
		if (!h || pos + 1 + h + l > n)
			return NULL;
		if (d[pos] == tag && !nth--) {
			*len = l;
			return d + pos + 1 + h;
		}
		pos += 1 + h + l;
	}
	return NULL;
}

static void hmac(uint8_t out[32], const uint8_t *key, size_t key_len, const uint8_t *const *v, const size_t *l,
		 unsigned int n)
{
	struct ss_hmac h;
	unsigned int i;

	ss_hmac_init(&h, SS_HASH_SHA256, key, key_len);
	for (i = 0; i < n; i++)
		ss_hmac_update(&h, v[i], l[i]);
	ss_hmac_final(&h, out);
}

/* Kexp (TS 102 484 11): T1 = HMAC(K, str || 01), Ti = HMAC(K, Ti-1 || str ||
 * i) */
static void kexp(const uint8_t *k, size_t k_len, const uint8_t *str, size_t str_len, uint8_t *out, size_t out_len)
{
	uint8_t t[32], i = 1;
	size_t n;

	while (out_len) {
		const uint8_t *v[3] = { t, str, &i };
		size_t l[3] = { i > 1 ? sizeof(t) : 0, str_len, 1 };

		hmac(t, k, k_len, v, l, 3);
		n = out_len < sizeof(t) ? out_len : sizeof(t);
		memcpy(out, t, n);
		out += n;
		out_len -= n;
		i++;
	}
	ss_memzero(t, sizeof(t));
}

void ss_uicc_sc_ref_digest(const uint8_t *terminal_id, size_t terminal_id_len, const uint8_t *terminal_appli,
			   size_t terminal_appli_len, const uint8_t *uicc_id, size_t uicc_id_len,
			   const uint8_t *uicc_appli, size_t uicc_appli_len, uint8_t out[32])
{
	struct ss_sha256_ctx c;

	ss_sha256_init(&c);
	ss_sha256_update(&c, terminal_id, terminal_id_len);
	ss_sha256_update(&c, terminal_appli, terminal_appli_len);
	ss_sha256_update(&c, uicc_id, uicc_id_len);
	ss_sha256_update(&c, uicc_appli, uicc_appli_len);
	ss_sha256_final(&c, out);
}

/* ------------------------------------------------------------- files */

/* An internal EF with records of rec_len bytes: their number, -1 */
static int ef_open(struct ss_list *path, uint16_t fid, size_t rec_len)
{
	struct ss_file *file;

	ss_fs_init(path);
	if (ss_fs_select(path, fid) < 0)
		return -1;
	file = ss_get_file_from_path(path);
	if (!file || !file->fcp_file_descr || file->fcp_file_descr->record_len != rec_len) {
		ss_path_reset(path);
		return -1;
	}
	return file->fcp_file_descr->number_of_records;
}

static int rec_read(uint16_t fid, size_t rec_len, unsigned int no, uint8_t *rec)
{
	struct ss_list path;
	struct ss_buf *b;
	int n = ef_open(&path, fid, rec_len), rc = -1;

	if (n < 0)
		return -1;
	if (no >= 1 && no <= (unsigned int)n) {
		b = ss_fs_read_file_record(&path, no);
		if (b && b->len == rec_len) {
			memcpy(rec, b->data, rec_len);
			rc = 0;
		}
		if (b) {
			ss_memzero(b->data, b->len);
			ss_buf_free(b);
		}
	}
	ss_path_reset(&path);
	return rc;
}

static int rec_write(uint16_t fid, size_t rec_len, unsigned int no, const uint8_t *rec)
{
	struct ss_list path;
	int n = ef_open(&path, fid, rec_len), rc = -1;

	if (n < 0)
		return -1;
	if (no >= 1 && no <= (unsigned int)n)
		rc = ss_fs_write_file_record(&path, no, rec, rec_len) < 0 ? -1 : 0;
	ss_path_reset(&path);
	return rc;
}

static int rec_count(uint16_t fid, size_t rec_len)
{
	struct ss_list path;
	int n = ef_open(&path, fid, rec_len);

	if (n >= 0)
		ss_path_reset(&path);
	return n;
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

/* The AID of the application selected on the channel; its length, 0 */
static size_t channel_aid(const struct ss_lchan *lchan, uint8_t aid[16])
{
	struct ss_file *adf = ss_get_file_from_path(&lchan->adf_path);
	struct ss_buf name;

	if (!adf || ss_fcp_get_tag_min_len(adf->fci, TS_102_221_IEI_FCP_DF_NAME, 1, &name) < 0 || name.len > 16)
		return 0;
	memcpy(aid, name.data, name.len);
	return name.len;
}

/* ------------------------------------------------------- pre-shared keys */

struct psk {
	uint8_t source, rec;
	uint8_t key[32];
	uint8_t limit[16];
	uint16_t made;
};

/* The strong pre-shared key of the Ks_Local_Ref: a GBA one (when the
 * terminal offers GBA) or a pre-agreed one */
static bool psk_find(uint8_t kam, const uint8_t digest[32], struct psk *k)
{
	uint8_t rec[LKE_REC_LEN];
	int n, i;

	if (kam & KAM_GBA) {
		n = rec_count(LKE_FID, LKE_REC_LEN);
		for (i = 1; i <= n; i++) {
			if (rec_read(LKE_FID, LKE_REC_LEN, (unsigned int)i, rec) < 0 || rec[0] == 0xFF ||
			    memcmp(rec + 85, digest, 32))
				continue;
			k->source = SS_UICC_SC_KEY_GBA;
			k->rec = (uint8_t)i;
			memcpy(k->key, rec + 37, 32);
			memcpy(k->limit, rec + 69, 16);
			k->made = (uint16_t)(rec[117] << 8 | rec[118]);
			if (k->made == 0xFFFF)
				k->made = 0;
			ss_memzero(rec, sizeof(rec));
			return true;
		}
	}
	if (kam & KAM_STRONG) {
		n = rec_count(PSK_FID, PSK_REC_LEN);
		for (i = 1; i <= n; i++) {
			if (rec_read(PSK_FID, PSK_REC_LEN, (unsigned int)i, rec) < 0 || rec[0] != 0x01 ||
			    memcmp(rec + 49, digest, 32))
				continue;
			k->source = SS_UICC_SC_KEY_PROPRIETARY;
			k->rec = (uint8_t)i;
			memcpy(k->key, rec + 17, 32);
			memcpy(k->limit, rec + 1, 16);
			k->made = (uint16_t)(rec[81] << 8 | rec[82]);
			if (k->made == 0xFFFF)
				k->made = 0;
			ss_memzero(rec, sizeof(rec));
			return true;
		}
	}
	ss_memzero(rec, sizeof(rec));
	return false;
}

/* The key of a source and record, for a Master SA; false when it is gone */
static bool psk_get(uint8_t source, unsigned int no, uint8_t key[32])
{
	uint8_t rec[LKE_REC_LEN];
	bool ok = false;

	if (source == SS_UICC_SC_KEY_GBA && rec_read(LKE_FID, LKE_REC_LEN, no, rec) == 0 && rec[0] != 0xFF) {
		memcpy(key, rec + 37, 32);
		ok = true;
	} else if (source == SS_UICC_SC_KEY_PROPRIETARY && rec_read(PSK_FID, PSK_REC_LEN, no, rec) == 0 &&
		   rec[0] == 0x01) {
		memcpy(key, rec + 17, 32);
		ok = true;
	}
	ss_memzero(rec, sizeof(rec));
	return ok;
}

/* The number of Master SAs made with the key; or the key deleted */
static void psk_update(const struct psk *k, bool del)
{
	uint8_t rec[LKE_REC_LEN];
	uint16_t fid = k->source == SS_UICC_SC_KEY_GBA ? LKE_FID : PSK_FID;
	size_t len = k->source == SS_UICC_SC_KEY_GBA ? LKE_REC_LEN : PSK_REC_LEN;
	size_t at = k->source == SS_UICC_SC_KEY_GBA ? 117 : 81;

	if (rec_read(fid, len, k->rec, rec) < 0)
		return;
	if (del) {
		memset(rec, 0xFF, len);
	} else {
		rec[at] = (uint8_t)(k->made >> 8);
		rec[at + 1] = (uint8_t)k->made;
	}
	rec_write(fid, len, k->rec, rec);
	ss_memzero(rec, sizeof(rec));
}

static void key_print(const uint8_t key[32], uint8_t out[8])
{
	uint8_t h[32];

	ss_sha256(h, key, 32);
	memcpy(out, h, 8);
}

/* ------------------------------------------------------------ Master SAs */

struct msa {
	uint8_t rec[MSA_REC_LEN];
	unsigned int no;
};

#define MSA_STATE 0
#define MSA_SOURCE 1
#define MSA_KEY_REC 2
#define MSA_ID 3
#define MSA_MS 19
#define MSA_CSA_MADE 51
#define MSA_CSA_LIMIT 55
#define MSA_TX_LIMIT 59
#define MSA_KEY_PRINT 67
#define MSA_APPLI_LEN 75
#define MSA_APPLI 76

/* The Master SA of an MSA_ID; false when there is none, or when its key is
 * gone or another one now (the Master SA goes then) */
static bool msa_find(const uint8_t id[16], struct msa *m)
{
	uint8_t key[32], print[8];
	int n = rec_count(MSA_FID, MSA_REC_LEN), i;

	for (i = 1; i <= n; i++) {
		if (rec_read(MSA_FID, MSA_REC_LEN, (unsigned int)i, m->rec) < 0 || m->rec[MSA_STATE] == 0xFF ||
		    memcmp(m->rec + MSA_ID, id, 16))
			continue;
		m->no = (unsigned int)i;
		if (!psk_get(m->rec[MSA_SOURCE], m->rec[MSA_KEY_REC], key)) {
			memset(m->rec, 0xFF, sizeof(m->rec));
			rec_write(MSA_FID, MSA_REC_LEN, m->no, m->rec);
			return false;
		}
		key_print(key, print);
		ss_memzero(key, sizeof(key));
		if (memcmp(print, m->rec + MSA_KEY_PRINT, sizeof(print))) {
			memset(m->rec, 0xFF, sizeof(m->rec));
			rec_write(MSA_FID, MSA_REC_LEN, m->no, m->rec);
			return false;
		}
		return true;
	}
	return false;
}

static struct ss_uicc_sc *state(struct ss_context *ctx)
{
	if (!ctx->sc) {
		ctx->sc = SS_ALLOC(struct ss_uicc_sc);
		if (ctx->sc)
			memset(ctx->sc, 0, sizeof(*ctx->sc));
	}
	return ctx->sc;
}

static void csa_end(struct csa *c)
{
	ss_memzero(c, sizeof(*c));
}

/* The Master SA and its Connection SAs end */
static void msa_end(struct ss_context *ctx, struct msa *m)
{
	unsigned int i;

	for (i = 0; ctx->sc && i < N_CSA; i++)
		if (ctx->sc->csa[i].used && !memcmp(ctx->sc->csa[i].msa_id, m->rec + MSA_ID, 16))
			csa_end(&ctx->sc->csa[i]);
	memset(m->rec, 0xFF, sizeof(m->rec));
	rec_write(MSA_FID, MSA_REC_LEN, m->no, m->rec);
}

/* ------------------------------------------------- MANAGE SECURE CHANNEL */

static void out_tlv73(struct ss_uicc_sc *s, const uint8_t *v, size_t len)
{
	s->out_len = put_tlv(s->out, TAG_BER, v, len);
	s->out_pos = 0;
}

static uint16_t endpoints(struct ss_apdu *apdu, struct ss_uicc_sc *s)
{
	uint8_t v[MSC_MAX], iccid[ICCID_LEN], ep[7 + 16];
	struct ss_list path;
	struct ss_buf *b;
	size_t pos = 0, aid_len;
	const uint8_t *aid;
	int n, i;

	(void)apdu;
	if (read_iccid(iccid) < 0)
		return SS_SW_ERR_MEMORY;
	pos += put_tlv(v + pos, 0x81, iccid, ICCID_LEN);
	/* the platform: APDU interface, APDU secure channel, strong
	 * pre-shared keys of GBA and pre-agreed ones, the container size; no
	 * TCP port, no identifier */
	ep[0] = 0x01;
	ep[1] = 0x01;
	ep[2] = 0x04;
	ep[3] = KAM_GBA | KAM_STRONG;
	ep[4] = CONTAINER_MAX;
	ep[5] = 0xFF;
	ep[6] = 0xFF;
	pos += put_tlv(v + pos, 0x82, ep, 7);
	/* the applications of EF.DIR ('61' { '4F' AID ... }) */
	ep[0] = 0x02;
	ss_fs_init(&path);
	n = 0;
	if (ss_fs_select(&path, DIR_FID) == 0) {
		struct ss_file *dir = ss_get_file_from_path(&path);

		if (dir && dir->fcp_file_descr)
			n = dir->fcp_file_descr->number_of_records;
	}
	for (i = 1; i <= n && pos + 2 + sizeof(ep) <= sizeof(v); i++) {
		b = ss_fs_read_file_record(&path, (unsigned int)i);
		if (b && b->len > 2 && b->data[0] == 0x61) {
			aid = find(b->data + 2, b->len - 2 < b->data[1] ? b->len - 2 : b->data[1], 0x4F, 0, &aid_len);
			if (aid && aid_len <= 16) {
				memcpy(ep + 7, aid, aid_len);
				pos += put_tlv(v + pos, 0x82, ep, 7 + aid_len);
			}
		}
		ss_buf_free(b);
	}
	ss_path_reset(&path);
	out_tlv73(s, v, pos);
	return SS_SW_OK;
}

static uint16_t master_sa(struct ss_apdu *apdu, struct ss_uicc_sc *s, const uint8_t *d, size_t n)
{
	const uint8_t *kam, *tid, *tappli, *uid, *uappli;
	size_t kam_len, tid_len, tappli_len, uid_len, uappli_len, aid_len, pos = 0;
	uint8_t iccid[ICCID_LEN], aid[16], digest[32], rec[MSA_REC_LEN], v[2 + 1 + 2 + 16], kam_used;
	struct psk k;
	bool is_platform;
	int count, i, free_no = 0;
	uint16_t sw = SS_SW_OK;

	kam = find(d, n, 0x87, 0, &kam_len);
	tid = find(d, n, 0x83, 0, &tid_len);
	tappli = find(d, n, 0x84, 0, &tappli_len);
	uid = find(d, n, 0x85, 0, &uid_len);
	uappli = find(d, n, 0x86, 0, &uappli_len);
	if (!kam || !kam_len || !tid || !tappli || !uid || !uappli || uappli_len > 16)
		return SS_SW_ERR_DATA;
	/* the UICC_ID is the ICCID; the platform on the basic channel, an
	 * application on its own logical channel (TS 102 221 8.9) */
	if (read_iccid(iccid) < 0 || uid_len != ICCID_LEN || memcmp(uid, iccid, ICCID_LEN))
		return SW_NO_INFO;
	is_platform = uappli_len == sizeof(platform) && !memcmp(uappli, platform, sizeof(platform));
	if (is_platform && apdu->lchan->nr != 0)
		return SW_NO_INFO;
	if (!is_platform) {
		aid_len = channel_aid(apdu->lchan, aid);
		if (apdu->lchan->nr == 0 || aid_len != uappli_len || memcmp(aid, uappli, aid_len))
			return SW_NO_INFO;
	}
	ss_uicc_sc_ref_digest(tid, tid_len, tappli, tappli_len, uid, uid_len, uappli, uappli_len, digest);
	memset(&k, 0, sizeof(k));
	if (!psk_find(kam[0], digest, &k)) {
		SS_LOGP(SAUTH, LERROR, "secure channel: no pre-shared key\n");
		return SW_NO_INFO;
	}
	/* the Master SAs of the key (Counter Limit bytes 3 and 4) */
	if (k.made >= (uint16_t)(k.limit[2] << 8 | k.limit[3])) {
		struct msa m;

		SS_LOGP(SAUTH, LERROR, "secure channel: the key made its Master SAs, it goes\n");
		count = rec_count(MSA_FID, MSA_REC_LEN);
		for (i = 1; i <= count; i++) {
			if (rec_read(MSA_FID, MSA_REC_LEN, (unsigned int)i, m.rec) == 0 && m.rec[MSA_STATE] != 0xFF &&
			    m.rec[MSA_SOURCE] == k.source && m.rec[MSA_KEY_REC] == k.rec) {
				m.no = (unsigned int)i;
				msa_end(apdu->ctx, &m);
			}
		}
		psk_update(&k, true);
		ss_memzero(&k, sizeof(k));
		return SW_NO_INFO;
	}
	count = rec_count(MSA_FID, MSA_REC_LEN);
	for (i = 1; i <= count && !free_no; i++)
		if (rec_read(MSA_FID, MSA_REC_LEN, (unsigned int)i, rec) == 0 && rec[MSA_STATE] == 0xFF)
			free_no = i;
	if (!free_no) {
		ss_memzero(&k, sizeof(k));
		return SS_SW_ERR_NO_SPACE;
	}
	k.made++;
	psk_update(&k, false);

	memset(rec, 0xFF, sizeof(rec));
	rec[MSA_STATE] = is_platform ? 0x01 : 0x02;
	rec[MSA_SOURCE] = k.source;
	rec[MSA_KEY_REC] = k.rec;
	if (ss_utils_random(rec + MSA_ID, 16) < 0) {
		sw = SS_SW_ERR_UNKNOWN;
		goto out;
	}
	{
		const uint8_t *hv[1] = { rec + MSA_ID };
		size_t hl[1] = { 16 };

		hmac(rec + MSA_MS, k.key, sizeof(k.key), hv, hl, 1);
	}
	put32(rec + MSA_CSA_MADE, 0);
	memcpy(rec + MSA_CSA_LIMIT, k.limit + 4, 4);
	memcpy(rec + MSA_TX_LIMIT, k.limit + 8, 8);
	key_print(k.key, rec + MSA_KEY_PRINT);
	rec[MSA_APPLI_LEN] = (uint8_t)uappli_len;
	memcpy(rec + MSA_APPLI, uappli, uappli_len);
	if (rec_write(MSA_FID, MSA_REC_LEN, (unsigned int)free_no, rec) < 0) {
		sw = SS_SW_ERR_MEMORY;
		goto out;
	}
	kam_used = (uint8_t)((k.source == SS_UICC_SC_KEY_GBA ? KAM_GBA : KAM_STRONG) | KAM_PSK_EXISTS);
	pos += put_tlv(v + pos, 0x87, &kam_used, 1);
	pos += put_tlv(v + pos, 0x88, rec + MSA_ID, 16);
	out_tlv73(s, v, pos);
out:
	ss_memzero(&k, sizeof(k));
	ss_memzero(rec, sizeof(rec));
	return sw;
}

/* The Master SA may serve this channel: the platform on the basic channel,
 * an application on another one where it is selected */
static bool msa_channel_ok(const struct msa *m, const struct ss_lchan *lchan)
{
	uint8_t aid[16];
	size_t aid_len;

	if (m->rec[MSA_STATE] == 0x01)
		return lchan->nr == 0;
	aid_len = channel_aid(lchan, aid);
	return lchan->nr != 0 && aid_len == m->rec[MSA_APPLI_LEN] && !memcmp(aid, m->rec + MSA_APPLI, aid_len);
}

static size_t kic_len(uint8_t uca)
{
	return uca == CA_3DES3 ? 24 : 16;
}

static uint16_t connection_sa(struct ss_apdu *apdu, struct ss_uicc_sc *s, const uint8_t *d, size_t n)
{
	const uint8_t *alg, *id, *tnonce;
	size_t alg_len, id_len, tnonce_len, pos = 0;
	uint8_t km[58], str[32], v[64], a[2];
	struct msa m;
	struct csa *c = NULL;
	uint32_t made;
	unsigned int i;

	alg = find(d, n, 0x89, 0, &alg_len);
	id = find(d, n, 0x88, 0, &id_len);
	tnonce = find(d, n, 0x8A, 0, &tnonce_len);
	if (!alg || alg_len != 2 || !id || id_len != 16 || !tnonce || tnonce_len != 16)
		return SS_SW_ERR_DATA;
	if (!msa_find(id, &m))
		return SS_SW_ERR_REF_NOT_FOUND;
	if (!msa_channel_ok(&m, apdu->lchan))
		return SS_SW_ERR_CONDITIONS;
	/* the Connection SAs of the Master SA (Counter Limit bytes 5 to 8) */
	made = get32(m.rec + MSA_CSA_MADE);
	if (made >= get32(m.rec + MSA_CSA_LIMIT)) {
		SS_LOGP(SAUTH, LERROR, "secure channel: the Master SA made its Connection SAs, it ends\n");
		msa_end(apdu->ctx, &m);
		return SW_EXPIRED;
	}
	a[0] = alg[0] & CA_AES ? CA_AES : alg[0] & CA_3DES3 ? CA_3DES3 : alg[0] & CA_3DES2 ? CA_3DES2 : 0;
	a[1] = alg[1] & IM_CMAC ? IM_CMAC : alg[1] & IM_DES_MAC ? IM_DES_MAC : alg[1] & IM_CRC32 ? IM_CRC32 : 0;
	if (!a[0] || !a[1])
		return SW_NO_INFO;
	for (i = 0; i < N_CSA && !c; i++)
		if (!s->csa[i].used)
			c = &s->csa[i];
	if (!c)
		return SS_SW_ERR_NO_SPACE;
	put32(m.rec + MSA_CSA_MADE, made + 1);
	if (rec_write(MSA_FID, MSA_REC_LEN, m.no, m.rec) < 0)
		return SS_SW_ERR_MEMORY;

	memset(c, 0, sizeof(*c));
	if (ss_utils_random(c->id, 16) < 0 || ss_utils_random(c->unonce, 16) < 0) {
		csa_end(c);
		return SS_SW_ERR_UNKNOWN;
	}
	c->used = true;
	c->channel = apdu->lchan->nr;
	c->msa_rec = (uint8_t)m.no;
	memcpy(c->msa_id, id, 16);
	c->uca = a[0];
	c->uim = a[1];
	c->limit = get64(m.rec + MSA_TX_LIMIT);
	/* KMaterial = Kexp(MS, Unonce || Tnonce): K_MAC, then KIC and KID */
	memcpy(str, c->unonce, 16);
	memcpy(str + 16, tnonce, 16);
	kexp(m.rec + MSA_MS, 32, str, sizeof(str), km, sizeof(km));
	memcpy(c->kmac, km, 16);
	c->kic_len = kic_len(c->uca);
	memcpy(c->kic, km + 16, c->kic_len);
	if (c->uim != IM_CRC32)
		memcpy(c->kid, km + 16 + c->kic_len, 16);
	ss_memzero(km, sizeof(km));
	ss_memzero(m.rec, sizeof(m.rec));
	{
		/* CSAMAC = HMAC(K_MAC, MSA_ID || Tnonce || TSCA || TSIM ||
		 * CSA_ID || Unonce || UCA || UIM), 16 bytes */
		const uint8_t *hv[8] = { id, tnonce, alg, alg + 1, c->id, c->unonce, a, a + 1 };
		size_t hl[8] = { 16, 16, 1, 1, 16, 16, 1, 1 };
		uint8_t mac[32];

		hmac(mac, c->kmac, sizeof(c->kmac), hv, hl, 8);
		memcpy(c->csamac, mac, 16);
	}
	pos += put_tlv(v + pos, 0x89, a, 2);
	pos += put_tlv(v + pos, 0x8B, c->id, 16);
	pos += put_tlv(v + pos, 0x8C, c->unonce, 16);
	pos += put_tlv(v + pos, 0x8F, c->csamac, 16);
	out_tlv73(s, v, pos);
	return SS_SW_OK;
}

static struct csa *csa_of(struct ss_uicc_sc *s, const uint8_t id[16])
{
	unsigned int i;

	for (i = 0; s && i < N_CSA; i++)
		if (s->csa[i].used && !memcmp(s->csa[i].id, id, 16))
			return &s->csa[i];
	return NULL;
}

static uint16_t start(struct ss_apdu *apdu, struct ss_uicc_sc *s, const uint8_t *d, size_t n)
{
	const uint8_t *alg, *id, *mac, *size;
	size_t alg_len, id_len, mac_len, size_len;
	uint8_t want[32], session;
	struct csa *c;
	unsigned int i;
	bool taken;

	alg = find(d, n, 0x89, 0, &alg_len);
	id = find(d, n, 0x8B, 0, &id_len);
	mac = find(d, n, 0x8D, 0, &mac_len);
	size = find(d, n, 0x8E, 0, &size_len);
	if (!alg || alg_len != 2 || !id || id_len != 16 || !mac || mac_len != 16 || !size || size_len != 1)
		return SS_SW_ERR_DATA;
	c = csa_of(s, id);
	if (!c || c->started || c->channel != apdu->lchan->nr)
		return SS_SW_ERR_REF_NOT_FOUND;
	{
		/* SSCMAC = HMAC(K_MAC, CSA_ID || Unonce || UCA || UIM ||
		 * CSAMAC), 16 bytes */
		uint8_t a[2] = { c->uca, c->uim };
		const uint8_t *hv[5] = { c->id, c->unonce, a, a + 1, c->csamac };
		size_t hl[5] = { 16, 16, 1, 1, 16 };

		hmac(want, c->kmac, sizeof(c->kmac), hv, hl, 5);
	}
	if (alg[0] != c->uca || alg[1] != c->uim || ss_ct_memcmp(want, mac, 16)) {
		SS_LOGP(SAUTH, LERROR, "secure channel: SSCMAC wrong\n");
		csa_end(c);
		return SW_WRONG_MAC;
	}
	if (size[0] < CONTAINER_MIN || size[0] > CONTAINER_MAX)
		return SS_SW_ERR_DATA;
	/* the lowest free session number */
	for (session = 0; session < N_CSA; session++) {
		taken = false;
		for (i = 0; i < N_CSA; i++)
			if (s->csa[i].used && s->csa[i].started && s->csa[i].session == session)
				taken = true;
		if (!taken)
			break;
	}
	if (session == N_CSA)
		return SS_SW_ERR_NO_SPACE;
	c->started = true;
	c->session = session;
	c->container = size[0];
	c->counter = 0;
	session = (uint8_t)(session << 6);
	s->out_len = put_tlv(s->out, TAG_DATA, &session, 1);
	s->out_pos = 0;
	return SS_SW_OK;
}

static uint16_t terminate(struct ss_apdu *apdu, struct ss_uicc_sc *s, const uint8_t *d, size_t n)
{
	const uint8_t *v;
	size_t len;
	uint8_t want[32];
	unsigned int i;
	struct msa m;
	struct csa *c;

	v = find(d, n, 0x88, 0, &len);
	if (v) {
		if (len != 32)
			return SS_SW_ERR_DATA;
		if (!msa_find(v, &m))
			return SS_SW_OK;
		{
			const uint8_t *hv[1] = { v };
			size_t hl[1] = { 16 };

			hmac(want, m.rec + MSA_MS, 32, hv, hl, 1);
		}
		if (ss_ct_memcmp(want, v + 16, 16))
			return SW_WRONG_MAC;
		msa_end(apdu->ctx, &m);
		return SS_SW_OK;
	}
	if (!find(d, n, 0x8B, 0, &len))
		return SS_SW_ERR_DATA;
	/* the MACs first, then the Connection SAs end */
	for (i = 0; (v = find(d, n, 0x8B, i, &len)); i++) {
		if (len != 32)
			return SS_SW_ERR_DATA;
		c = csa_of(s, v);
		if (!c)
			continue;
		{
			const uint8_t *hv[1] = { v };
			size_t hl[1] = { 16 };

			hmac(want, c->kmac, sizeof(c->kmac), hv, hl, 1);
		}
		if (ss_ct_memcmp(want, v + 16, 16))
			return SW_WRONG_MAC;
	}
	for (i = 0; (v = find(d, n, 0x8B, i, &len)); i++) {
		c = csa_of(s, v);
		if (c)
			csa_end(c);
	}
	return SS_SW_OK;
}

static void out_block(struct ss_apdu *apdu, struct ss_uicc_sc *s)
{
	size_t max = apdu->le ? apdu->le : 256, k = s->out_len - s->out_pos;

	if (k > max)
		k = max;
	memcpy(apdu->rsp, s->out + s->out_pos, k);
	apdu->rsp_len = k;
	s->out_last = s->out_pos;
	s->out_pos += k;
	apdu->sw = s->out_pos < s->out_len ? SW_MORE_DATA : SS_SW_OK;
}

/* The command data complete: the sub procedure runs */
static uint16_t run(struct ss_apdu *apdu, struct ss_uicc_sc *s)
{
	size_t need, h;
	const uint8_t *d;
	uint16_t sw;

	s->out_len = s->out_pos = 0;
	h = s->in_len >= 2 && s->in[0] == TAG_BER ? ber_len(s->in + 1, s->in_len - 1, &need) : 0;
	if (!h || 1 + h + need != s->in_len)
		return SS_SW_ERR_DATA;
	d = s->in + 1 + h;
	switch (s->p1) {
	case P1_MASTER_SA:
		sw = master_sa(apdu, s, d, need);
		break;
	case P1_CONNECTION_SA:
		sw = connection_sa(apdu, s, d, need);
		break;
	case P1_START:
		sw = start(apdu, s, d, need);
		break;
	default:
		sw = terminate(apdu, s, d, need);
		break;
	}
	ss_memzero(s->in, sizeof(s->in));
	s->in_len = s->in_need = 0;
	if (sw != SS_SW_OK)
		return sw;
	return s->out_len ? SW_DATA_COMPLETE : SS_SW_OK;
}

int ss_uicc_sc_cmd_manage(struct ss_apdu *apdu)
{
	struct ss_uicc_sc *s = state(apdu->ctx);
	uint8_t p1 = apdu->hdr.p1 & 0x0F, p2 = apdu->hdr.p2 & 0xE0;
	size_t h, need;

	apdu->rsp_len = 0;
	if (!s)
		return SS_SW_ERR_MEMORY;
	if (p1 > P1_TERMINATE)
		return SS_SW_ERR_P1P2;
	switch (p2) {
	case 0x80:
		/* the first block of the command data: '73' L */
		if (p1 == P1_ENDPOINTS)
			return SS_SW_ERR_P1P2;
		h = apdu->lc >= 2 && apdu->cmd[0] == TAG_BER ? ber_len(apdu->cmd + 1, apdu->lc - 1, &need) : 0;
		if (!h)
			return SS_SW_ERR_DATA;
		need += 1 + h;
		if (need > sizeof(s->in))
			return SS_SW_ERR_MEMORY;
		if (apdu->lc > need)
			return SS_SW_ERR_DATA;
		s->p1 = p1;
		s->channel = apdu->lchan->nr;
		s->in_need = need;
		s->in_last = 0;
		memcpy(s->in, apdu->cmd, apdu->lc);
		s->in_len = apdu->lc;
		s->out_len = s->out_pos = 0;
		break;
	case 0x00:
	case 0x40:
		/* the next block, or the last one again */
		if (!s->in_need || s->p1 != p1 || s->channel != apdu->lchan->nr)
			return SS_SW_ERR_CONDITIONS;
		if (p2 == 0x40)
			s->in_len = s->in_last;
		if (apdu->lc > s->in_need - s->in_len)
			return SS_SW_ERR_DATA;
		s->in_last = s->in_len;
		memcpy(s->in + s->in_len, apdu->cmd, apdu->lc);
		s->in_len += apdu->lc;
		break;
	case 0xA0:
		/* the first block of the response: Retrieve UICC Endpoints
		 * makes it now */
		if (p1 == P1_ENDPOINTS) {
			uint16_t sw = endpoints(apdu, s);

			if (sw != SS_SW_OK)
				return sw;
			s->p1 = p1;
			s->channel = apdu->lchan->nr;
		}
		if (!s->out_len || s->p1 != p1 || s->channel != apdu->lchan->nr)
			return SS_SW_ERR_CONDITIONS;
		s->out_pos = 0;
		out_block(apdu, s);
		return 0;
	case 0x20:
	case 0x60:
		if (!s->out_len || s->p1 != p1 || s->channel != apdu->lchan->nr)
			return SS_SW_ERR_CONDITIONS;
		if (p2 == 0x60)
			s->out_pos = s->out_last;
		if (s->out_pos >= s->out_len)
			return SS_SW_ERR_CONDITIONS;
		out_block(apdu, s);
		return 0;
	default:
		return SS_SW_ERR_P1P2;
	}
	if (s->in_len < s->in_need)
		return SW_MORE_DATA_EXPECTED;
	return run(apdu, s);
}

enum ss_command_case ss_uicc_sc_manage_case(const struct ss_apdu *apdu)
{
	/* b6 of P2: response data */
	return (apdu->hdr.p2 & 0x20) ? SS_COMMAND_CASE_2 : SS_COMMAND_CASE_3;
}

/* --------------------------------------------------------- TRANSACT DATA */

static size_t block_of(uint8_t uca)
{
	return uca == CA_AES ? 16 : 8;
}

/* The retail MAC (ISO/IEC 9797-1 MAC algorithm 3, DES, padding method 1)
 * of data, a multiple of 8 bytes */
static void retail_mac(const uint8_t key[16], const uint8_t *data, size_t len, uint8_t out[8])
{
	struct ss_des_key k1, k2;
	uint8_t h[8] = { 0 }, x[8];
	size_t i, j;

	ss_des_setkey(&k1, key);
	ss_des_setkey(&k2, key + 8);
	for (i = 0; i < len; i += 8) {
		for (j = 0; j < 8; j++)
			x[j] = h[j] ^ data[i + j];
		ss_des_block(&k1, false, x, h);
	}
	ss_des_block(&k2, true, h, x);
	ss_des_block(&k1, false, x, out);
	ss_memzero(&k1, sizeof(k1));
	ss_memzero(&k2, sizeof(k2));
	ss_memzero(h, sizeof(h));
}

static void checksum(const struct csa *c, const uint8_t *data, size_t len, uint8_t out[8])
{
	uint8_t m[16];

	switch (c->uim) {
	case IM_CMAC:
		ss_aes_cmac(m, c->kid, 16, data, len, NULL, 0);
		memcpy(out, m, 8);
		break;
	case IM_DES_MAC:
		retail_mac(c->kid, data, len, out);
		break;
	default:
		memset(out, 0, 8);
		ss_utils_crc32(out, data, len, NULL, 0);
		break;
	}
}

/* CBC with a zero initial chaining value (TS 102 225 5.1.2) */
static int cipher(const struct csa *c, bool decrypt, uint8_t *data, size_t len)
{
	uint8_t iv[16] = { 0 };

	if (c->uca == CA_AES) {
		struct ss_aes_ctx aes;

		if (ss_aes_setkey(&aes, c->kic, 16) < 0)
			return -1;
		if (decrypt)
			ss_aes_cbc_decrypt(&aes, iv, data, len);
		else
			ss_aes_cbc_encrypt(&aes, iv, data, len);
		ss_aes_clear(&aes);
		return 0;
	}
	{
		struct ss_tdes_key k;

		if (ss_tdes_setkey(&k, c->kic, c->kic_len) < 0)
			return -1;
		ss_tdes_cbc(&k, decrypt, iv, data, len);
		ss_tdes_wipe(&k);
	}
	return 0;
}

/* SW2 of '92XX' (TS 102 221 table 11.33) */
static uint16_t sw92(struct ss_context *ctx, const struct csa *c, bool more)
{
	uint8_t sw2 = (uint8_t)(c->session << 1);

	if (more)
		sw2 |= 0x01;
	if (ctx->proactive.enabled && ctx->proactive.data_len)
		sw2 |= 0x08;
	return (uint16_t)(0x9200 | sw2);
}

/* The response blob: '83' R-APDU with nonce, counter, padding, checksum,
 * enciphered, in '81' */
static int seal(struct csa *c, const uint8_t *rapdu, size_t rlen)
{
	uint8_t plain[BLOB_MAX];
	size_t n = 16, bs = block_of(c->uca), pad, h;

	if (ss_utils_random(plain, 8) < 0)
		return -1;
	c->counter++;
	put64(plain + 8, c->counter);
	plain[n++] = 0x83;
	n += put_ber_len(plain + n, rlen);
	memcpy(plain + n, rapdu, rlen);
	n += rlen;
	pad = (bs - (n + 8) % bs) % bs;
	if (n + pad + 8 + 4 > sizeof(plain) || ss_utils_random(plain + n, pad) < 0)
		return -1;
	n += pad;
	checksum(c, plain, n, plain + n);
	n += 8;
	if (cipher(c, false, plain, n) < 0)
		return -1;
	c->out[0] = 0x81;
	h = 1 + put_ber_len(c->out + 1, n);
	memcpy(c->out + h, plain, n);
	c->out_len = h + n;
	c->out_pos = c->out_last = 0;
	ss_memzero(plain, sizeof(plain));
	return 0;
}

/* The blob complete: open it, run the C-APDU, seal the R-APDU */
static uint16_t transaction(struct ss_apdu *apdu, struct csa *c)
{
	uint8_t plain[BLOB_MAX], sum[8], rapdu[258];
	const uint8_t *capdu;
	size_t h, len, alen, rlen;
	uint16_t sw = SS_SW_OK;

	h = c->in_len >= 2 && c->in[0] == 0x81 ? ber_len(c->in + 1, c->in_len - 1, &len) : 0;
	if (!h || len < 16 + 2 + 8 || len % block_of(c->uca) || 1 + h + len > c->in_len)
		return SS_SW_ERR_DATA;
	memcpy(plain, c->in + 1 + h, len);
	if (cipher(c, true, plain, len) < 0)
		return SS_SW_ERR_UNKNOWN;
	checksum(c, plain, len - 8, sum);
	if (ss_ct_memcmp(sum, plain + len - 8, 8) || get64(plain + 8) != c->counter + 1) {
		SS_LOGP(SAUTH, LERROR, "secure channel: checksum or counter wrong\n");
		sw = SW_WRONG_MAC;
		goto out;
	}
	c->counter++;
	/* the transactions of the Connection SA (Counter Limit bytes 9 to
	 * 16) */
	if (c->transactions >= c->limit) {
		SS_LOGP(SAUTH, LERROR, "secure channel: the Connection SA made its transactions, it ends\n");
		csa_end(c);
		sw = SW_EXPIRED;
		goto out;
	}
	c->transactions++;
	h = plain[16] == 0x82 ? ber_len(plain + 17, len - 8 - 17, &alen) : 0;
	if (!h || 17 + h + alen > len - 8 || alen < 4) {
		sw = SS_SW_ERR_DATA;
		goto out;
	}
	capdu = plain + 17 + h;
	/* an application channel: its own logical channel only */
	if (c->channel && ss_apdu_cla_channel(capdu[0]) != c->channel) {
		rapdu[0] = 0x68;
		rapdu[1] = 0x81;
		rlen = 2;
	} else {
		rlen = ss_uicc_sc_inner(apdu->ctx, capdu, alen, rapdu, sizeof(rapdu));
	}
	if (rlen < 2 || seal(c, rapdu, rlen) < 0)
		sw = SS_SW_ERR_UNKNOWN;
out:
	ss_memzero(plain, sizeof(plain));
	ss_memzero(rapdu, sizeof(rapdu));
	c->in_len = c->in_need = 0;
	return sw;
}

/* The next container of the response: '80' L data, '00' after the blob */
static void out_container(struct ss_apdu *apdu, struct csa *c)
{
	size_t k = c->out_len - c->out_pos, h;

	if (k > c->container)
		k = c->container;
	apdu->rsp[0] = 0x80;
	h = 1 + put_ber_len(apdu->rsp + 1, c->container);
	memcpy(apdu->rsp + h, c->out + c->out_pos, k);
	memset(apdu->rsp + h + k, 0, c->container - k);
	apdu->rsp_len = h + c->container;
	c->out_last = c->out_pos;
	c->out_pos += k;
}

int ss_uicc_sc_cmd_transact(struct ss_apdu *apdu)
{
	struct ss_uicc_sc *s = apdu->ctx->sc;
	uint8_t p1 = apdu->hdr.p1, session = p1 >> 6;
	struct csa *c = NULL;
	size_t h, len, k, blob;
	unsigned int i;
	uint16_t sw;

	apdu->rsp_len = 0;
	for (i = 0; s && i < N_CSA && !c; i++)
		if (s->csa[i].used && s->csa[i].started && s->csa[i].session == session &&
		    s->csa[i].channel == apdu->lchan->nr)
			c = &s->csa[i];
	if (!c)
		return SS_SW_ERR_CONDITIONS;
	if (p1 & 0x02) {
		/* abort: the Connection SA stays */
		c->in_len = c->in_need = 0;
		c->out_len = c->out_pos = 0;
		return SS_SW_OK;
	}
	if (!(p1 & 0x04)) {
		/* a block of the response, or the last one again */
		if (p1 & 0x01)
			c->out_pos = c->out_last;
		if (c->out_pos >= c->out_len)
			return SS_SW_ERR_CONDITIONS;
		out_container(apdu, c);
		return sw92(apdu->ctx, c, c->out_pos < c->out_len);
	}
	/* a block of the command: '80' L the container */
	h = apdu->lc >= 2 && apdu->cmd[0] == 0x80 ? ber_len(apdu->cmd + 1, apdu->lc - 1, &len) : 0;
	if (!h || 1 + h + len != apdu->lc || len != c->container)
		return SS_SW_ERR_DATA;
	if (!c->in_len) {
		/* the first one: '81' L of the blob */
		c->out_len = c->out_pos = 0;
		k = len >= 2 && apdu->cmd[1 + h] == 0x81 ? ber_len(apdu->cmd + 2 + h, len - 1, &blob) : 0;
		if (!k || 1 + k + blob > sizeof(c->in))
			return SS_SW_ERR_DATA;
		c->in_need = 1 + k + blob;
	}
	k = c->in_need - c->in_len;
	if (k > len)
		k = len;
	memcpy(c->in + c->in_len, apdu->cmd + 1 + h, k);
	c->in_len += k;
	if (apdu->hdr.p2)
		return c->in_len < c->in_need ? sw92(apdu->ctx, c, false) : SS_SW_ERR_DATA;
	if (c->in_len < c->in_need) {
		c->in_len = c->in_need = 0;
		return SS_SW_ERR_DATA;
	}
	sw = transaction(apdu, c);
	if (sw != SS_SW_OK)
		return sw;
	return sw92(apdu->ctx, c, true);
}

enum ss_command_case ss_uicc_sc_transact_case(const struct ss_apdu *apdu)
{
	/* b3 of P1: command data; b2: abort */
	if (apdu->hdr.p1 & 0x02)
		return SS_COMMAND_CASE_1;
	return (apdu->hdr.p1 & 0x04) ? SS_COMMAND_CASE_3 : SS_COMMAND_CASE_2;
}

/* ------------------------------------------------------------------ gate */

uint16_t ss_uicc_sc_gate(struct ss_context *ctx, const struct ss_apdu *apdu)
{
	struct ss_uicc_sc *s = ctx->sc;
	uint8_t ch = ss_apdu_cla_channel(apdu->hdr.cla), ins = apdu->hdr.ins;
	bool allowed = (apdu->hdr.cla & 0x80) == 0 &&
		       (ins == TS_102_221_INS_MANAGE_SECURE_CHANNEL || ins == TS_102_221_INS_TRANSACT_DATA ||
			ins == TS_102_221_INS_GET_RESPONSE);
	unsigned int i;

	if (!s || ctx->sc_inner)
		return 0;
	for (i = 0; i < N_CSA; i++) {
		const struct csa *c = &s->csa[i];

		if (!c->used || !c->started)
			continue;
		/* the platform: the basic channel only, and there only these
		 * commands */
		if (c->channel == 0 && (ch != 0 || apdu->hdr.cla == 0xA0 || !allowed))
			return SS_SW_ERR_SECURE_CHANNEL;
		if (c->channel && ch == c->channel && !allowed)
			return SS_SW_ERR_SECURE_CHANNEL;
	}
	return 0;
}

void ss_uicc_sc_free(struct ss_context *ctx)
{
	if (!ctx->sc)
		return;
	ss_memzero(ctx->sc, sizeof(*ctx->sc));
	SS_FREE(ctx->sc);
	ctx->sc = NULL;
}

void ss_uicc_sc_channel_closed(struct ss_context *ctx, uint8_t channel)
{
	unsigned int i;

	for (i = 0; ctx->sc && i < N_CSA; i++)
		if (ctx->sc->csa[i].used && ctx->sc->csa[i].channel == channel)
			csa_end(&ctx->sc->csa[i]);
}
