/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * OTASP and OTAPA on the CSIM (3GPP2 C.S0065-C 9.4.2, coded as C.S0023-D
 * 4.5 with the CLA, INS, P1 and P2 of C.S0065 table 1), with the
 * processing of the OTASP messages of C.S0016-D 3.3.1:
 *
 * - GENERIC KEY GENERATION REQUEST: MS KEY REQUEST (the Diffie-Hellman
 *   exchanges of A_KEY_P_REV 2, 3, 4, 5, 7 and 8, C.S0016 5), KEY
 *   GENERATION REQUEST (A-key, root key or eHRPD root key for COMMIT) and
 *   SERVICE KEY GENERATION REQUEST (IMS, BCMCS, WLAN root keys, 3.3.10);
 * - VALIDATE: Verify SPC, Change SPC, Validate SPASM (3.3.1.10);
 * - GENERIC CONFIGURATION REQUEST and GENERIC DOWNLOAD REQUEST: the NAM
 *   parameter blocks (3.5.2, 4.5.2) mapped to the EFs as C.S0023 annex F
 *   has them, and the SSPR blocks (3.5.3, 4.5.3) on EF.PRL and EF.EPRL with
 *   the CRC check of 3.5.5.1;
 * - COMMIT: what the session received into the EFs and the secrets
 *   (3.3.1.3, C.S0023 4.5.3);
 * - OTAPA REQUEST: the network-initiated session, RAND_OTAPA and the
 *   AUTH_OTAPA of SPASM (3.3.7);
 * - SECURE MODE and FRESH: SMCK (3.3.8.1) and the parameter data of the
 *   configuration and download blocks encrypted with ESP_AES (3.3.8.2).
 *
 * The session starts when the ME writes the OTA_MODE of EF.NAMLOCK (C.S0065
 * 5.2.21) or with the first OTASP command; SP_LOCK_STATE comes from
 * EF.SPCS. The PUZL, 3GPD, MMS, System Tag and MMSS blocks are in
 * uicc_csim_puzl.c, uicc_csim_3gpd.c, uicc_csim_mms.c and
 * uicc_csim_lists.c (C.S0065 9.4.2.4, 9.4.2.5 have no MMD kind for the
 * CSIM).
 */

#include <string.h>
#include <open-uicc/softsim/crypto.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_bn.h"
#include "crypto/ss_sha1.h"
#include "crypto/ss_sha256.h"
#include "milenage/ss_aka3gpp2.h"
#include "milenage/ss_cave.h"
#include "milenage/ss_esp.h"
#include "apdu.h"
#include "context.h"
#include "fs_utils.h"
#include "sw.h"
#include "uicc_csim.h"
#include "uicc_csim_i.h"
#include "uicc_lchan.h"
#include "utils.h"

/* Result codes (C.S0016 table 3.5.1.2-1) */
#define RC_OK 0x00
#define RC_UNKNOWN 0x01
#define RC_SIZE 0x02
#define RC_PROTOCOL 0x03
#define RC_INVALID 0x04
#define RC_SID_NID 0x05
#define RC_NOT_EXPECTED 0x06
#define RC_BLOCK_ID 0x07
#define RC_PRL_LENGTH 0x08
#define RC_CRC 0x09
#define RC_LOCKED 0x0A
#define RC_SPC 0x0B
#define RC_SPC_DENIED 0x0C
#define RC_SPASM 0x0D
#define RC_BLOCK_MODE 0x0E
#define RC_PRL_BLOCK_ID 0x22
#define RC_PRL_FORMAT 0x23

/* NAM parameter blocks (tables 3.5.2-1, 4.5.2-1) */
#define BLOCK_CDMA_ANALOG 0x00
#define BLOCK_MDN 0x01
#define BLOCK_CDMA 0x02
#define BLOCK_IMSI_T 0x03
#define NAM_BLOCKS 4
#define BLOCK_MAX 253

/* SSPR blocks: configuration (table 3.5.3-1), download (table 4.5.3-1) */
#define SSPR_PRL_DIM 0x00
#define SSPR_PRL 0x01
#define SSPR_EPRL_DIM 0x02
#define PRL_NONE 0x7F

/* Validation blocks (table 4.5.4-1) */
#define VAL_VERIFY_SPC 0x00
#define VAL_CHANGE_SPC 0x01
#define VAL_SPASM 0x02

/* EF.NAMLOCK (C.S0065 5.2.21), EF.OTAPASPC (5.2.20), EF.SPCS (5.2.37) */
#define NL_STATE 0x01
#define NL_LOCK 0x02
#define NL_NETWORK 0x04
#define OTAPA_DISABLED 0x01
#define SPC_CHANGE_DENIED 0x10

/* What waits for COMMIT */
#define T_A_KEY 0x001
#define T_RK 0x002
#define T_EHRPD 0x004
#define T_SSD 0x008
#define T_SPC 0x010
#define T_NAM_LOCK 0x020
#define T_IMS 0x040
#define T_BCMCS 0x080
#define T_WLAN 0x100

/* The 1024-bit prime of C.S0016 5.3.1 */
static const uint8_t prime_1024[128] = {
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
	0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
	0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
	0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
	0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
	0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
	0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
	0x49, 0x28, 0x66, 0x51, 0xEC, 0xE6, 0x53, 0x81, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
};

/* Family keys of S.S0055 2.2.2.1 and of the service keys (C.S0016 3.3.10) */
static const uint8_t fmk_aka[4] = { 0x41, 0x48, 0x41, 0x47 };
static const uint8_t fmk_skgk[4] = { 0x53, 0x4B, 0x47, 0x4B };

struct ss_csim_otasp {
	bool active;
	bool sp_lock;
	/* MS KEY REQUEST, then one KEY GENERATION REQUEST */
	enum { KX_NONE, KX_READY } kx;
	uint8_t a_key_p_rev;
	uint8_t p[SS_BN_MAX_BYTES], g[SS_BN_MAX_BYTES];
	size_t p_len, g_len;
	uint8_t x[48];
	size_t x_len;
	uint8_t ms_result[SS_BN_MAX_BYTES];
	/* waiting for COMMIT */
	unsigned int temp;
	uint8_t a_key[8], rk[16], ehrpd_k[16], ssd[16], spc[3], nam_lock;
	uint8_t ims[16], bcmcs[16], wlan[16];
	uint8_t nam[NAM_BLOCKS][BLOCK_MAX];
	uint8_t nam_len[NAM_BLOCKS];
	/* order of the downloads, 0 for none */
	uint8_t nam_order[NAM_BLOCKS], order;
	/* SSPR download */
	uint8_t prl_block;
	uint8_t *prl;
	size_t prl_cap, prl_len;
	bool prl_done;
	/* secure mode */
	bool sm, fresh_ok;
	uint8_t smck[16];
	uint16_t fresh, fresh_next;
	/* OTAPA */
	bool otapa, auth_otapa_ok;
	uint32_t auth_otapa;
	/* 3GPD downloads; System Tag downloads */
	struct ss_csim_3gpd *pd;
	struct ss_csim_lists *lists;
	struct ss_csim_puzl *puzl;
	struct ss_csim_mms *mms;
};

/* ------------------------------------------------------------------------
 * Bits, most significant first
 * ---------------------------------------------------------------------- */

struct bits {
	uint8_t *b;
	size_t len, pos;
	bool err;
};

static uint32_t get(struct bits *r, unsigned int n)
{
	uint32_t v = 0;

	while (n--) {
		if (r->pos >= 8 * r->len) {
			r->err = true;
			return 0;
		}
		v = v << 1 | ((r->b[r->pos / 8] >> (7 - r->pos % 8)) & 1);
		r->pos++;
	}
	return v;
}

static void put(struct bits *w, uint32_t v, unsigned int n)
{
	while (n--) {
		if (w->pos >= 8 * w->len) {
			w->err = true;
			return;
		}
		if ((v >> n) & 1)
			w->b[w->pos / 8] |= (uint8_t)(0x80u >> (w->pos % 8));
		w->pos++;
	}
}

static size_t bytes_of(const struct bits *w)
{
	return (w->pos + 7) / 8;
}

/* ------------------------------------------------------------------------
 * The session
 * ---------------------------------------------------------------------- */

static void clear_temp(struct ss_csim_otasp *o)
{
	if (o->prl) {
		ss_memzero(o->prl, o->prl_cap);
		SS_FREE(o->prl);
	}
	o->prl = NULL;
	o->prl_cap = o->prl_len = 0;
	o->prl_done = false;
	o->prl_block = PRL_NONE;
	o->kx = KX_NONE;
	o->temp = 0;
	ss_memzero(o->x, sizeof(o->x));
	ss_memzero(o->a_key, sizeof(o->a_key));
	ss_memzero(o->rk, sizeof(o->rk));
	ss_memzero(o->ehrpd_k, sizeof(o->ehrpd_k));
	ss_memzero(o->ssd, sizeof(o->ssd));
	ss_memzero(o->ims, sizeof(o->ims));
	ss_memzero(o->bcmcs, sizeof(o->bcmcs));
	ss_memzero(o->wlan, sizeof(o->wlan));
	memset(o->nam_len, 0, sizeof(o->nam_len));
	memset(o->nam_order, 0, sizeof(o->nam_order));
	o->order = 0;
	ss_csim_3gpd_free(&o->pd);
	ss_csim_lists_free(&o->lists);
	ss_csim_puzl_free(&o->puzl);
	ss_csim_mms_free(&o->mms);
}

void ss_csim_otasp_free(struct ss_csim *c)
{
	if (!c || !c->otasp)
		return;
	clear_temp(c->otasp);
	ss_memzero(c->otasp, sizeof(*c->otasp));
	SS_FREE(c->otasp);
	c->otasp = NULL;
}

static uint8_t ef_byte(const struct ss_lchan *lchan, uint16_t fid)
{
	uint8_t v = 0;

	if (ss_csim_ef_read(lchan, false, fid, &v, 1) != 1)
		v = 0;
	return v;
}

/* A new session: nothing received, SP_LOCK_STATE from EF.SPCS (C.S0023
 * 4.5.4), the secure mode off */
static void begin(struct ss_csim_otasp *o, const struct ss_lchan *lchan)
{
	clear_temp(o);
	o->active = true;
	o->sp_lock = (ef_byte(lchan, EF_SPCS) & 0x01) != 0;
	o->sm = o->fresh_ok = false;
	ss_memzero(o->smck, sizeof(o->smck));
	o->otapa = o->auth_otapa_ok = false;
}

/* The session state of the CSIM, a session started if there is none */
static struct ss_csim_otasp *session(struct ss_csim *c, const struct ss_lchan *lchan)
{
	if (!c->otasp) {
		c->otasp = SS_ALLOC(struct ss_csim_otasp);
		if (!c->otasp)
			return NULL;
		memset(c->otasp, 0, sizeof(*c->otasp));
		c->otasp->prl_block = PRL_NONE;
	}
	if (!c->otasp->active)
		begin(c->otasp, lchan);
	return c->otasp;
}

bool ss_csim_otasp_session(const struct ss_csim *c)
{
	return c->otasp && c->otasp->active;
}

const uint8_t *ss_csim_otasp_a_key(const struct ss_csim *c)
{
	return c->otasp && (c->otasp->temp & T_A_KEY) ? c->otasp->a_key : NULL;
}

const uint8_t *ss_csim_otasp_ssd(const struct ss_csim *c)
{
	return c->otasp && (c->otasp->temp & T_SSD) ? c->otasp->ssd : NULL;
}

void ss_csim_otasp_set_ssd(struct ss_csim *c, const uint8_t ssd[16])
{
	if (!c->otasp)
		return;
	memcpy(c->otasp->ssd, ssd, 16);
	c->otasp->temp |= T_SSD;
}

/* Whether the CSIM is locked: SP_LOCK_STATE or NAM_LOCK_STATE */
static bool locked(const struct ss_csim_otasp *o, const struct ss_lchan *lchan)
{
	return o->sp_lock || (ef_byte(lchan, EF_NAMLOCK) & NL_STATE);
}

bool ss_csim_otasp_locked(const struct ss_csim_otasp *o, const struct ss_lchan *lchan)
{
	return locked(o, lchan);
}

bool ss_csim_otasp_sm(const struct ss_csim_otasp *o)
{
	return o->sm;
}

/* UPDATE BINARY of EF.NAMLOCK by the ME (C.S0065 5.2.21): bits 1 and 2 kept,
 * OTA_MODE starts a session; a user-initiated one unlocks the NAM */
int ss_csim_namlock_update(struct ss_apdu *apdu)
{
	const struct ss_file *file;
	struct ss_csim *c;
	struct ss_csim_otasp *o;
	uint8_t v;

	if (!ss_csim_active(apdu->lchan) ||
	    !ss_fs_utils_path_starts_with(&apdu->lchan->fs_path, &apdu->lchan->adf_path))
		return -1;
	file = ss_get_file_from_path(&apdu->lchan->fs_path);
	if (!file || file->fid != EF_NAMLOCK || apdu->lc != 1)
		return -1;
	v = (uint8_t)((apdu->cmd[0] & ~(NL_STATE | NL_LOCK)) |
		      (ef_byte(apdu->lchan, EF_NAMLOCK) & (NL_STATE | NL_LOCK)));
	if (!(v & NL_NETWORK))
		v &= (uint8_t)~NL_STATE;
	if (ss_csim_ef_write(apdu->lchan, false, EF_NAMLOCK, 0, &v, 1) < 0)
		return SS_SW_ERR_NO_SPACE;
	if (!apdu->ctx->csim) {
		apdu->ctx->csim = SS_ALLOC(struct ss_csim);
		if (!apdu->ctx->csim)
			return SS_SW_ERR_MEMORY;
		memset(apdu->ctx->csim, 0, sizeof(struct ss_csim));
	}
	c = apdu->ctx->csim;
	o = session(c, apdu->lchan);
	if (!o)
		return SS_SW_ERR_MEMORY;
	begin(o, apdu->lchan);
	return 0;
}

/* ------------------------------------------------------------------------
 * Secure mode (C.S0016 3.3.8)
 * ---------------------------------------------------------------------- */

/* PARAM_DATA of a block en- or decrypted: fresh FRESH|direction|BLOCK_ID
 * (3.3.8.2); '9834' without a FRESH since the start of the secure mode */
static int crypt(struct ss_csim_otasp *o, uint8_t block_id, bool from_network, uint8_t *data, size_t len)
{
	uint8_t fresh[3];
	uint32_t f;

	if (!o->sm || !len)
		return 0;
	if (!o->fresh_ok)
		return SS_SW_ERR_OUT_OF_SEQUENCE;
	f = (uint32_t)o->fresh << 9 | (from_network ? 1u << 8 : 0) | block_id;
	fresh[0] = (uint8_t)(f >> 16);
	fresh[1] = (uint8_t)(f >> 8);
	fresh[2] = (uint8_t)f;
	return ss_esp_aes(o->smck, fresh, sizeof(fresh), data, 0, 8 * len) < 0 ? SS_SW_ERR_UNKNOWN : 0;
}

int ss_csim_otasp_crypt(struct ss_csim_otasp *o, uint8_t block, bool from_network, uint8_t *data, size_t len)
{
	return crypt(o, block, from_network, data, len);
}

enum ss_command_case ss_csim_secure_mode_case(const struct ss_apdu *apdu)
{
	return apdu->hdr.p1 == 0x00 ? SS_COMMAND_CASE_4 : SS_COMMAND_CASE_2;
}

enum ss_command_case ss_csim_fresh_case(const struct ss_apdu *apdu)
{
	return apdu->hdr.p1 == 0x00 ? SS_COMMAND_CASE_3 : SS_COMMAND_CASE_2;
}

/* SECURE MODE (C.S0023 4.5.14): P1 '00' start with RAND_SM, P2 the
 * KEY_IN_USE ('00' SSD, '01' the root key); P1 '01' stop */
int ss_csim_cmd_secure_mode(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	struct ss_csim_otasp *o;
	uint8_t keys[KEYS_LEN], rand[16], r[2];
	uint8_t rc = RC_OK;

	if (!c)
		return 0;
	if (apdu->hdr.p1 > 0x01 || apdu->hdr.p2 > (apdu->hdr.p1 ? 0x00 : 0x01))
		return SS_SW_ERR_P1P2;
	if (apdu->lc != (apdu->hdr.p1 ? 0u : 8u))
		return SS_SW_ERR_LENGTH;
	o = session(c, apdu->lchan);
	if (!o)
		return SS_SW_ERR_MEMORY;
	if (locked(o, apdu->lchan)) {
		rc = RC_LOCKED;
	} else if (apdu->hdr.p1 == 0x01) {
		/* stop */
		o->sm = o->fresh_ok = false;
		ss_memzero(o->smck, sizeof(o->smck));
	} else if (ss_csim_keys_read(apdu->lchan, keys) < 0 || (apdu->hdr.p2 == 0x01 && !(keys[KEYS_FLAGS] & FLAG_K))) {
		rc = RC_UNKNOWN;
	} else {
		/* SMCK = f3 of SSD_A|SSD_B or of the root key, RAND_SM|RAND_SM
		 * (3.3.8.1) */
		memcpy(rand, apdu->cmd, 8);
		memcpy(rand + 8, apdu->cmd, 8);
		ss_aka3gpp2_f3_fmk(keys + (apdu->hdr.p2 ? KEYS_K : KEYS_SSD_A), rand, fmk_aka, o->smck);
		o->sm = true;
		o->fresh_ok = false;
		/* FRESH values of this session from a random start */
		if (ss_utils_random(r, sizeof(r)) == 0)
			o->fresh_next = (uint16_t)((r[0] << 8 | r[1]) & 0x7FFF);
	}
	ss_memzero(keys, sizeof(keys));
	apdu->rsp[0] = rc;
	apdu->rsp_len = 1;
	return 0;
}

/* FRESH (C.S0023 4.5.15): P1 '00' the network's crypto-sync for a download,
 * '01' one for a configuration response; only in the secure mode */
int ss_csim_cmd_fresh(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	struct ss_csim_otasp *o;

	if (!c)
		return 0;
	if (apdu->hdr.p1 > 0x01 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	if (apdu->lc != (apdu->hdr.p1 ? 0u : 2u))
		return SS_SW_ERR_LENGTH;
	o = c->otasp;
	if (!o || !o->sm)
		return SS_SW_ERR_AUTH_FAILED;
	if (apdu->hdr.p1 == 0x00) {
		o->fresh = (uint16_t)((apdu->cmd[0] & 0x7F) << 8 | apdu->cmd[1]);
	} else {
		/* a counter: each value once in the session */
		o->fresh = o->fresh_next;
		o->fresh_next = (uint16_t)((o->fresh_next + 1) & 0x7FFF);
		apdu->rsp[0] = (uint8_t)(o->fresh >> 8);
		apdu->rsp[1] = (uint8_t)o->fresh;
		apdu->rsp_len = 2;
	}
	o->fresh_ok = true;
	return 0;
}

/* ------------------------------------------------------------------------
 * Key exchange (C.S0016 3.3.1.5, 3.3.1.6, 5)
 * ---------------------------------------------------------------------- */

/* The password hash of 5.5.2 (SHA-1, 9 parts) or 5.9.2 (SHA-256, 5 parts):
 * prefix 1 for the mobile station, 2 for the base station; 144 bytes */
static void pw_hash(uint8_t out[144], uint8_t prefix, const uint8_t pw[16], bool sha256)
{
	uint8_t in[24], d[SS_SHA256_LEN];
	size_t off = 0;
	uint8_t i;

	memset(in, 0, 8);
	in[3] = prefix;
	memcpy(in + 8, pw, 16);
	for (i = 1; off < 144; i++) {
		size_t n;

		in[7] = i;
		if (sha256) {
			ss_sha256(d, in, sizeof(in));
			/* 256 bits, the last part 128 */
			n = off + 32 <= 144 - 16 ? 32 : 16;
			memcpy(out + off, d + 32 - n, n);
		} else {
			ss_sha1(d, in, sizeof(in));
			n = 16;
			memcpy(out + off, d + 4, 16);
		}
		off += n;
	}
	ss_memzero(in, sizeof(in));
	ss_memzero(d, sizeof(d));
}

/* MS KEY REQUEST: X and MS_RESULT; the result code */
static uint8_t ms_key_request(struct ss_apdu *apdu, struct ss_csim_otasp *o)
{
	const uint8_t *d = apdu->cmd;
	uint8_t keys[KEYS_LEN], hash[144], gx[SS_BN_MAX_BYTES];
	size_t plen = d[21], glen = d[22], i;
	uint8_t rev = d[20], rc = RC_OK;
	bool pw = false;

	o->kx = KX_NONE;
	ss_memzero(o->x, sizeof(o->x));
	switch (rev) {
	case 0x02:
		/* P and G of the base station, 5.1 */
		if (!plen || plen > SS_BN_MAX_BYTES || !glen || glen > SS_BN_MAX_BYTES)
			return RC_UNKNOWN;
		memcpy(o->p, d + 23, plen);
		memcpy(o->g, d + 23 + plen, glen);
		o->p_len = plen;
		o->g_len = glen;
		o->x_len = 20;
		break;
	case 0x03:
	case 0x04:
	case 0x07:
	case 0x05:
	case 0x08:
		/* 5.3.1, 5.5.1, 5.7.1, 5.9.1 */
		memcpy(o->p, prime_1024, sizeof(prime_1024));
		o->p_len = sizeof(prime_1024);
		pw = rev == 0x05 || rev == 0x08;
		o->g[0] = pw ? 13 : 2;
		o->g_len = 1;
		o->x_len = pw ? 48 : 32;
		break;
	default:
		return RC_PROTOCOL;
	}
	if (ss_csim_keys_read(apdu->lchan, keys) < 0)
		return RC_UNKNOWN;
	if (pw && !(keys[KEYS_FLAGS2] & FLAG2_MS_PW)) {
		rc = RC_PROTOCOL;
		goto out;
	}
	/* X: random, with RANDSeed; its most significant bit set, so that it
	 * has its length and is at least 4 */
	if (ss_utils_random(o->x, o->x_len) != 0) {
		rc = RC_UNKNOWN;
		goto out;
	}
	for (i = 0; i < 20 && i < o->x_len; i++)
		o->x[i] ^= d[i];
	o->x[0] |= 0x80;
	if (ss_bn_modexp(gx, o->g, o->g_len, o->x, o->x_len, o->p, o->p_len) < 0) {
		rc = RC_UNKNOWN;
		goto out;
	}
	if (pw) {
		/* MS_RESULT = MS_PW_HASH G^X mod P */
		pw_hash(hash, 1, keys + KEYS_MS_PW, rev == 0x08);
		if (ss_bn_modmul(o->ms_result, hash, sizeof(hash), gx, o->p_len, o->p, o->p_len) < 0) {
			rc = RC_UNKNOWN;
			goto out;
		}
	} else {
		memcpy(o->ms_result, gx, o->p_len);
	}
	o->a_key_p_rev = rev;
	o->kx = KX_READY;
out:
	if (rc != RC_OK)
		ss_memzero(o->x, sizeof(o->x));
	ss_memzero(keys, sizeof(keys));
	ss_memzero(hash, sizeof(hash));
	ss_memzero(gx, sizeof(gx));
	return rc;
}

/* The root keys of A_KEY_P_REV 5 (SHA-1) and 8 (SHA-256): the hash of
 * 0x00000003, the bit length of MS_PARAM and MS_PARAM twice, MS_PARAM =
 * MS_PW | G^X | BS_RESULT / BS_PW_HASH | (BS_RESULT / BS_PW_HASH)^X; the
 * least significant 128 bits into key */
static int pw_root_key(struct ss_csim_otasp *o, const uint8_t *keys, const uint8_t *bs, size_t bs_len, uint8_t key[16])
{
	const bool sha256 = o->a_key_p_rev == 0x08;
	uint8_t hash[144], inv[SS_BN_MAX_BYTES], t[SS_BN_MAX_BYTES], param[16 + 3 * SS_BN_MAX_BYTES];
	uint8_t head[8] = { 0, 0, 0, 3, 0, 0, 0, 0 }, d[SS_SHA256_LEN];
	const size_t n = o->p_len, param_len = 16 + 3 * n;
	int rc = -1, i;

	pw_hash(hash, 2, keys + KEYS_MS_PW, sha256);
	memcpy(param, keys + KEYS_MS_PW, 16);
	if (ss_bn_modexp(param + 16, o->g, o->g_len, o->x, o->x_len, o->p, n) < 0 ||
	    ss_bn_modinv_prime(inv, hash, sizeof(hash), o->p, n) < 0 ||
	    ss_bn_modmul(t, bs, bs_len, inv, n, o->p, n) < 0)
		goto out;
	memcpy(param + 16 + n, t, n);
	if (ss_bn_modexp(param + 16 + 2 * n, t, n, o->x, o->x_len, o->p, n) < 0)
		goto out;
	head[4] = (uint8_t)((param_len * 8) >> 24);
	head[5] = (uint8_t)((param_len * 8) >> 16);
	head[6] = (uint8_t)((param_len * 8) >> 8);
	head[7] = (uint8_t)(param_len * 8);
	if (sha256) {
		struct ss_sha256_ctx ctx;

		ss_sha256_init(&ctx);
		ss_sha256_update(&ctx, head, sizeof(head));
		for (i = 0; i < 2; i++)
			ss_sha256_update(&ctx, param, param_len);
		ss_sha256_final(&ctx, d);
		memcpy(key, d + SS_SHA256_LEN - 16, 16);
	} else {
		struct ss_sha1_ctx ctx;

		ss_sha1_init(&ctx);
		ss_sha1_update(&ctx, head, sizeof(head));
		for (i = 0; i < 2; i++)
			ss_sha1_update(&ctx, param, param_len);
		ss_sha1_final(&ctx, d);
		memcpy(key, d + SS_SHA1_LEN - 16, 16);
	}
	rc = 0;
out:
	ss_memzero(hash, sizeof(hash));
	ss_memzero(inv, sizeof(inv));
	ss_memzero(t, sizeof(t));
	ss_memzero(param, sizeof(param));
	ss_memzero(d, sizeof(d));
	return rc;
}

/* KEY GENERATION REQUEST: the keys for COMMIT; the result code */
static uint8_t key_generation_request(struct ss_apdu *apdu, struct ss_csim_otasp *o)
{
	const uint8_t *bs = apdu->cmd + 1;
	const size_t bs_len = apdu->cmd[0];
	uint8_t keys[KEYS_LEN], k[SS_BN_MAX_BYTES], f0[24];
	const size_t n = o->p_len;
	uint8_t rc = RC_OK;

	/* one per MS KEY REQUEST accepted */
	if (o->kx != KX_READY)
		return RC_NOT_EXPECTED;
	o->kx = KX_NONE;
	if (!bs_len || ss_bn_is_zero(bs, bs_len) || ss_csim_keys_read(apdu->lchan, keys) < 0) {
		rc = RC_UNKNOWN;
		goto out;
	}
	switch (o->a_key_p_rev) {
	case 0x05:
	case 0x08:
		if (pw_root_key(o, keys, bs, bs_len, o->a_key_p_rev == 0x05 ? o->rk : o->ehrpd_k) < 0) {
			rc = RC_UNKNOWN;
			goto out;
		}
		o->temp |= o->a_key_p_rev == 0x05 ? T_RK : T_EHRPD;
		break;
	default:
		/* K = BS_RESULT^X mod P */
		if (ss_bn_modexp(k, bs, bs_len, o->x, o->x_len, o->p, n) < 0) {
			rc = RC_UNKNOWN;
			goto out;
		}
		switch (o->a_key_p_rev) {
		case 0x02:
			/* 5.1.3: the A-key, the least significant 64 bits */
			memcpy(o->a_key, k + n - 8, 8);
			o->temp |= T_A_KEY;
			break;
		case 0x03:
			/* 5.3.3: RAND_SEED, three times f0: the A-key and the
			 * root key */
			ss_aka3gpp2_f0(k + n - 16, fmk_aka, f0, 3);
			memcpy(o->a_key, f0, 8);
			memcpy(o->rk, f0 + 8, 16);
			o->temp |= T_A_KEY | T_RK;
			break;
		case 0x04:
			/* 5.3.4: the root key */
			memcpy(o->rk, k + n - 16, 16);
			o->temp |= T_RK;
			break;
		default:
			/* 0x07, 5.7.3: the eHRPD root key */
			memcpy(o->ehrpd_k, k + n - 16, 16);
			o->temp |= T_EHRPD;
			break;
		}
	}
out:
	ss_memzero(o->x, sizeof(o->x));
	ss_memzero(keys, sizeof(keys));
	ss_memzero(k, sizeof(k));
	ss_memzero(f0, sizeof(f0));
	return rc;
}

/* SERVICE KEY GENERATION REQUEST (3.3.10): ITM_RAND from the root key, a
 * service root key for each bit of KEY_ID; the result code */
static uint8_t service_key_request(struct ss_apdu *apdu, struct ss_csim_otasp *o)
{
	static const struct {
		uint8_t bit, len, id[5];
		unsigned int temp;
	} svc[] = {
		{ 0x80, 3, { 0x49, 0x4D, 0x53 }, T_IMS },
		{ 0x40, 5, { 0x42, 0x43, 0x4D, 0x43, 0x53 }, T_BCMCS },
		{ 0x20, 4, { 0x57, 0x4C, 0x41, 0x4E }, T_WLAN },
	};
	uint8_t keys[KEYS_LEN], itm[16], rand[16];
	uint8_t *out[3] = { o->ims, o->bcmcs, o->wlan };
	size_t i;

	if (ss_csim_keys_read(apdu->lchan, keys) < 0 || !(keys[KEYS_FLAGS] & FLAG_K)) {
		ss_memzero(keys, sizeof(keys));
		return RC_UNKNOWN;
	}
	ss_aka3gpp2_f0(keys + KEYS_K, fmk_skgk, itm, 2);
	for (i = 0; i < SS_ARRAY_SIZE(svc); i++) {
		if (!(apdu->cmd[0] & svc[i].bit))
			continue;
		memset(rand, 0, sizeof(rand));
		memcpy(rand, svc[i].id, svc[i].len);
		ss_aka3gpp2_f3_fmk(itm, rand, fmk_skgk, out[i]);
		o->temp |= svc[i].temp;
	}
	ss_memzero(keys, sizeof(keys));
	ss_memzero(itm, sizeof(itm));
	return RC_OK;
}

/* GENERIC KEY GENERATION REQUEST: P2 '00' MS KEY REQUEST, '01' KEY
 * GENERATION REQUEST, '02' SERVICE KEY GENERATION REQUEST */
int ss_csim_cmd_key_generation(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	struct ss_csim_otasp *o;
	uint8_t rc;

	if (!c)
		return 0;
	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 > 0x02)
		return SS_SW_ERR_P1P2;
	switch (apdu->hdr.p2) {
	case 0x00:
		/* RANDSeed, A_KEY_P_REV, the lengths of P and G, P, G */
		if (apdu->lc < 23 || apdu->lc != 23u + apdu->cmd[21] + apdu->cmd[22])
			return SS_SW_ERR_LENGTH;
		if (apdu->cmd[20] > 0x02 && (apdu->cmd[21] || apdu->cmd[22]))
			return SS_SW_ERR_DATA;
		break;
	case 0x01:
		if (apdu->lc < 1 || apdu->lc != 1u + apdu->cmd[0])
			return SS_SW_ERR_LENGTH;
		break;
	default:
		if (apdu->lc != 2)
			return SS_SW_ERR_LENGTH;
	}
	o = session(c, apdu->lchan);
	if (!o)
		return SS_SW_ERR_MEMORY;
	switch (apdu->hdr.p2) {
	case 0x00:
		rc = ms_key_request(apdu, o);
		break;
	case 0x01:
		rc = key_generation_request(apdu, o);
		/* RESULT_CODE, MS_RESULT_LEN, MS_RESULT */
		apdu->rsp[0] = rc;
		apdu->rsp[1] = 0;
		apdu->rsp_len = 2;
		if (rc == RC_OK) {
			apdu->rsp[1] = (uint8_t)o->p_len;
			memcpy(apdu->rsp + 2, o->ms_result, o->p_len);
			apdu->rsp_len += o->p_len;
		}
		return 0;
	default:
		rc = service_key_request(apdu, o);
	}
	apdu->rsp[0] = rc;
	apdu->rsp_len = 1;
	return 0;
}

/* ------------------------------------------------------------------------
 * NAM parameter blocks (3.5.2, 4.5.2; the EFs of C.S0023 annex F)
 * ---------------------------------------------------------------------- */

struct imsi {
	uint8_t cls, addr_num, i1112;
	uint16_t mcc, s2;
	uint32_t s1;
};

struct nam {
	uint16_t firstchp, home_sid;
	uint8_t ex;
	struct imsi imsi;
	uint8_t accolc, local, term_home, term_sid, term_nid;
	uint8_t n_sid;
	uint16_t sid[255], nid[255];
};

static void imsi_from_ef(struct imsi *m, const uint8_t b[10])
{
	m->cls = b[0] & 0x01;
	m->s2 = (uint16_t)((b[2] & 0x03) << 8 | b[1]);
	m->s1 = (uint32_t)b[5] << 16 | (uint32_t)b[4] << 8 | b[3];
	m->i1112 = b[6] & 0x7F;
	m->addr_num = b[7] & 0x07;
	m->mcc = (uint16_t)((b[9] & 0x03) << 8 | b[8]);
}

/* EF.IMSI_M or EF.IMSI_T; IMSI_x_PROGRAMMED unless all the digits are zero
 * (C.S0023 4.5.3: digit 0 is coded 10 in each group) */
static int imsi_to_ef(const struct ss_lchan *lchan, uint16_t fid, const struct imsi *m)
{
	const uint32_t zero_s1 = 999u << 14 | 10u << 10 | 999u;
	const bool zero = m->s2 == 999 && m->s1 == zero_s1 && m->i1112 == 99 && m->mcc == 999;
	uint8_t b[10];

	b[0] = m->cls;
	b[1] = (uint8_t)m->s2;
	b[2] = (uint8_t)(m->s2 >> 8);
	b[3] = (uint8_t)m->s1;
	b[4] = (uint8_t)(m->s1 >> 8);
	b[5] = (uint8_t)(m->s1 >> 16);
	b[6] = m->i1112;
	b[7] = (uint8_t)(m->addr_num | (zero ? 0x00 : 0x80));
	b[8] = (uint8_t)m->mcc;
	b[9] = (uint8_t)(m->mcc >> 8);
	return ss_csim_ef_write(lchan, false, fid, 0, b, sizeof(b));
}

static void get_imsi(struct bits *r, struct imsi *m)
{
	m->cls = (uint8_t)get(r, 1);
	m->addr_num = (uint8_t)get(r, 3);
	m->mcc = (uint16_t)get(r, 10);
	m->i1112 = (uint8_t)get(r, 7);
	m->s2 = (uint16_t)get(r, 10);
	m->s1 = get(r, 24);
}

static void put_imsi(struct bits *w, const struct imsi *m)
{
	put(w, m->cls, 1);
	put(w, m->addr_num, 3);
	put(w, m->mcc, 10);
	put(w, m->i1112, 7);
	put(w, m->s2, 10);
	put(w, m->s1, 24);
}

/* The digits of an IMSI in their ranges (C.S0005 2.3.1) */
static bool imsi_valid(const struct imsi *m)
{
	const uint32_t th = (m->s1 >> 10) & 0x0F;

	return m->mcc <= 999 && m->i1112 <= 99 && m->s2 <= 999 && (m->s1 >> 14) <= 999 && th >= 1 && th <= 10 &&
	       (m->s1 & 0x3FF) <= 999;
}

/* The length in bytes of a block with n SID/NID pairs */
static size_t nam_size(uint8_t block, unsigned int n)
{
	switch (block) {
	case BLOCK_CDMA_ANALOG:
		return (98 + 31 * n + 7) / 8;
	case BLOCK_CDMA:
		return (71 + 31 * n + 7) / 8;
	case BLOCK_MDN:
		return (4 + 4 * n + 7) / 8;
	default:
		return 7;
	}
}

/* A download block: its fields and the result code */
static uint8_t nam_parse(uint8_t block, uint8_t *data, size_t len, struct nam *nm)
{
	struct bits r = { .b = data, .len = len };
	unsigned int i;

	memset(nm, 0, sizeof(*nm));
	if (block == BLOCK_MDN) {
		nm->n_sid = (uint8_t)get(&r, 4);
		if (r.err || len != nam_size(block, nm->n_sid))
			return RC_SIZE;
		return RC_OK;
	}
	if (block == BLOCK_IMSI_T) {
		if (len != 7)
			return RC_SIZE;
		get_imsi(&r, &nm->imsi);
		return imsi_valid(&nm->imsi) ? RC_OK : RC_INVALID;
	}
	if (block == BLOCK_CDMA_ANALOG) {
		nm->firstchp = (uint16_t)get(&r, 11);
		nm->home_sid = (uint16_t)get(&r, 15);
		nm->ex = (uint8_t)get(&r, 1);
	}
	get_imsi(&r, &nm->imsi);
	nm->accolc = (uint8_t)get(&r, 4);
	nm->local = (uint8_t)get(&r, 1);
	nm->term_home = (uint8_t)get(&r, 1);
	nm->term_sid = (uint8_t)get(&r, 1);
	nm->term_nid = (uint8_t)get(&r, 1);
	nm->n_sid = (uint8_t)get(&r, 8);
	if (r.err || len != nam_size(block, nm->n_sid))
		return RC_SIZE;
	for (i = 0; i < nm->n_sid; i++) {
		nm->sid[i] = (uint16_t)get(&r, 15);
		nm->nid[i] = (uint16_t)get(&r, 16);
	}
	return imsi_valid(&nm->imsi) ? RC_OK : RC_INVALID;
}

/* A download block into the EFs */
static int nam_store(const struct ss_lchan *lchan, uint8_t block, uint8_t *data, size_t len)
{
	struct nam *nm = SS_ALLOC(struct nam);
	uint8_t rec[11], n = 0, b, mecrp[3] = { 0 };
	unsigned int i;
	int rc = -1;

	if (!nm)
		return -1;
	if (nam_parse(block, data, len, nm) != RC_OK)
		goto out;
	if (block == BLOCK_MDN) {
		struct bits r = { .b = data, .len = len };

		/* EF.MDN record 1: the digits, 'F' after them, the type and
		 * plan, PI and SI kept */
		if (ss_csim_record_read(lchan, EF_MDN, 1, rec, sizeof(rec), NULL) != 11 || nm->n_sid > 15)
			goto out;
		get(&r, 4);
		memset(rec + 1, 0xFF, 8);
		rec[0] = nm->n_sid;
		for (i = 0; i < nm->n_sid; i++) {
			b = (uint8_t)get(&r, 4);
			if (i % 2)
				rec[1 + i / 2] = (uint8_t)((rec[1 + i / 2] & 0x0F) | b << 4);
			else
				rec[1 + i / 2] = (uint8_t)(0xF0 | b);
		}
		rc = ss_csim_record_write(lchan, EF_MDN, 1, rec, 11);
		goto out;
	}
	if (block == BLOCK_IMSI_T) {
		rc = imsi_to_ef(lchan, EF_IMSI_T, &nm->imsi);
		goto out;
	}
	if (imsi_to_ef(lchan, EF_IMSI_M, &nm->imsi) < 0)
		goto out;
	/* EF.CDMAHOME: the pairs received, the band class kept, the other
	 * records unused */
	if (ss_csim_record_read(lchan, EF_CDMAHOME, 1, rec, sizeof(rec), &n) != 5)
		goto out;
	b = rec[4];
	for (i = 0; i < n; i++) {
		uint8_t r5[5];

		if (i < nm->n_sid) {
			if (ss_csim_record_read(lchan, EF_CDMAHOME, (uint8_t)(i + 1), r5, sizeof(r5), NULL) == 5 &&
			    !(r5[0] == 0xFF && r5[1] == 0xFF))
				b = r5[4];
			r5[0] = (uint8_t)nm->sid[i];
			r5[1] = (uint8_t)(nm->sid[i] >> 8);
			r5[2] = (uint8_t)nm->nid[i];
			r5[3] = (uint8_t)(nm->nid[i] >> 8);
			r5[4] = b;
		} else {
			memset(r5, 0xFF, sizeof(r5));
		}
		if (ss_csim_record_write(lchan, EF_CDMAHOME, (uint8_t)(i + 1), r5, sizeof(r5)) < 0)
			goto out;
	}
	b = nm->accolc;
	if (ss_csim_ef_write(lchan, false, EF_ACCOLC, 0, &b, 1) < 0)
		goto out;
	b = (uint8_t)(nm->term_nid | nm->term_sid << 1 | nm->term_home << 2);
	if (ss_csim_ef_write(lchan, false, EF_TERM, 0, &b, 1) < 0)
		goto out;
	/* the local control in EF.MECRP byte 3: bit 1 analog, bit 2 CDMA */
	if (ss_csim_ef_read(lchan, false, EF_MECRP, mecrp, sizeof(mecrp)) == 3) {
		b = block == BLOCK_CDMA_ANALOG ? 0x01 : 0x02;
		mecrp[2] = (uint8_t)((mecrp[2] & ~b) | (nm->local ? b : 0));
		if (ss_csim_ef_write(lchan, false, EF_MECRP, 2, mecrp + 2, 1) < 0)
			goto out;
	}
	if (block == BLOCK_CDMA_ANALOG) {
		/* the optional EFs of the analog parameters, if present */
		uint8_t v[2] = { (uint8_t)nm->home_sid, (uint8_t)(nm->home_sid >> 8) };

		if (ss_csim_ef_size(lchan, EF_AH) >= 2 && ss_csim_ef_write(lchan, false, EF_AH, 0, v, 2) < 0)
			goto out;
		if (ss_csim_ef_size(lchan, EF_AOP) >= 1) {
			b = (uint8_t)((ef_byte(lchan, EF_AOP) & ~0x01) | nm->ex);
			if (ss_csim_ef_write(lchan, false, EF_AOP, 0, &b, 1) < 0)
				goto out;
		}
		v[0] = (uint8_t)nm->firstchp;
		v[1] = (uint8_t)((nm->firstchp >> 8) & 0x07);
		if (ss_csim_ef_size(lchan, EF_ACP) >= 2 && ss_csim_ef_write(lchan, false, EF_ACP, 0, v, 2) < 0)
			goto out;
	}
	rc = 0;
out:
	ss_memzero(nm, sizeof(*nm));
	SS_FREE(nm);
	return rc;
}

/* A configuration block from the EFs into out; its length or -1 */
static int nam_config(const struct ss_lchan *lchan, uint8_t block, uint8_t *out, size_t cap)
{
	struct bits w = { .b = out, .len = cap };
	uint8_t ef[11] = { 0 }, mecrp[3] = { 0 }, n = 0, term;
	struct imsi m;
	unsigned int i, stored = 0;

	memset(out, 0, cap);
	if (block == BLOCK_MDN) {
		if (ss_csim_record_read(lchan, EF_MDN, 1, ef, sizeof(ef), NULL) != 11)
			return -1;
		n = ef[0] & 0x0F;
		if (n > 15)
			n = 15;
		put(&w, n, 4);
		for (i = 0; i < n; i++)
			put(&w, (ef[1 + i / 2] >> (i % 2 ? 4 : 0)) & 0x0F, 4);
		return w.err ? -1 : (int)bytes_of(&w);
	}
	if (block == BLOCK_IMSI_T) {
		if (ss_csim_ef_read(lchan, false, EF_IMSI_T, ef, 10) != 10)
			return -1;
		imsi_from_ef(&m, ef);
		put_imsi(&w, &m);
		put(&w, 0, 1);
		return w.err ? -1 : (int)bytes_of(&w);
	}
	if (ss_csim_ef_read(lchan, false, EF_IMSI_M, ef, 10) != 10)
		return -1;
	imsi_from_ef(&m, ef);
	if (ss_csim_ef_read(lchan, false, EF_MECRP, mecrp, sizeof(mecrp)) != 3)
		memset(mecrp, 0, sizeof(mecrp));
	if (block == BLOCK_CDMA_ANALOG) {
		uint8_t v[2] = { 0 };

		if (ss_csim_ef_read(lchan, false, EF_ACP, v, 2) == 2)
			put(&w, (uint32_t)(v[1] & 0x07) << 8 | v[0], 11);
		else
			put(&w, 0, 11);
		memset(v, 0, sizeof(v));
		if (ss_csim_ef_read(lchan, false, EF_AH, v, 2) == 2)
			put(&w, (uint32_t)(v[1] & 0x7F) << 8 | v[0], 15);
		else
			put(&w, 0, 15);
		put(&w, ef_byte(lchan, EF_AOP) & 0x01, 1);
		put(&w, mecrp[0], 8);
		put(&w, mecrp[1], 8);
	} else {
		/* SLOTTED_MODE: bit 6 of SCM */
		put(&w, 0, 2);
		put(&w, (mecrp[0] >> 5) & 0x01, 1);
		put(&w, 0, 5);
		put(&w, mecrp[1], 8);
	}
	put_imsi(&w, &m);
	put(&w, ef_byte(lchan, EF_ACCOLC) & 0x0F, 4);
	put(&w, (mecrp[2] >> (block == BLOCK_CDMA_ANALOG ? 0 : 1)) & 0x01, 1);
	term = ef_byte(lchan, EF_TERM);
	put(&w, (term >> 2) & 1, 1);
	put(&w, (term >> 1) & 1, 1);
	put(&w, term & 1, 1);
	/* the SID/NID pairs of EF.CDMAHOME: its records, those in use */
	if (ss_csim_record_read(lchan, EF_CDMAHOME, 1, ef, sizeof(ef), &n) != 5)
		return -1;
	for (i = 1; i <= n; i++)
		if (ss_csim_record_read(lchan, EF_CDMAHOME, (uint8_t)i, ef, sizeof(ef), NULL) == 5 &&
		    !(ef[0] == 0xFF && ef[1] == 0xFF))
			stored++;
	put(&w, n, 8);
	put(&w, stored, 8);
	for (i = 1; i <= n; i++) {
		if (ss_csim_record_read(lchan, EF_CDMAHOME, (uint8_t)i, ef, sizeof(ef), NULL) != 5 ||
		    (ef[0] == 0xFF && ef[1] == 0xFF))
			continue;
		put(&w, (uint32_t)(ef[1] & 0x7F) << 8 | ef[0], 15);
		put(&w, (uint32_t)ef[3] << 8 | ef[2], 16);
	}
	return w.err ? -1 : (int)bytes_of(&w);
}

/* ------------------------------------------------------------------------
 * SSPR blocks: the preferred roaming lists (3.5.3, 3.5.5)
 * ---------------------------------------------------------------------- */

/* CRC of 3.5.5.1: x^16 + x^12 + x^5 + 1, the register all ones at the
 * start, the result complemented */
static uint16_t prl_crc(const uint8_t *data, size_t len)
{
	uint16_t r = 0xFFFF;
	size_t i;
	int j;

	for (i = 0; i < len; i++) {
		for (j = 7; j >= 0; j--) {
			unsigned int fb = ((r >> 15) ^ (data[i] >> j)) & 1;

			r = (uint16_t)(r << 1);
			if (fb)
				r ^= 0x1021;
		}
	}
	return (uint16_t)~r;
}

uint16_t ss_csim_crc16(const uint8_t *data, size_t len)
{
	return prl_crc(data, len);
}

/* The maximum size of a list in EF.MAXPRL (the extended list second),
 * bounded by the size of its EF; 0 if there is no EF */
static size_t prl_max(const struct ss_lchan *lchan, bool extended)
{
	uint8_t m[4] = { 0 };
	int size = ss_csim_ef_size(lchan, extended ? EF_EPRL : EF_PRL), n;
	size_t max;

	if (size <= 0)
		return 0;
	n = ss_csim_ef_read(lchan, false, EF_MAXPRL, m, sizeof(m));
	if (n < (extended ? 4 : 2))
		return (size_t)size;
	max = (size_t)m[extended ? 2 : 0] << 8 | m[extended ? 3 : 1];
	return max < (size_t)size ? max : (size_t)size;
}

/* The header of the list of an EF: size, identifier, the protocol revision
 * of an extended list; the dimensions block 3.5.3.1 or 3.5.3.3 */
static int prl_dimensions(const struct ss_lchan *lchan, bool extended, uint8_t *out, size_t cap)
{
	struct bits w = { .b = out, .len = cap };
	uint8_t h[12] = { 0 };
	struct bits r = { .b = h, .len = sizeof(h) };
	uint32_t size, id, rev = 1, acq, sys;

	memset(out, 0, cap);
	if (ss_csim_ef_read(lchan, false, extended ? EF_EPRL : EF_PRL, h, sizeof(h)) != sizeof(h))
		return -1;
	size = get(&r, 16);
	id = get(&r, 16);
	if (extended)
		rev = get(&r, 8);
	put(&w, (uint32_t)prl_max(lchan, extended), 16);
	put(&w, size, 16);
	put(&w, id, 16);
	if (extended)
		put(&w, rev, 8);
	/* PREF_ONLY, DEF_ROAM_IND */
	get(&r, 9);
	acq = get(&r, 9);
	if (extended && rev == 3) {
		uint32_t subnets = get(&r, 9);

		sys = get(&r, 14);
		put(&w, acq, 9);
		put(&w, subnets, 9);
		put(&w, sys, 14);
	} else {
		sys = get(&r, 14);
		put(&w, 0, 1);
		put(&w, acq, 9);
		put(&w, sys, 14);
	}
	return w.err ? -1 : (int)bytes_of(&w);
}

/* ------------------------------------------------------------------------
 * GENERIC CONFIGURATION REQUEST
 * ---------------------------------------------------------------------- */

/* CONFIGURATION REQUEST (C.S0023 4.5.5): Block ID, Block Length, Result
 * Code, Param Data */
static int configuration(struct ss_apdu *apdu, struct ss_csim_otasp *o)
{
	const uint8_t block = apdu->cmd[0];
	uint8_t *rsp = apdu->rsp;
	int len = 0, sw;

	rsp[0] = block;
	rsp[1] = 0;
	if (locked(o, apdu->lchan)) {
		rsp[2] = RC_LOCKED;
	} else if (block >= NAM_BLOCKS || (len = nam_config(apdu->lchan, block, rsp + 3, BLOCK_MAX)) < 0) {
		rsp[2] = RC_BLOCK_ID;
		len = 0;
	} else {
		rsp[1] = (uint8_t)len;
		rsp[2] = RC_OK;
		sw = crypt(o, block, false, rsp + 3, (size_t)len);
		if (sw)
			return sw;
	}
	apdu->rsp_len = 3 + (size_t)len;
	return 0;
}

/* SSPR CONFIGURATION REQUEST (C.S0023 4.5.7): Block ID, Result Code, Block
 * Length, Param Data */
static int sspr_configuration(struct ss_apdu *apdu, struct ss_csim_otasp *o)
{
	const uint8_t block = apdu->cmd[0];
	const size_t offset = (size_t)apdu->cmd[1] << 8 | apdu->cmd[2];
	uint8_t *rsp = apdu->rsp, h[2];
	size_t max = apdu->cmd[3], size, n;
	int len = 0, sw;

	rsp[0] = block;
	rsp[1] = RC_OK;
	if (locked(o, apdu->lchan)) {
		rsp[1] = RC_LOCKED;
	} else if (block == SSPR_PRL_DIM) {
		len = prl_dimensions(apdu->lchan, false, rsp + 3, 16);
	} else if (block == SSPR_EPRL_DIM) {
		/* the PRL with CUR_SSPR_P_REV 1 when there is no EF.EPRL */
		len = prl_dimensions(apdu->lchan, ss_csim_ef_size(apdu->lchan, EF_EPRL) > 0, rsp + 3, 16);
		if (ss_csim_ef_size(apdu->lchan, EF_EPRL) <= 0 && len > 0) {
			/* MAX, CUR, ID, then CUR_SSPR_P_REV 1 before the counts */
			memmove(rsp + 3 + 7, rsp + 3 + 6, 3);
			rsp[3 + 6] = 0x01;
			len++;
		}
	} else if (block == SSPR_PRL) {
		/* RESERVED, LAST_SEGMENT, SEGMENT_OFFSET, SEGMENT_SIZE,
		 * SEGMENT_DATA of EF.PRL */
		size = 0;
		if (ss_csim_ef_read(apdu->lchan, false, EF_PRL, h, 2) == 2)
			size = (size_t)h[0] << 8 | h[1];
		if ((int)size > ss_csim_ef_size(apdu->lchan, EF_PRL))
			size = 0;
		if (max > 248)
			max = 248;
		rsp[3] = 0;
		rsp[4] = (uint8_t)(offset >> 8);
		rsp[5] = (uint8_t)offset;
		rsp[6] = 0;
		len = 4;
		if (offset >= size) {
			rsp[1] = RC_SIZE;
		} else {
			n = size - offset < max ? size - offset : max;
			if (n) {
				uint8_t *tmp = SS_ALLOC_N(offset + n);
				int got;

				if (!tmp)
					return SS_SW_ERR_MEMORY;
				got = ss_csim_ef_read(apdu->lchan, false, EF_PRL, tmp, offset + n);
				if (got == (int)(offset + n))
					memcpy(rsp + 7, tmp + offset, n);
				SS_FREE(tmp);
				if (got != (int)(offset + n))
					return SS_SW_ERR_UNKNOWN;
			}
			rsp[3] = offset + n == size ? 0x01 : 0x00;
			rsp[6] = (uint8_t)n;
			len = 4 + (int)n;
		}
	} else {
		rsp[1] = RC_BLOCK_ID;
	}
	if (len < 0) {
		rsp[1] = RC_BLOCK_ID;
		len = 0;
	}
	if (rsp[1] != RC_OK && block != SSPR_PRL)
		len = 0;
	if (rsp[1] == RC_LOCKED)
		len = 0;
	rsp[2] = (uint8_t)len;
	sw = crypt(o, block, false, rsp + 3, (size_t)len);
	if (sw)
		return sw;
	apdu->rsp_len = 3 + (size_t)len;
	return 0;
}

/* GENERIC CONFIGURATION REQUEST (C.S0065 9.4.2.4): P2 '00' CONFIGURATION,
 * '01' SSPR, '02' PUZL, '03' 3GPD, '04' MMS, '05' System Tag, '06' MMSS */
int ss_csim_cmd_configuration(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	struct ss_csim_otasp *o;

	if (!c)
		return 0;
	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 > 0x06)
		return SS_SW_ERR_P1P2;
	if (apdu->hdr.p2 != 0x02 &&
	    apdu->lc != (apdu->hdr.p2 == 0x01 || apdu->hdr.p2 == 0x05 || apdu->hdr.p2 == 0x06 ? 4u : 1u))
		return SS_SW_ERR_LENGTH;
	o = session(c, apdu->lchan);
	if (!o)
		return SS_SW_ERR_MEMORY;
	if (apdu->hdr.p2 == 0x02)
		return ss_csim_puzl_configuration(apdu, o);
	if (apdu->hdr.p2 == 0x03)
		return ss_csim_3gpd_configuration(apdu, o);
	if (apdu->hdr.p2 == 0x04)
		return ss_csim_mms_configuration(apdu, o);
	if (apdu->hdr.p2 == 0x05)
		return ss_csim_tag_configuration(apdu, o);
	if (apdu->hdr.p2 == 0x06)
		return ss_csim_mmss_configuration(apdu, o);
	return apdu->hdr.p2 ? sspr_configuration(apdu, o) : configuration(apdu, o);
}

/* ------------------------------------------------------------------------
 * GENERIC DOWNLOAD REQUEST
 * ---------------------------------------------------------------------- */

/* DOWNLOAD REQUEST (C.S0023 4.5.6): Block ID, Result Code */
static uint8_t download(struct ss_csim_otasp *o, const struct ss_lchan *lchan, uint8_t block, uint8_t *data, size_t len)
{
	struct nam *nm;
	uint8_t rc, n = 0, rec[5];

	if (block >= NAM_BLOCKS)
		return RC_BLOCK_ID;
	nm = SS_ALLOC(struct nam);
	if (!nm)
		return RC_UNKNOWN;
	rc = nam_parse(block, data, len, nm);
	if (rc == RC_OK && (block == BLOCK_CDMA_ANALOG || block == BLOCK_CDMA)) {
		if (ss_csim_record_read(lchan, EF_CDMAHOME, 1, rec, sizeof(rec), &n) != 5)
			rc = RC_UNKNOWN;
		else if (nm->n_sid > n)
			rc = RC_SID_NID;
	}
	if (rc == RC_OK && block == BLOCK_MDN) {
		/* up to 15 digits in EF.MDN */
		if (ss_csim_ef_size(lchan, EF_MDN) < 11)
			rc = RC_BLOCK_ID;
		else if (nm->n_sid > 15)
			rc = RC_INVALID;
	}
	if (rc == RC_OK) {
		memcpy(o->nam[block], data, len);
		o->nam_len[block] = (uint8_t)len;
		o->nam_order[block] = ++o->order;
	}
	ss_memzero(nm, sizeof(*nm));
	SS_FREE(nm);
	return rc;
}

/* The list in the temporary memory forgotten */
static void prl_discard(struct ss_csim_otasp *o)
{
	if (o->prl)
		ss_memzero(o->prl, o->prl_cap);
	o->prl_len = 0;
	o->prl_done = false;
	o->prl_block = PRL_NONE;
}

/* SSPR DOWNLOAD REQUEST (C.S0023 4.5.8, C.S0016 3.3.1.9): the segments of a
 * list into the temporary memory, its CRC checked with the last one */
static uint8_t sspr_download(struct ss_csim_otasp *o, const struct ss_lchan *lchan, uint8_t block, const uint8_t *data,
			     size_t len)
{
	size_t offset, size, cap, total;

	if (block != 0x00 && block != 0x01)
		return RC_BLOCK_ID;
	cap = prl_max(lchan, block == 0x01);
	if (!cap)
		return RC_BLOCK_ID;
	/* RESERVED, LAST_SEGMENT, SEGMENT_OFFSET, SEGMENT_SIZE, data */
	if (len < 4 || len != 4u + data[3])
		return RC_SIZE;
	offset = (size_t)data[1] << 8 | data[2];
	size = data[3];
	if (o->prl_block != PRL_NONE && o->prl_block != block) {
		prl_discard(o);
		return RC_PRL_BLOCK_ID;
	}
	o->prl_block = block;
	if (!o->prl || o->prl_cap != cap) {
		if (o->prl) {
			ss_memzero(o->prl, o->prl_cap);
			SS_FREE(o->prl);
		}
		o->prl = SS_ALLOC_N(cap);
		o->prl_cap = o->prl ? cap : 0;
		o->prl_len = 0;
		if (!o->prl)
			return RC_UNKNOWN;
		memset(o->prl, 0, cap);
	}
	if (offset + size > cap)
		return RC_PRL_LENGTH;
	memcpy(o->prl + offset, data + 4, size);
	if (offset + size > o->prl_len)
		o->prl_len = offset + size;
	o->prl_done = false;
	if (!(data[0] & 0x01))
		return RC_OK;
	/* the last segment: PR_LIST_SIZE and PR_LIST_CRC of the whole list */
	total = offset + size;
	if (total < 4 || ((size_t)o->prl[0] << 8 | o->prl[1]) != total ||
	    prl_crc(o->prl, total - 2) != (uint16_t)(o->prl[total - 2] << 8 | o->prl[total - 1])) {
		prl_discard(o);
		return RC_CRC;
	}
	o->prl_len = total;
	o->prl_done = true;
	return RC_OK;
}

/* GENERIC DOWNLOAD REQUEST (C.S0065 9.4.2.5): P2 '00' DOWNLOAD, '01' SSPR
 * DOWNLOAD (Block ID, Block Length, Param Data), '02' to '06' as for the
 * configuration */
int ss_csim_cmd_download(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	struct ss_csim_otasp *o;
	uint8_t data[BLOCK_MAX], block;
	size_t len;
	int sw;

	if (!c)
		return 0;
	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 > 0x06)
		return SS_SW_ERR_P1P2;
	if (apdu->lc < 2 || apdu->lc != 2u + apdu->cmd[1] || apdu->cmd[1] > BLOCK_MAX)
		return SS_SW_ERR_LENGTH;
	o = session(c, apdu->lchan);
	if (!o)
		return SS_SW_ERR_MEMORY;
	block = apdu->cmd[0];
	len = apdu->cmd[1];
	memcpy(data, apdu->cmd + 2, len);
	sw = crypt(o, block, true, data, len);
	if (sw)
		return sw;
	if (apdu->hdr.p2 >= 0x02) {
		switch (apdu->hdr.p2) {
		case 0x02:
			sw = ss_csim_puzl_download(apdu, &o->puzl, block, data, len);
			break;
		case 0x03:
			sw = ss_csim_3gpd_download(apdu, o, &o->pd, block, data, len);
			break;
		case 0x04:
			sw = ss_csim_mms_download(apdu, &o->mms, block, data, len);
			break;
		case 0x05:
			sw = ss_csim_tag_download(apdu, &o->lists, block, data, len);
			break;
		default:
			sw = ss_csim_mmss_download(apdu, &o->mms, block, data, len);
		}
		ss_memzero(data, sizeof(data));
		return sw;
	}
	apdu->rsp[0] = block;
	if (apdu->hdr.p2 == 0x00) {
		apdu->rsp[1] = download(o, apdu->lchan, block, data, len);
		apdu->rsp_len = 2;
	} else {
		apdu->rsp[1] = sspr_download(o, apdu->lchan, block, data, len);
		apdu->rsp_len = 2;
		/* SEGMENT_OFFSET and SEGMENT_SIZE for the lists: those received,
		 * zero for a block identifier not supported or changed */
		if (block == 0x00 || block == 0x01) {
			bool zero = apdu->rsp[1] == RC_BLOCK_ID || apdu->rsp[1] == RC_PRL_BLOCK_ID || len < 4;

			apdu->rsp[2] = zero ? 0 : data[1];
			apdu->rsp[3] = zero ? 0 : data[2];
			apdu->rsp[4] = zero ? 0 : data[3];
			apdu->rsp_len = 5;
		}
	}
	ss_memzero(data, sizeof(data));
	return 0;
}

/* ------------------------------------------------------------------------
 * VALIDATE (C.S0016 3.3.1.10)
 * ---------------------------------------------------------------------- */

static bool bcd_valid(const uint8_t spc[3])
{
	int i;

	for (i = 0; i < 3; i++)
		if ((spc[i] >> 4) > 9 || (spc[i] & 0x0F) > 9)
			return false;
	return true;
}

static uint8_t validate(struct ss_csim_otasp *o, const struct ss_lchan *lchan, uint8_t block, const uint8_t *d,
			size_t len)
{
	uint8_t spc[3], nl;
	uint32_t auth = 0;
	bool incl;

	switch (block) {
	case VAL_VERIFY_SPC:
		if (len != 3)
			return RC_SIZE;
		if (!bcd_valid(d))
			return RC_INVALID;
		if (ss_csim_ef_read(lchan, false, EF_SPC, spc, 3) != 3)
			return RC_UNKNOWN;
		if (ss_ct_memcmp(spc, d, 3) != 0)
			return RC_SPC;
		o->sp_lock = false;
		return RC_OK;
	case VAL_CHANGE_SPC:
		if (len != 3)
			return RC_SIZE;
		if (!bcd_valid(d))
			return RC_INVALID;
		if (o->sp_lock)
			return RC_LOCKED;
		if (ss_csim_ef_read(lchan, false, EF_SPC, spc, 3) != 3)
			return RC_UNKNOWN;
		/* from the default to another value: the user's consent */
		if (!(spc[0] | spc[1] | spc[2]) && (d[0] | d[1] | d[2]) &&
		    (ef_byte(lchan, EF_OTAPASPC) & SPC_CHANGE_DENIED))
			return RC_SPC_DENIED;
		memcpy(o->spc, d, 3);
		o->temp |= T_SPC;
		return RC_OK;
	case VAL_SPASM:
		/* AUTH_OTAPA_INCL, AUTH_OTAPA, NAM_LOCK, RESERVED */
		if (!len)
			return RC_SIZE;
		incl = (d[0] & 0x80) != 0;
		if (len != (incl ? 3u : 1u))
			return RC_SIZE;
		if (incl) {
			auth = ((uint32_t)(d[0] & 0x7F) << 11) | (uint32_t)d[1] << 3 | d[2] >> 5;
			nl = (d[2] >> 4) & 0x01;
		} else {
			nl = (d[0] >> 6) & 0x01;
		}
		if (!(ef_byte(lchan, EF_NAMLOCK) & NL_NETWORK))
			return RC_BLOCK_MODE;
		if (ef_byte(lchan, EF_NAMLOCK) & NL_STATE) {
			if (!incl || !o->auth_otapa_ok || auth != o->auth_otapa)
				return RC_SPASM;
			/* NAM_LOCK_STATE '0' */
			{
				uint8_t v = ef_byte(lchan, EF_NAMLOCK) & (uint8_t)~NL_STATE;

				if (ss_csim_ef_write(lchan, false, EF_NAMLOCK, 0, &v, 1) < 0)
					return RC_UNKNOWN;
			}
		}
		o->nam_lock = nl;
		o->temp |= T_NAM_LOCK;
		return RC_OK;
	default:
		return RC_BLOCK_ID;
	}
}

/* VALIDATE (C.S0023 4.5.4): Block ID, Result Code */
int ss_csim_cmd_validate(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	struct ss_csim_otasp *o;

	if (!c)
		return 0;
	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	if (apdu->lc < 2 || apdu->lc != 2u + apdu->cmd[1])
		return SS_SW_ERR_LENGTH;
	o = session(c, apdu->lchan);
	if (!o)
		return SS_SW_ERR_MEMORY;
	apdu->rsp[0] = apdu->cmd[0];
	apdu->rsp[1] = validate(o, apdu->lchan, apdu->cmd[0], apdu->cmd + 2, apdu->cmd[1]);
	apdu->rsp_len = 2;
	return 0;
}

/* ------------------------------------------------------------------------
 * COMMIT (C.S0016 3.3.1.3, C.S0023 4.5.3)
 * ---------------------------------------------------------------------- */

/* A key into 3F00/A018 and its flag */
static int write_key(const struct ss_lchan *lchan, size_t off, const uint8_t key[16], size_t flag_off, uint8_t flag)
{
	uint8_t keys[KEYS_LEN], f;

	if (ss_csim_keys_read(lchan, keys) < 0)
		return -1;
	f = keys[flag_off] | flag;
	ss_memzero(keys, sizeof(keys));
	if (ss_csim_ef_write(lchan, true, KEYS_FID, off, key, 16) < 0)
		return -1;
	return ss_csim_ef_write(lchan, true, KEYS_FID, flag_off, &f, 1);
}

static int commit(struct ss_csim_otasp *o, const struct ss_lchan *lchan)
{
	uint8_t v;
	int i, j;

	/* the NAM blocks in the order received */
	for (i = 1; i <= o->order; i++)
		for (j = 0; j < NAM_BLOCKS; j++)
			if (o->nam_order[j] == i && nam_store(lchan, (uint8_t)j, o->nam[j], o->nam_len[j]) < 0)
				return -1;
	/* the list; the protocol revision of an extended one in EF.CSSPR */
	if (o->prl_done) {
		const uint16_t fid = o->prl_block == 0x01 ? EF_EPRL : EF_PRL;
		int size = ss_csim_ef_size(lchan, fid);

		if (size < (int)o->prl_len)
			return -1;
		memset(o->prl + o->prl_len, 0, o->prl_cap - o->prl_len);
		if (ss_csim_ef_write(lchan, false, fid, 0, o->prl, o->prl_cap) < 0)
			return -1;
		if (o->prl_block == 0x01 && o->prl_len > 4 && ss_csim_ef_size(lchan, EF_CSSPR) >= 1 &&
		    ss_csim_ef_write(lchan, false, EF_CSSPR, 0, o->prl + 4, 1) < 0)
			return -1;
	}
	if ((o->temp & T_A_KEY) && ss_csim_ef_write(lchan, true, KEYS_FID, KEYS_A_KEY, o->a_key, 8) < 0)
		return -1;
	if ((o->temp & T_SSD) && ss_csim_ef_write(lchan, true, KEYS_FID, KEYS_SSD_A, o->ssd, 16) < 0)
		return -1;
	/* a new root key: its SQN state from the start */
	if (o->temp & T_RK) {
		if (write_key(lchan, KEYS_K, o->rk, KEYS_FLAGS, FLAG_K) < 0 || ss_csim_seq_reset(lchan, false) < 0)
			return -1;
	}
	if ((o->temp & T_EHRPD) && write_key(lchan, KEYS_K_EHRPD, o->ehrpd_k, KEYS_FLAGS2, FLAG2_K_EHRPD) < 0)
		return -1;
	if ((o->temp & T_IMS) && write_key(lchan, KEYS_K_IMS, o->ims, KEYS_FLAGS2, FLAG2_K_IMS) < 0)
		return -1;
	if ((o->temp & T_BCMCS) && write_key(lchan, KEYS_K_BCMCS, o->bcmcs, KEYS_FLAGS2, FLAG2_K_BCMCS) < 0)
		return -1;
	if (o->temp & T_WLAN) {
		if (write_key(lchan, KEYS_K_WLAN, o->wlan, KEYS_FLAGS, FLAG_K_WLAN) < 0 ||
		    ss_csim_seq_reset(lchan, true) < 0)
			return -1;
	}
	/* the SPC and its status (EF.SPCS) */
	if (o->temp & T_SPC) {
		v = (o->spc[0] | o->spc[1] | o->spc[2]) ? 0x01 : 0x00;
		if (ss_csim_ef_write(lchan, false, EF_SPC, 0, o->spc, 3) < 0 ||
		    ss_csim_ef_write(lchan, false, EF_SPCS, 0, &v, 1) < 0)
			return -1;
	}
	if (ss_csim_3gpd_commit(lchan, o->pd) < 0 || ss_csim_lists_commit(lchan, o->lists) < 0 ||
	    ss_csim_puzl_commit(lchan, o->puzl) < 0 || ss_csim_mms_commit(lchan, o->mms) < 0)
		return -1;
	/* NAM_LOCK, bit 2 of EF.NAMLOCK */
	if (o->temp & T_NAM_LOCK) {
		v = (uint8_t)((ef_byte(lchan, EF_NAMLOCK) & ~NL_LOCK) | (o->nam_lock ? NL_LOCK : 0));
		if (ss_csim_ef_write(lchan, false, EF_NAMLOCK, 0, &v, 1) < 0)
			return -1;
	}
	return 0;
}

/* COMMIT: the Result Code */
int ss_csim_cmd_commit(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	struct ss_csim_otasp *o;
	uint8_t rc = RC_OK;

	if (!c)
		return 0;
	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	if (apdu->lc != 0)
		return SS_SW_ERR_LENGTH;
	o = session(c, apdu->lchan);
	if (!o)
		return SS_SW_ERR_MEMORY;
	if (locked(o, apdu->lchan)) {
		rc = RC_LOCKED;
	} else {
		if (commit(o, apdu->lchan) < 0)
			rc = RC_UNKNOWN;
		clear_temp(o);
	}
	apdu->rsp[0] = rc;
	apdu->rsp_len = 1;
	return 0;
}

/* ------------------------------------------------------------------------
 * OTAPA REQUEST (C.S0016 3.3.1.11, 3.3.7)
 * ---------------------------------------------------------------------- */

/* Start/Stop, RANDSeed, ESN/pESN, RFU; Result Code, NAM_LOCK Indicator,
 * RAND_OTAPA */
int ss_csim_cmd_otapa(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	struct ss_csim_otasp *o;
	uint8_t keys[KEYS_LEN], esn[4], ssd_auth[8], rand[4], data[3], nl;
	uint32_t s1;
	uint16_t s2;
	int i;

	if (!c)
		return 0;
	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	if (apdu->lc != 12)
		return SS_SW_ERR_LENGTH;
	o = session(c, apdu->lchan);
	if (!o)
		return SS_SW_ERR_MEMORY;
	apdu->rsp[0] = RC_OK;
	apdu->rsp[1] = 0x00;
	apdu->rsp_len = 2;
	nl = ef_byte(apdu->lchan, EF_NAMLOCK);
	/* a user-initiated session, OTAPA disabled by the user */
	if (!(nl & NL_NETWORK) || (ef_byte(apdu->lchan, EF_OTAPASPC) & OTAPA_DISABLED)) {
		apdu->rsp[0] = RC_NOT_EXPECTED;
		return 0;
	}
	if (!(apdu->cmd[0] & 0x80)) {
		/* stop: the session ends, what it received is forgotten */
		begin(o, apdu->lchan);
		o->active = false;
		return 0;
	}
	/* start: a network-initiated session, NAM_LOCK_STATE = NAM_LOCK */
	begin(o, apdu->lchan);
	o->otapa = true;
	nl = (uint8_t)((nl & ~NL_STATE) | ((nl & NL_LOCK) ? NL_STATE : 0));
	if (ss_csim_ef_write(apdu->lchan, false, EF_NAMLOCK, 0, &nl, 1) < 0)
		return SS_SW_ERR_NO_SPACE;
	if (!(nl & NL_STATE))
		return 0;
	/* RAND_OTAPA and AUTH_OTAPA: Auth_Signature with SSD_A XOR A-key,
	 * IMSI_S1 as AUTH_DATA */
	if (ss_utils_random(rand, sizeof(rand)) != 0 || ss_csim_keys_read(apdu->lchan, keys) < 0)
		return SS_SW_ERR_MEMORY;
	for (i = 0; i < 4; i++)
		rand[i] ^= apdu->cmd[1 + i];
	if (ss_csim_esn(apdu->lchan, apdu->cmd + 5, esn) < 0 || ss_csim_imsi_s(apdu->lchan, &s1, &s2) < 0) {
		ss_memzero(keys, sizeof(keys));
		apdu->rsp[0] = RC_UNKNOWN;
		return 0;
	}
	for (i = 0; i < 8; i++)
		ssd_auth[i] = keys[KEYS_SSD_A + i] ^ keys[KEYS_A_KEY + i];
	data[0] = (uint8_t)(s1 >> 16);
	data[1] = (uint8_t)(s1 >> 8);
	data[2] = (uint8_t)s1;
	o->auth_otapa = ss_cave_auth_signature(rand, esn, data, ssd_auth, NULL);
	o->auth_otapa_ok = true;
	ss_memzero(keys, sizeof(keys));
	ss_memzero(ssd_auth, sizeof(ssd_auth));
	apdu->rsp[1] = 0x01;
	memcpy(apdu->rsp + 2, rand, 4);
	apdu->rsp_len = 6;
	return 0;
}
