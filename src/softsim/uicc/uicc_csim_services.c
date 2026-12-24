/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The service commands of the CSIM (C.S0065-C 9.4.5, 9.4.6, 9.4.8):
 *
 * BCMCS (C.S0023-D 4.9; S.S0083-A 4.5; X.S0022-A 11.3.2): the broadcast
 * access keys (BAK) decrypted with TK from the BCMCS root key, kept in the
 * secret EF 3F00/A01B with their parameters in EF.BAKPARA (in use) and
 * EF.UpBAKPARA (delivered, not used yet); the short-term keys, the SRTP
 * session key, the authorization signature (EHMAC-SHA-1 of S.S0078) and the
 * Auth-Key of the information acquisition.
 *
 * APPLICATION AUTHENTICATION (C.S0023-D 4.10): CRAM-MD5 (RFC 2195), HTTP
 * Digest with MD5 and MD5-sess (RFC 2617), SASL DIGEST-MD5 (RFC 2831) with
 * the user name and password of the application in the secret EF
 * 3F00/A01C, as EF.AuthCapability allows them.
 *
 * LCS (S.S0110-0): S-SAFE verification and decryption, and TLS 1.0 with a
 * pre-shared key for Session-A (H-PS) and Session-B (PDE): the master
 * secret kept on the card under an index, the client's verify data, the
 * check of the server's verify data and the key block. All keys come from
 * LCS_ROOT_KEY in 3F00/A018.
 */

#include <string.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_md5.h"
#include "crypto/ss_tls_prf.h"
#include "milenage/ss_aka3gpp2.h"
#include "milenage/ss_esp.h"
#include "apdu.h"
#include "command.h"
#include "sw.h"
#include "uicc_csim_i.h"
#include "utils.h"

#define SERVICE_LCS 17
#define SERVICE_BCMCS 18
#define SERVICE_APP_AUTH 22

#define EF_BAKPARA 0x6F63
#define EF_UPBAKPARA 0x6F64
#define EF_AUTHCAP 0x6F6A
#define BAK_FID 0xA01B
#define APP_FID 0xA01C

/* ------------------------------------------------------------------------
 * TLV objects of one octet tags (C.S0023 annex B, C.S0065 annex D)
 * ---------------------------------------------------------------------- */

struct tlv_r {
	const uint8_t *d;
	size_t len, pos;
};

/* The next object, which must have the tag: its value and length */
static bool tlv_get(struct tlv_r *r, uint8_t tag, const uint8_t **v, size_t *vlen)
{
	size_t p = r->pos, l;

	if (p + 2 > r->len || r->d[p] != tag)
		return false;
	p++;
	l = r->d[p++];
	if (l == 0x81) {
		if (p + 1 > r->len)
			return false;
		l = r->d[p++];
	} else if (l == 0x82) {
		if (p + 2 > r->len)
			return false;
		l = (size_t)r->d[p] << 8 | r->d[p + 1];
		p += 2;
	} else if (l > 0x7F) {
		return false;
	}
	if (p + l > r->len)
		return false;
	*v = r->d + p;
	*vlen = l;
	r->pos = p + l;
	return true;
}

/* ------------------------------------------------------------------------
 * BCMCS: the BAKs of 3F00/A01B
 * ---------------------------------------------------------------------- */

/* A slot: state, recency, BCMCS_Flow_ID (up to 8 octets), BAK_ID (up to
 * 4), BAK_Expire (up to 8), the BAK */
#define BAK_SLOTS 8
#define SLOT_LEN 44
#define S_STATE 0
#define S_SEQ 1
#define S_FLOW 2
#define S_BAK_ID 11
#define S_EXPIRE 16
#define S_BAK 25
enum { BAK_FREE, BAK_UPDATED, BAK_CURRENT };

static const uint8_t fmk_bcmcs[4] = { 0x42, 0x43, 0x47, 0x4B };
static const uint8_t fmk_auth[4] = { 0x42, 0x49, 0x41, 0x41 };

/* BCMCS commands (P1) */
enum { BC_RETRIEVE_SK, BC_UPDATE_BAK, BC_DELETE_BAK, BC_SRTP_SK, BC_SIGNATURE, BC_AUTHENTICATION };

enum ss_command_case ss_csim_bcmcs_case(const struct ss_apdu *apdu)
{
	return apdu->hdr.p1 == BC_UPDATE_BAK || apdu->hdr.p1 == BC_DELETE_BAK ? SS_COMMAND_CASE_3 : SS_COMMAND_CASE_4;
}

static bool lv_eq(const uint8_t *lv, const uint8_t *v, size_t len)
{
	return lv[0] == len && !memcmp(lv + 1, v, len);
}

/* The slot of a flow, and of its BAK_ID: SW 9404 or 9402 without them */
static int find_bak(uint8_t slots[BAK_SLOTS][SLOT_LEN], const uint8_t *flow, size_t flow_len, const uint8_t *id,
		    size_t id_len, int *slot)
{
	bool flow_known = false;
	int i;

	for (i = 0; i < BAK_SLOTS; i++) {
		if (slots[i][S_STATE] == BAK_FREE || !lv_eq(slots[i] + S_FLOW, flow, flow_len))
			continue;
		flow_known = true;
		if (lv_eq(slots[i] + S_BAK_ID, id, id_len)) {
			*slot = i;
			return 0;
		}
	}
	return flow_known ? SS_SW_ERR_BAK_ID : SS_SW_ERR_FLOW_ID;
}

/* EF.BAKPARA (records of the BAKs in use) and EF.UpBAKPARA (cyclic, the
 * BAKs delivered but not used yet, the latest first) from the slots */
static int bak_params(const struct ss_lchan *lchan, uint8_t slots[BAK_SLOTS][SLOT_LEN])
{
	static const uint16_t fids[2] = { EF_BAKPARA, EF_UPBAKPARA };
	uint8_t rec[255], n, order[BAK_SLOTS];
	int len, i, j, k, f, count;

	for (f = 0; f < 2; f++) {
		const uint8_t state = f ? BAK_UPDATED : BAK_CURRENT;

		len = ss_csim_record_read(lchan, fids[f], 1, rec, sizeof(rec), &n);
		if (len <= 0)
			continue;
		/* the slots of the state, the latest first */
		count = 0;
		for (i = 0; i < BAK_SLOTS; i++)
			if (slots[i][S_STATE] == state)
				order[count++] = (uint8_t)i;
		for (i = 1; i < count; i++)
			for (j = i; j > 0 && slots[order[j]][S_SEQ] > slots[order[j - 1]][S_SEQ]; j--) {
				uint8_t t = order[j];

				order[j] = order[j - 1];
				order[j - 1] = t;
			}
		for (k = 0; k < n; k++) {
			size_t at = 0;

			memset(rec, 0xFF, (size_t)len);
			if (k < count) {
				const uint8_t *s = slots[order[k]];
				const size_t need = 3u + s[S_FLOW] + s[S_BAK_ID] + s[S_EXPIRE];

				if (need <= (size_t)len) {
					memcpy(rec, s + S_FLOW, 1u + s[S_FLOW]);
					at = 1u + s[S_FLOW];
					memcpy(rec + at, s + S_BAK_ID, 1u + s[S_BAK_ID]);
					at += 1u + s[S_BAK_ID];
					memcpy(rec + at, s + S_EXPIRE, 1u + s[S_EXPIRE]);
				}
			}
			if (ss_csim_record_write(lchan, fids[f], (uint8_t)(k + 1), rec, (size_t)len) < 0)
				return -1;
		}
	}
	return 0;
}

static int bak_store(const struct ss_lchan *lchan, uint8_t slots[BAK_SLOTS][SLOT_LEN])
{
	int rc = ss_csim_ef_write(lchan, true, BAK_FID, 0, &slots[0][0], BAK_SLOTS * SLOT_LEN);

	return rc < 0 ? -1 : bak_params(lchan, slots);
}

/* A BAK used for the first time: in use from now on, the one before it of
 * the flow forgotten */
static int bak_use(const struct ss_lchan *lchan, uint8_t slots[BAK_SLOTS][SLOT_LEN], int slot)
{
	int i;

	if (slots[slot][S_STATE] == BAK_CURRENT)
		return 0;
	for (i = 0; i < BAK_SLOTS; i++)
		if (i != slot && slots[i][S_STATE] == BAK_CURRENT &&
		    lv_eq(slots[i] + S_FLOW, slots[slot] + S_FLOW + 1, slots[slot][S_FLOW]))
			memset(slots[i], 0, SLOT_LEN);
	slots[slot][S_STATE] = BAK_CURRENT;
	return bak_store(lchan, slots);
}

/* SRTP session encryption key (RFC 3711 4.3 with the key derivation rate
 * zero; X.S0022-A 11.3.2): the BAK the master key, SK_RAND left-padded to
 * 112 bits the master salt; AES-CM of x * 2^16, x the salt (label 0) */
static void srtp_sk(const uint8_t bak[16], const uint8_t sk_rand[4], uint8_t out[16])
{
	struct ss_aes_ctx ctx;
	uint8_t iv[16] = { 0 };

	memcpy(iv + 10, sk_rand, 4);
	ss_aes_setkey(&ctx, bak, 16);
	ss_aes_encrypt_block(&ctx, iv, out);
	ss_aes_clear(&ctx);
}

int ss_csim_cmd_bcmcs(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	uint8_t slots[BAK_SLOTS][SLOT_LEN], keys[KEYS_LEN], k[16], x[16], seq = 0;
	struct tlv_r r = { apdu->cmd, apdu->lc, 1 };
	const uint8_t *flow, *id, *rnd, *v2;
	size_t flow_len, id_len, rnd_len, v2_len;
	int slot = -1, sw = 0, i;

	if (!c)
		return 0;
	if (apdu->hdr.p1 > BC_AUTHENTICATION || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	if (!ss_csim_service(apdu->lchan, SERVICE_BCMCS))
		return SS_SW_ERR_CONDITIONS;
	/* Service Type '01', 3GPP2 BCMCS */
	if (apdu->lc < 1 || apdu->cmd[0] != 0x01)
		return SS_SW_ERR_DATA;
	if (ss_csim_keys_read(apdu->lchan, keys) < 0)
		return SS_SW_ERR_MEMORY;
	if (apdu->hdr.p1 == BC_AUTHENTICATION) {
		struct ss_md5_ctx md5;

		/* Auth-Key (S.S0083-A 4.5.5): f3 of the root key and MD5 of
		 * the challenge (MD5 of the entity body) and RAND (the time
		 * stamp) */
		if (!tlv_get(&r, 0x82, &rnd, &rnd_len) || !tlv_get(&r, 0x88, &v2, &v2_len) || r.pos != r.len)
			sw = SS_SW_ERR_DATA;
		else if (!(keys[KEYS_FLAGS2] & FLAG2_K_BCMCS))
			sw = SS_SW_ERR_CONDITIONS;
		if (!sw) {
			ss_md5_init(&md5);
			ss_md5_update(&md5, v2, v2_len);
			ss_md5_update(&md5, rnd, rnd_len);
			ss_md5_final(&md5, x);
			ss_aka3gpp2_f3_fmk(keys + KEYS_K_BCMCS, x, fmk_auth, k);
			apdu->rsp[0] = 0x89;
			apdu->rsp[1] = 16;
			memcpy(apdu->rsp + 2, k, 16);
			apdu->rsp_len = 18;
		}
		goto end;
	}
	if (!tlv_get(&r, 0x80, &flow, &flow_len) || !tlv_get(&r, 0x81, &id, &id_len) || !flow_len || flow_len > 8 ||
	    id_len > 4) {
		sw = SS_SW_ERR_DATA;
		goto end;
	}
	if (ss_csim_ef_read(apdu->lchan, true, BAK_FID, &slots[0][0], sizeof(slots)) != (int)sizeof(slots)) {
		sw = SS_SW_ERR_MEMORY;
		goto end;
	}
	if (apdu->hdr.p1 == BC_UPDATE_BAK) {
		const uint8_t *enc;

		/* BAK_Expire, TK_RAND, the encrypted BAK */
		if (!tlv_get(&r, 0x83, &v2, &v2_len) || !tlv_get(&r, 0x82, &rnd, &rnd_len) || rnd_len != 8 ||
		    v2_len > 8 || r.len - r.pos != 16) {
			sw = SS_SW_ERR_DATA;
			goto end;
		}
		if (!(keys[KEYS_FLAGS2] & FLAG2_K_BCMCS)) {
			sw = SS_SW_ERR_CONDITIONS;
			goto end;
		}
		enc = apdu->cmd + r.pos;
		/* TK = f3(RK, TK_RAND | TK_RAND); BAK = ESP_AES(TK, TK_RAND)
		 * (S.S0083-A 4.5.2, 4.5.3.2) */
		memcpy(x, rnd, 8);
		memcpy(x + 8, rnd, 8);
		ss_aka3gpp2_f3_fmk(keys + KEYS_K_BCMCS, x, fmk_bcmcs, k);
		/* the slot of the same flow and BAK_ID, else a free one */
		if (find_bak(slots, flow, flow_len, id, id_len, &slot) != 0)
			for (i = 0; i < BAK_SLOTS && slot < 0; i++)
				if (slots[i][S_STATE] == BAK_FREE)
					slot = i;
		if (slot < 0) {
			sw = SS_SW_ERR_NO_SPACE;
			goto end;
		}
		for (i = 0; i < BAK_SLOTS; i++)
			if (slots[i][S_STATE] != BAK_FREE && slots[i][S_SEQ] > seq)
				seq = slots[i][S_SEQ];
		memset(slots[slot], 0, SLOT_LEN);
		slots[slot][S_STATE] = BAK_UPDATED;
		slots[slot][S_SEQ] = (uint8_t)(seq + 1);
		slots[slot][S_FLOW] = (uint8_t)flow_len;
		memcpy(slots[slot] + S_FLOW + 1, flow, flow_len);
		slots[slot][S_BAK_ID] = (uint8_t)id_len;
		memcpy(slots[slot] + S_BAK_ID + 1, id, id_len);
		slots[slot][S_EXPIRE] = (uint8_t)v2_len;
		memcpy(slots[slot] + S_EXPIRE + 1, v2, v2_len);
		memcpy(slots[slot] + S_BAK, enc, 16);
		ss_esp_aes(k, rnd, 8, slots[slot] + S_BAK, 0, 128);
		if (bak_store(apdu->lchan, slots) < 0)
			sw = SS_SW_ERR_MEMORY;
		goto end;
	}
	sw = find_bak(slots, flow, flow_len, id, id_len, &slot);
	if (sw)
		goto end;
	if (apdu->hdr.p1 == BC_DELETE_BAK) {
		if (r.pos != r.len) {
			sw = SS_SW_ERR_DATA;
			goto end;
		}
		memset(slots[slot], 0, SLOT_LEN);
		if (bak_store(apdu->lchan, slots) < 0)
			sw = SS_SW_ERR_MEMORY;
		goto end;
	}
	if (apdu->hdr.p1 == BC_SIGNATURE) {
		/* the authorization signature: EHMAC-SHA-1 of the time stamp
		 * with the BAK (S.S0083-A 4.3.4), 32 bits */
		if (!tlv_get(&r, 0x86, &v2, &v2_len) || r.pos != r.len || !v2_len) {
			sw = SS_SW_ERR_DATA;
			goto end;
		}
		ss_aka3gpp2_ehmac(slots[slot] + S_BAK, 16, v2, 0, 8 * v2_len, k, 4);
		apdu->rsp[0] = 0x87;
		apdu->rsp[1] = 4;
		memcpy(apdu->rsp + 2, k, 4);
		apdu->rsp_len = 6;
	} else {
		/* SK_RAND, and the Packet Index for SRTP */
		if (!tlv_get(&r, 0x82, &rnd, &rnd_len) || rnd_len != 4 ||
		    (apdu->hdr.p1 == BC_SRTP_SK && !tlv_get(&r, 0x84, &v2, &v2_len)) || r.pos != r.len) {
			sw = SS_SW_ERR_DATA;
			goto end;
		}
		if (apdu->hdr.p1 == BC_SRTP_SK) {
			srtp_sk(slots[slot] + S_BAK, rnd, k);
		} else {
			/* SK = f3(BAK, SK_RAND four times) (S.S0083-A 4.5.4.2) */
			for (i = 0; i < 4; i++)
				memcpy(x + 4 * i, rnd, 4);
			ss_aka3gpp2_f3_fmk(slots[slot] + S_BAK, x, fmk_bcmcs, k);
		}
		apdu->rsp[0] = 0x85;
		apdu->rsp[1] = 16;
		memcpy(apdu->rsp + 2, k, 16);
		apdu->rsp_len = 18;
	}
	if (bak_use(apdu->lchan, slots, slot) < 0) {
		apdu->rsp_len = 0;
		sw = SS_SW_ERR_MEMORY;
	}
end:
	ss_memzero(slots, sizeof(slots));
	ss_memzero(keys, sizeof(keys));
	ss_memzero(k, sizeof(k));
	ss_memzero(x, sizeof(x));
	return sw;
}

/* ------------------------------------------------------------------------
 * APPLICATION AUTHENTICATION
 * ---------------------------------------------------------------------- */

enum { AA_CRAM_MD5, AA_HTTP_MD5, AA_HTTP_MD5_SESS, AA_HTTP_AKA, AA_HTTP_AKA_SESS, AA_SASL_DIGEST, AA_SASL_OTP };

/* The credentials of an application in 3F00/A01C: a length and up to 31
 * octets of the user name, then of the password, 64 octets each */
#define APP_LEN 64

static const char kic_magic[] = "Digest session key to client-to-server signing key magic constant";
static const char kis_magic[] = "Digest session key to server-to-client signing key magic constant";

/* MD5 of "user:realm:password" */
static void ha1_plain(uint8_t out[16], const uint8_t *cred, const uint8_t *realm, size_t realm_len)
{
	struct ss_md5_ctx md5;

	ss_md5_init(&md5);
	ss_md5_update(&md5, cred + 1, cred[0]);
	ss_md5_update(&md5, (const uint8_t *)":", 1);
	ss_md5_update(&md5, realm, realm_len);
	ss_md5_update(&md5, (const uint8_t *)":", 1);
	ss_md5_update(&md5, cred + 33, cred[32]);
	ss_md5_final(&md5, out);
}

/* MD5 of the 16 octets, ":nonce:cnonce" */
static void ha1_sess(uint8_t out[16], const uint8_t h[16], const uint8_t *nonce, size_t nonce_len,
		     const uint8_t *cnonce, size_t cnonce_len)
{
	struct ss_md5_ctx md5;

	ss_md5_init(&md5);
	ss_md5_update(&md5, h, 16);
	ss_md5_update(&md5, (const uint8_t *)":", 1);
	ss_md5_update(&md5, nonce, nonce_len);
	ss_md5_update(&md5, (const uint8_t *)":", 1);
	ss_md5_update(&md5, cnonce, cnonce_len);
	ss_md5_final(&md5, out);
}

static void md5_magic(uint8_t out[16], const uint8_t h[16], const char *magic)
{
	struct ss_md5_ctx md5;

	ss_md5_init(&md5);
	ss_md5_update(&md5, h, 16);
	ss_md5_update(&md5, (const uint8_t *)magic, strlen(magic));
	ss_md5_final(&md5, out);
}

/* Whether EF.AuthCapability has the mechanism for the application */
static bool capable(const struct ss_lchan *lchan, uint8_t app, uint8_t mech)
{
	uint8_t rec[5], n = 0, i;

	if (mech > 7 || ss_csim_record_read(lchan, EF_AUTHCAP, 1, rec, sizeof(rec), &n) != (int)sizeof(rec))
		return false;
	for (i = 1; i <= n; i++)
		if (ss_csim_record_read(lchan, EF_AUTHCAP, i, rec, sizeof(rec), NULL) == (int)sizeof(rec) &&
		    rec[0] == app)
			return (rec[1] >> mech) & 1;
	return false;
}

/* Authentication Mechanism, Application ID, then the realm, the server
 * nonce and the client nonce with 2-octet lengths; Response Length,
 * Response, SessionKey1 and SessionKey2 with 2-octet lengths */
int ss_csim_cmd_app_auth(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	const uint8_t *d = apdu->cmd, *realm, *nonce, *cnonce;
	size_t realm_len, nonce_len, cnonce_len, p = 2, nk = 0;
	uint8_t cred[APP_LEN], resp[16], key[2][16];
	uint8_t mech, app;
	unsigned int i;

	if (!c)
		return 0;
	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	if (!ss_csim_service(apdu->lchan, SERVICE_APP_AUTH))
		return SS_SW_ERR_CONDITIONS;
	if (apdu->lc < 8)
		return SS_SW_ERR_LENGTH;
	mech = d[0];
	app = d[1];
	realm_len = (size_t)d[p] << 8 | d[p + 1];
	realm = d + p + 2;
	p += 2 + realm_len;
	if (p + 2 > apdu->lc)
		return SS_SW_ERR_LENGTH;
	nonce_len = (size_t)d[p] << 8 | d[p + 1];
	nonce = d + p + 2;
	p += 2 + nonce_len;
	if (p + 2 > apdu->lc)
		return SS_SW_ERR_LENGTH;
	cnonce_len = (size_t)d[p] << 8 | d[p + 1];
	cnonce = d + p + 2;
	p += 2 + cnonce_len;
	if (p != apdu->lc)
		return SS_SW_ERR_LENGTH;
	/* the mechanisms of EF.AuthCapability with the password of the card;
	 * not the AKA, OTP or GSSAPI ones */
	if (!capable(apdu->lchan, app, mech) || mech == AA_HTTP_AKA || mech == AA_HTTP_AKA_SESS || mech >= AA_SASL_OTP)
		return SS_SW_ERR_AUTH_2G;
	{
		/* the credentials of the application */
		uint8_t all[4 * APP_LEN];
		const int size = ss_csim_ef_read(apdu->lchan, true, APP_FID, all, sizeof(all));

		if (app >= 4 || size < (int)((app + 1u) * APP_LEN)) {
			ss_memzero(all, sizeof(all));
			return SS_SW_ERR_AUTH_2G;
		}
		memcpy(cred, all + app * APP_LEN, APP_LEN);
		ss_memzero(all, sizeof(all));
	}
	if (cred[0] > 31 || cred[32] > 31) {
		ss_memzero(cred, sizeof(cred));
		return SS_SW_ERR_AUTH_2G;
	}
	switch (mech) {
	case AA_CRAM_MD5:
		/* the digest of RFC 2195: HMAC-MD5 of the challenge */
		ss_hmac_md5(resp, cred + 33, cred[32], nonce, nonce_len);
		break;
	case AA_HTTP_MD5:
		/* H(A1) of RFC 2617 3.2.2.2 */
		ha1_plain(resp, cred, realm, realm_len);
		break;
	case AA_HTTP_MD5_SESS:
		/* H(A1) of MD5-sess, the session key */
		ha1_plain(key[0], cred, realm, realm_len);
		ha1_sess(resp, key[0], nonce, nonce_len, cnonce, cnonce_len);
		memcpy(key[0], resp, 16);
		nk = 1;
		break;
	default:
		/* DIGEST-MD5 (RFC 2831 2.1.2.1, 2.3, 2.4): H(A1) without an
		 * authorization identity, Kic and Kis */
		ha1_plain(key[0], cred, realm, realm_len);
		ha1_sess(resp, key[0], nonce, nonce_len, cnonce, cnonce_len);
		md5_magic(key[0], resp, kic_magic);
		md5_magic(key[1], resp, kis_magic);
		nk = 2;
	}
	apdu->rsp[0] = 16;
	memcpy(apdu->rsp + 1, resp, 16);
	p = 17;
	for (i = 0; i < 2; i++) {
		apdu->rsp[p] = 0;
		apdu->rsp[p + 1] = i < nk ? 16 : 0;
		p += 2;
		if (i < nk) {
			memcpy(apdu->rsp + p, key[i], 16);
			p += 16;
		}
	}
	apdu->rsp_len = p;
	ss_memzero(cred, sizeof(cred));
	ss_memzero(resp, sizeof(resp));
	ss_memzero(key, sizeof(key));
	return 0;
}

/* ------------------------------------------------------------------------
 * LCS (S.S0110-0)
 * ---------------------------------------------------------------------- */

static const uint8_t fmk_lcs[4] = { 0x00, 0x4B, 0x43, 0x52 };

#define MS_SLOTS 4
#define CHAIN_MAX 1024

struct ss_csim_lcs {
	/* TLS GENERATE MASTER SECRET in blocks */
	uint8_t *chain;
	size_t chain_len;
	int next;
	/* the master secrets by their index */
	struct {
		bool used;
		uint16_t idx;
		uint8_t ms[48];
	} ms[MS_SLOTS];
	uint16_t last_idx;
	unsigned int oldest;
};

void ss_csim_lcs_free(struct ss_csim_lcs **l)
{
	if (!*l)
		return;
	if ((*l)->chain) {
		ss_memzero((*l)->chain, CHAIN_MAX);
		SS_FREE((*l)->chain);
	}
	ss_memzero(*l, sizeof(**l));
	SS_FREE(*l);
	*l = NULL;
}

static struct ss_csim_lcs *lcs_state(struct ss_csim *c)
{
	if (!c->lcs) {
		c->lcs = SS_ALLOC(struct ss_csim_lcs);
		if (c->lcs) {
			memset(c->lcs, 0, sizeof(*c->lcs));
			c->lcs->next = -1;
		}
	}
	return c->lcs;
}

/* A key of LCS_ROOT_KEY (S.S0110 6.1): f3 of the ASCII label */
static int lcs_key(const struct ss_lchan *lchan, const char label[17], uint8_t out[16])
{
	uint8_t keys[KEYS_LEN];
	int rc = -1;

	if (ss_csim_keys_read(lchan, keys) == 0 && (keys[KEYS_FLAGS2] & FLAG2_K_LCS)) {
		ss_aka3gpp2_f3_fmk(keys + KEYS_K_LCS, (const uint8_t *)label, fmk_lcs, out);
		rc = 0;
	}
	ss_memzero(keys, sizeof(keys));
	return rc;
}

/* The service and LCS_ROOT_KEY: 0 or a status word */
static int lcs_check(const struct ss_lchan *lchan)
{
	uint8_t k[16];

	if (!ss_csim_service(lchan, SERVICE_LCS) || lcs_key(lchan, "LCS_UIM_S_SAFE_K", k) < 0)
		return SS_SW_ERR_CONDITIONS;
	ss_memzero(k, sizeof(k));
	return 0;
}

/* S-SAFE envelope: GEN_TIME, LOG_LIFE_TIME, VERSION, GOODIES_LENGTH,
 * GOODIES (ALG, RAND, PAYLOAD, MAC); LCS_S_SAFE_DATA_LEN, LCS_S_SAFE_DATA */
int ss_csim_cmd_s_safe(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	const uint8_t *e = apdu->cmd;
	uint8_t sk[16], ck[16], ik[16], mac[8], data[255 + 2];
	size_t gl, pl;
	int sw;

	if (!c)
		return 0;
	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	sw = lcs_check(apdu->lchan);
	if (sw)
		return sw;
	if (apdu->lc < 8)
		return SS_SW_ERR_LENGTH;
	gl = (size_t)e[6] << 8 | e[7];
	if (8 + gl != apdu->lc)
		return SS_SW_ERR_LENGTH;
	/* LCS_S_SAFE_VERSION 1 only */
	if (e[5] != 0x01)
		return SS_SW_ERR_CONDITIONS;
	if (gl < 26)
		return SS_SW_ERR_LENGTH;
	/* LCS_S_SAFE_MAC_ALG 1 (EHMAC-SHA-1), LCS_S_SAFE_CIPHER_ALG 0 (NULL)
	 * or 1 (ESP_AES) */
	if (e[8] != 0x01 || e[9] > 0x01)
		return SS_SW_ERR_CONDITIONS;
	pl = gl - 26;
	if (lcs_key(apdu->lchan, "LCS_UIM_S_SAFE_K", sk) < 0)
		return SS_SW_ERR_CONDITIONS;
	ss_aka3gpp2_f3_fmk(sk, e + 10, fmk_lcs, ck);
	ss_aka3gpp2_f4_fmk(sk, e + 10, fmk_lcs, ik);
	/* LCS_S_SAFE_MAC_DATA: the envelope up to RAND, PAYLOAD_LEN,
	 * PAYLOAD (S.S0110 5.2.3.1.2) */
	{
		uint8_t md[8 + 2 + 16 + 2 + 255];
		size_t ml = 0;

		memcpy(md, e, 6);
		memcpy(md + 6, e + 8, 18);
		ml = 24;
		md[ml++] = (uint8_t)(pl >> 8);
		md[ml++] = (uint8_t)pl;
		memcpy(md + ml, e + 26, pl);
		ml += pl;
		ss_aka3gpp2_ehmac(ik, 16, md, 0, 8 * ml, mac, 8);
		ss_memzero(md, sizeof(md));
	}
	if (ss_ct_memcmp(mac, e + 26 + pl, 8)) {
		sw = SS_SW_ERR_AUTH_FAILED;
		goto end;
	}
	data[0] = (uint8_t)(pl >> 8);
	data[1] = (uint8_t)pl;
	memcpy(data + 2, e + 26, pl);
	if (e[9] == 0x01)
		ss_esp_aes(ck, NULL, 0, data + 2, 0, 8 * pl);
	memcpy(apdu->rsp, data, 2 + pl);
	apdu->rsp_len = 2 + pl;
end:
	ss_memzero(sk, sizeof(sk));
	ss_memzero(ck, sizeof(ck));
	ss_memzero(ik, sizeof(ik));
	ss_memzero(data, sizeof(data));
	return sw;
}

enum ss_command_case ss_csim_tls_master_secret_case(const struct ss_apdu *apdu)
{
	/* the first and the next blocks without Le, a single or the last
	 * block with it */
	return apdu->hdr.p2 == 0x02 || apdu->hdr.p2 == 0x03 ? SS_COMMAND_CASE_4 : SS_COMMAND_CASE_3;
}

/* The master secret of the whole data: TLS Service Type, SessionType, the
 * TLVs; its index into *idx, or a status word */
static int master_secret(struct ss_csim *c, const struct ss_lchan *lchan, const uint8_t *d, size_t len, uint16_t *idx)
{
	struct ss_csim_lcs *l = c->lcs;
	struct tlv_r r = { d, len, 2 };
	const uint8_t *ver, *other, *mcr, *msr, *v;
	size_t ver_len, other_len, mcr_len, msr_len, vl;
	uint8_t psk[16], root[16], *pre, ms[48];
	unsigned int s;

	if (len < 2 || d[0] != 0x00 || (d[1] != 0x01 && d[1] != 0x02))
		return SS_SW_ERR_DATA;
	if (d[1] == 0x02) {
		/* Session-B: PSK VERSION 1, EXPIRY, RAND of 16 octets, no
		 * EXTRAS (S.S0110 5.5.1.1); LCS_UIM_PDE_TLS_PSK_KEY */
		const uint8_t *rnd, *pv;
		size_t rnd_len, pvl;

		if (!tlv_get(&r, 0x8B, &pv, &pvl) || pvl != 1 || !tlv_get(&r, 0x8C, &v, &vl) || vl != 4 ||
		    !tlv_get(&r, 0x8D, &rnd, &rnd_len) || !tlv_get(&r, 0x8E, &v, &vl))
			return SS_SW_ERR_DATA;
		if (pv[0] != 0x01 || rnd_len != 16 || vl != 0)
			return SS_SW_ERR_CONDITIONS;
		if (lcs_key(lchan, "LCS_UIM_PDE_ROOT", root) < 0)
			return SS_SW_ERR_CONDITIONS;
		ss_aka3gpp2_f3_fmk(root, rnd, fmk_lcs, psk);
		ss_memzero(root, sizeof(root));
	} else if (lcs_key(lchan, "LCS_UIM_HPS_TLS_", psk) < 0) {
		return SS_SW_ERR_CONDITIONS;
	}
	if (!tlv_get(&r, 0x80, &ver, &ver_len) || !tlv_get(&r, 0x82, &other, &other_len) ||
	    !tlv_get(&r, 0x83, &mcr, &mcr_len) || !tlv_get(&r, 0x84, &msr, &msr_len) || r.pos != r.len) {
		ss_memzero(psk, sizeof(psk));
		return SS_SW_ERR_DATA;
	}
	/* server_version { 3, 1 } */
	if (ver_len != 2 || ver[0] != 3 || ver[1] != 1) {
		ss_memzero(psk, sizeof(psk));
		return SS_SW_ERR_CONDITIONS;
	}
	/* premaster_secret = other_secret | uint16(PSK length) | PSK
	 * (S.S0110 6.3.1.2); master_secret of RFC 2246 8.1 */
	pre = SS_ALLOC_N(other_len + 18);
	if (!pre) {
		ss_memzero(psk, sizeof(psk));
		return SS_SW_ERR_MEMORY;
	}
	memcpy(pre, other, other_len);
	pre[other_len] = 0;
	pre[other_len + 1] = 16;
	memcpy(pre + other_len + 2, psk, 16);
	ss_tls10_prf(ms, sizeof(ms), pre, other_len + 18, "master secret", mcr, mcr_len, msr, msr_len);
	ss_memzero(pre, other_len + 18);
	SS_FREE(pre);
	ss_memzero(psk, sizeof(psk));
	/* a new index, the oldest secret replaced when all are used */
	for (s = 0; s < MS_SLOTS && l->ms[s].used; s++)
		;
	if (s == MS_SLOTS) {
		s = l->oldest;
		l->oldest = (l->oldest + 1) % MS_SLOTS;
	}
	l->last_idx = (uint16_t)(l->last_idx + 1 ? l->last_idx + 1 : 1);
	l->ms[s].used = true;
	l->ms[s].idx = l->last_idx;
	memcpy(l->ms[s].ms, ms, sizeof(ms));
	ss_memzero(ms, sizeof(ms));
	*idx = l->last_idx;
	return 0;
}

int ss_csim_cmd_tls_master_secret(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	struct ss_csim_lcs *l;
	const uint8_t p2 = apdu->hdr.p2;
	uint16_t idx = 0;
	int sw;

	if (!c)
		return 0;
	if (apdu->hdr.p1 != 0x00 || (p2 != 0x00 && p2 != 0x02 && p2 != 0x03 && (p2 & 0x0F) != 0x01))
		return SS_SW_ERR_P1P2;
	sw = lcs_check(apdu->lchan);
	if (sw)
		return sw;
	l = lcs_state(c);
	if (!l)
		return SS_SW_ERR_MEMORY;
	if (p2 == 0x02) {
		l->next = -1;
		sw = master_secret(c, apdu->lchan, apdu->cmd, apdu->lc, &idx);
	} else {
		/* blocks: the first ('00'), the n-th next ('n-1' in the
		 * high nibble, '1'), the last ('03') */
		if (p2 == 0x00) {
			if (!l->chain && !(l->chain = SS_ALLOC_N(CHAIN_MAX)))
				return SS_SW_ERR_MEMORY;
			l->chain_len = 0;
			l->next = 0;
		} else if (l->next < 0 || (p2 != 0x03 && (p2 >> 4) != l->next)) {
			l->next = -1;
			return SS_SW_ERR_OUT_OF_SEQUENCE;
		}
		if (l->chain_len + apdu->lc > CHAIN_MAX) {
			l->next = -1;
			return SS_SW_ERR_MEMORY;
		}
		memcpy(l->chain + l->chain_len, apdu->cmd, apdu->lc);
		l->chain_len += apdu->lc;
		if (p2 != 0x03) {
			if (p2 != 0x00)
				l->next++;
			if (l->next > 15) {
				l->next = -1;
				return SS_SW_ERR_OUT_OF_SEQUENCE;
			}
			return 0;
		}
		l->next = -1;
		sw = master_secret(c, apdu->lchan, l->chain, l->chain_len, &idx);
		ss_memzero(l->chain, CHAIN_MAX);
	}
	if (sw)
		return sw;
	apdu->rsp[0] = (uint8_t)(idx >> 8);
	apdu->rsp[1] = (uint8_t)idx;
	apdu->rsp_len = 2;
	return 0;
}

/* The master secret of TLS Master_Secret_Index, NULL if it is not kept */
static const uint8_t *ms_of(const struct ss_csim *c, const uint8_t *v, size_t vl)
{
	unsigned int s;
	uint16_t idx;

	if (!c->lcs || vl != 2)
		return NULL;
	idx = (uint16_t)(v[0] << 8 | v[1]);
	for (s = 0; s < MS_SLOTS; s++)
		if (c->lcs->ms[s].used && c->lcs->ms[s].idx == idx)
			return c->lcs->ms[s].ms;
	return NULL;
}

/* TLS Service Type, TLS Master_Secret_Index, TLS MS Verify_Digest; the
 * length and the client's verify_data (RFC 2246 7.4.9) */
int ss_csim_cmd_tls_verify_data(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	struct tlv_r r = { apdu->cmd, apdu->lc, 1 };
	const uint8_t *v, *digest, *ms;
	size_t vl, dl;
	int sw;

	if (!c)
		return 0;
	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	sw = lcs_check(apdu->lchan);
	if (sw)
		return sw;
	if (apdu->lc < 1 || apdu->cmd[0] != 0x00 || !tlv_get(&r, 0x8A, &v, &vl) || !tlv_get(&r, 0x89, &digest, &dl) ||
	    r.pos != r.len || dl > 64)
		return SS_SW_ERR_DATA;
	ms = ms_of(c, v, vl);
	if (!ms)
		return SS_SW_ERR_REF_NOT_FOUND;
	apdu->rsp[0] = 0;
	apdu->rsp[1] = 12;
	ss_tls10_prf(apdu->rsp + 2, 12, ms, 48, "client finished", digest, dl, NULL, 0);
	apdu->rsp_len = 14;
	return 0;
}

/* TLS Service Type, server_version, the index, the current client and
 * server randoms, the server's verify digest and verify data, the key
 * block length; the length and the key block (RFC 2246 6.3) */
int ss_csim_cmd_tls_key_block(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	struct tlv_r r = { apdu->cmd, apdu->lc, 1 };
	const uint8_t *ver, *v, *ccr, *csr, *digest, *vd, *ms;
	size_t ver_len, vl, ccr_len, csr_len, dl, vd_len, kl;
	uint8_t expect[12];
	int sw;

	if (!c)
		return 0;
	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	sw = lcs_check(apdu->lchan);
	if (sw)
		return sw;
	if (apdu->lc < 1 || apdu->cmd[0] != 0x00 || !tlv_get(&r, 0x80, &ver, &ver_len) || !tlv_get(&r, 0x8A, &v, &vl) ||
	    !tlv_get(&r, 0x85, &ccr, &ccr_len) || !tlv_get(&r, 0x86, &csr, &csr_len) ||
	    !tlv_get(&r, 0x87, &digest, &dl) || !tlv_get(&r, 0x88, &vd, &vd_len) || r.len - r.pos != 2 || dl > 64 ||
	    ccr_len > 32 || csr_len > 32)
		return SS_SW_ERR_DATA;
	kl = (size_t)apdu->cmd[r.pos] << 8 | apdu->cmd[r.pos + 1];
	if (ver_len != 2 || ver[0] != 3 || ver[1] != 1)
		return SS_SW_ERR_CONDITIONS;
	if (!kl || kl > 254)
		return SS_SW_ERR_DATA;
	ms = ms_of(c, v, vl);
	if (!ms)
		return SS_SW_ERR_REF_NOT_FOUND;
	ss_tls10_prf(expect, sizeof(expect), ms, 48, "server finished", digest, dl, NULL, 0);
	if (vd_len != sizeof(expect) || ss_ct_memcmp(expect, vd, sizeof(expect)))
		return SS_SW_ERR_AUTH_FAILED;
	apdu->rsp[0] = (uint8_t)(kl >> 8);
	apdu->rsp[1] = (uint8_t)kl;
	ss_tls10_prf(apdu->rsp + 2, kl, ms, 48, "key expansion", csr, csr_len, ccr, ccr_len);
	apdu->rsp_len = 2 + kl;
	return 0;
}
