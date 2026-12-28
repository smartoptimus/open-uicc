/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * USIM side of 3GPP AKA with MILENAGE (3GPP TS 35.206) or Tuak (TS 35.231)
 * (3GPP TS 33.102 6.3.3 and Annex C):
 *
 * 1. AK = f5(RAND), SQN = (SQN xor AK) xor AK, XMAC = f1(SQN, AMF).
 * 2. A MAC that differs from XMAC is an authentication failure; it is
 *    checked first, so that a forged AUTN never yields a resynchronisation
 *    token.
 * 3. SQN = SEQ || IND (IND of SS_MILENAGE_IND_LEN bits). SEQ_MS is the
 *    highest SEQ accepted for any IND. SQN is accepted if SEQ > SEQ_MS(IND)
 *    (C.2.2) and SEQ - SEQ_MS <= delta when SEQ > SEQ_MS (C.2.1); a SEQ below
 *    SEQ_MS is no jump, so authentication vectors may be used out of order
 *    (6.3.2).
 * 4. Otherwise AUTS = (SQN_MS xor AK*) || MAC-S with SQN_MS = SEQ_MS || IND,
 *    AK* = f5*(RAND) and MAC-S = f1*(SQN_MS, AMF = '0000') (6.3.3, 6.3.5).
 */

#include <string.h>
#include "crypto/ss_aes.h"
#include "ss_aka3gpp2.h"
#include "ss_comp128.h"
#include "ss_milenage.h"

#define IND_MASK ((1u << SS_MILENAGE_IND_LEN) - 1)

int ss_aka_key_valid(const struct ss_milenage_key *key)
{
	if (key->alg == SS_AKA_MILENAGE)
		return 1;
	if (key->alg == SS_AKA_XOR)
		return key->xor_res_len >= 4 && key->xor_res_len <= 16;
	if (key->alg == SS_AKA_3GPP2)
		return key->xor_res_len >= 1 && key->xor_res_len <= 16;
	return key->alg == SS_AKA_TUAK && ss_tuak_params_valid(&key->tuak) && key->tuak.mac_len == 8 &&
	       key->tuak.res_len <= 16 && key->tuak.ck_len == 16 && key->tuak.ik_len == 16;
}

/* OPc or TOPc of the key */
static int derive_opc(const struct ss_milenage_key *key, uint8_t opc[32])
{
	if (!ss_aka_key_valid(key))
		return -1;
	/* the test algorithm and the 3GPP2 functions have no OPc */
	if (key->alg == SS_AKA_XOR || key->alg == SS_AKA_3GPP2) {
		memset(opc, 0, 32);
		return 0;
	}
	if (!key->opc_is_op) {
		memcpy(opc, key->opc, 32);
		return 0;
	}
	if (key->alg == SS_AKA_TUAK)
		return ss_tuak_topc(opc, key->opc, key->k, &key->tuak);
	return ss_milenage_opc(opc, key->k, key->opc);
}

/* The test algorithm (TS 34.108 8.1.2.1): XDOUT = K xor RAND; f1 = f1* =
 * XDOUT[0..63] xor (SQN || AMF); RES = XDOUT[0..n-1]; CK and IK = XDOUT
 * rotated left by 8 and 16 bits; AK = AK* = XDOUT[24..71] */
static void xdout(uint8_t out[16], const uint8_t k[16], const uint8_t rand[16])
{
	unsigned int i;

	for (i = 0; i < 16; i++)
		out[i] = k[i] ^ rand[i];
}

static void xor_f1(const uint8_t k[16], const uint8_t rand[16], const uint8_t sqn[6], const uint8_t amf[2],
		   uint8_t mac[8])
{
	uint8_t x[16];
	unsigned int i;

	xdout(x, k, rand);
	for (i = 0; i < 8; i++)
		mac[i] = x[i] ^ (i < 6 ? sqn[i] : amf[i - 6]);
	ss_ct_memzero(x, sizeof(x));
}

static void xor_f2345(const struct ss_milenage_key *key, const uint8_t rand[16], uint8_t *res, uint8_t ck[16],
		      uint8_t ik[16], uint8_t ak[6], uint8_t ak_s[6])
{
	uint8_t x[16];
	unsigned int i;

	xdout(x, key->k, rand);
	if (res)
		memcpy(res, x, key->xor_res_len);
	for (i = 0; i < 16; i++) {
		if (ck)
			ck[i] = x[(i + 1) % 16];
		if (ik)
			ik[i] = x[(i + 2) % 16];
	}
	if (ak)
		memcpy(ak, x + 3, 6);
	if (ak_s)
		memcpy(ak_s, x + 3, 6);
	ss_ct_memzero(x, sizeof(x));
}

static int f1(const struct ss_milenage_key *key, const uint8_t *opc, const uint8_t rand[16], const uint8_t sqn[6],
	      const uint8_t amf[2], uint8_t mac_a[8], uint8_t mac_s[8])
{
	if (key->alg == SS_AKA_XOR) {
		if (mac_a)
			xor_f1(key->k, rand, sqn, amf, mac_a);
		if (mac_s)
			xor_f1(key->k, rand, sqn, amf, mac_s);
		return 0;
	}
	if (key->alg == SS_AKA_3GPP2) {
		ss_aka3gpp2_f1(key->k, rand, sqn, amf, mac_a, mac_s);
		return 0;
	}
	if (key->alg == SS_AKA_TUAK)
		return ss_tuak_f1(opc, key->k, &key->tuak, rand, sqn, amf, mac_a, mac_s);
	return ss_milenage_f1_c(key->has_consts ? &key->consts : NULL, opc, key->k, rand, sqn, amf, mac_a, mac_s);
}

/* res has room for 16 bytes; *res_len is set */
static int f2345(const struct ss_milenage_key *key, const uint8_t *opc, const uint8_t rand[16], uint8_t *res,
		 uint8_t *res_len, uint8_t ck[16], uint8_t ik[16], uint8_t ak[6], uint8_t ak_s[6])
{
	if (res_len)
		*res_len = key->alg == SS_AKA_TUAK			      ? key->tuak.res_len :
			   key->alg == SS_AKA_XOR || key->alg == SS_AKA_3GPP2 ? key->xor_res_len :
										8;
	if (key->alg == SS_AKA_3GPP2) {
		ss_aka3gpp2_f2345(key->k, rand, res, res ? key->xor_res_len : 0, ck, ik, ak, ak_s);
		return 0;
	}
	if (key->alg == SS_AKA_XOR) {
		xor_f2345(key, rand, res, ck, ik, ak, ak_s);
		return 0;
	}
	if (key->alg == SS_AKA_TUAK)
		return ss_tuak_f2345(opc, key->k, &key->tuak, rand, res, ck, ik, ak, ak_s);
	return ss_milenage_f2345_c(key->has_consts ? &key->consts : NULL, opc, key->k, rand, res, ck, ik, ak, ak_s);
}

int ss_aka_gsm(const struct ss_milenage_key *key, const uint8_t rand[16], uint8_t sres[4], uint8_t kc[8])
{
	uint8_t opc[32], res[16] = { 0 }, ck[16], ik[16], res_len;
	unsigned int i;
	int rc;

	/* A3/A8 of their own: no 3G functions */
	if (key->alg == SS_AKA_COMP128V1) {
		uint8_t s[4], c[8];

		ss_comp128v1(key->k, rand, s, c);
		if (sres)
			memcpy(sres, s, sizeof(s));
		if (kc)
			memcpy(kc, c, sizeof(c));
		ss_ct_memzero(s, sizeof(s));
		ss_ct_memzero(c, sizeof(c));
		return 0;
	}
	rc = derive_opc(key, opc);

	if (rc == 0)
		rc = f2345(key, opc, rand, res, &res_len, ck, ik, NULL, NULL);
	if (rc == 0) {
		/* c2: XRES padded to 128 bits, the four 32-bit words XORed
		 * (for a 64-bit RES the first two), or the first word (TS
		 * 55.205 SRES derivation function #2); c3: the halves of CK
		 * and IK XORed */
		if (sres) {
			for (i = 0; i < 4; i++)
				sres[i] = key->gsm_sres2 ? res[i] : res[i] ^ res[i + 4] ^ res[i + 8] ^ res[i + 12];
		}
		if (kc) {
			for (i = 0; i < 8; i++)
				kc[i] = ck[i] ^ ck[i + 8] ^ ik[i] ^ ik[i + 8];
		}
	}
	ss_ct_memzero(opc, sizeof(opc));
	ss_ct_memzero(res, sizeof(res));
	ss_ct_memzero(ck, sizeof(ck));
	ss_ct_memzero(ik, sizeof(ik));
	return rc < 0 ? -1 : 0;
}

static uint64_t get48(const uint8_t b[6])
{
	uint64_t v = 0;
	unsigned int i;

	for (i = 0; i < 6; i++)
		v = (v << 8) | b[i];
	return v;
}

static void put48(uint8_t b[6], uint64_t v)
{
	int i;

	for (i = 5; i >= 0; i--) {
		b[i] = v & 0xff;
		v >>= 8;
	}
}

/* A synchronisation failure: AUTS = (SQN_MS xor AK*) || MAC-S with AMF
 * '0000'; RES, CK and IK of a failed authentication are not handed out */
static int auts(const struct ss_milenage_key *key, const uint8_t *opc, const uint8_t rand[16], const uint8_t sqn_ms[6],
		struct ss_milenage_result *res)
{
	static const uint8_t amf_resync[2] = { 0x00, 0x00 };
	uint8_t ak[6];
	unsigned int i;

	f2345(key, opc, rand, NULL, NULL, NULL, NULL, NULL, ak);
	for (i = 0; i < 6; i++)
		res->auts[i] = sqn_ms[i] ^ ak[i];
	f1(key, opc, rand, sqn_ms, amf_resync, NULL, res->auts + 6);
	ss_ct_memzero(res->res, sizeof(res->res));
	ss_ct_memzero(res->ck, sizeof(res->ck));
	ss_ct_memzero(res->ik, sizeof(res->ik));
	ss_ct_memzero(ak, sizeof(ak));
	return SS_MILENAGE_SYNC_FAILURE;
}

/*! Verify RAND and AUTN.
 *  \param[inout] seq SQN state; on success SEQ_MS of the IND is updated and
 *  seq->dirty_ind names it.
 *  \param[out] res RES, CK and IK on success, AUTS on a synchronisation
 *  failure.
 *  \returns SS_MILENAGE_OK, _SYNC_FAILURE, _MAC_FAILURE or _ERROR. */
int ss_milenage_usim_check(const struct ss_milenage_key *key, struct ss_milenage_seq *seq,
			   struct ss_milenage_result *res, const uint8_t rand[16], const uint8_t autn[16])
{
	uint8_t opc[32], ak[6], sqn[6], xmac[8], sqn_ms[6];
	uint64_t seq_rx, seq_ms = 0;
	unsigned int ind, i;
	int rc = SS_MILENAGE_ERROR;

	seq->dirty_ind = -1;

	if (derive_opc(key, opc) < 0 || f2345(key, opc, rand, res->res, &res->res_len, res->ck, res->ik, ak, NULL) < 0)
		goto out;

	for (i = 0; i < 6; i++)
		sqn[i] = autn[i] ^ ak[i];

	f1(key, opc, rand, sqn, autn + 6, xmac, NULL);
	if (ss_ct_memcmp(xmac, autn + 8, sizeof(xmac)) != 0) {
		rc = SS_MILENAGE_MAC_FAILURE;
		goto out;
	}

	for (i = 0; i < (1u << SS_MILENAGE_IND_LEN); i++) {
		if (seq->seq[i] > seq_ms)
			seq_ms = seq->seq[i];
	}
	ind = get48(sqn) & IND_MASK;
	seq_rx = get48(sqn) >> SS_MILENAGE_IND_LEN;

	/* the test USIM (TS 34.108 8.1.2.2): SQN_MS is the received SQN and
	 * not checked; AMF 'FFFF' asks for a resynchronisation */
	if (key->alg == SS_AKA_XOR) {
		if (autn[6] == 0xFF && autn[7] == 0xFF) {
			rc = auts(key, opc, rand, sqn, res);
			goto out;
		}
		rc = SS_MILENAGE_OK;
		goto out;
	}
	/* laboratory option: any SQN, SEQ_MS kept up to date */
	if (key->sqn_unchecked) {
		if (seq_rx > seq->seq[ind]) {
			seq->seq[ind] = seq_rx;
			seq->dirty_ind = ind;
		}
		rc = SS_MILENAGE_OK;
		goto out;
	}

	if ((seq_rx > seq_ms && seq_rx - seq_ms > seq->delta) || seq_rx <= seq->seq[ind]) {
		/* synchronisation failure: AUTS */
		put48(sqn_ms, (seq_ms << SS_MILENAGE_IND_LEN) | ind);
		rc = auts(key, opc, rand, sqn_ms, res);
		goto out;
	}

	seq->seq[ind] = seq_rx;
	seq->dirty_ind = ind;
	rc = SS_MILENAGE_OK;

out:
	if (rc != SS_MILENAGE_OK && rc != SS_MILENAGE_SYNC_FAILURE) {
		ss_ct_memzero(res->res, sizeof(res->res));
		ss_ct_memzero(res->ck, sizeof(res->ck));
		ss_ct_memzero(res->ik, sizeof(res->ik));
	}
	ss_ct_memzero(opc, sizeof(opc));
	ss_ct_memzero(ak, sizeof(ak));
	ss_ct_memzero(sqn, sizeof(sqn));
	ss_ct_memzero(xmac, sizeof(xmac));
	return rc;
}

int ss_aka_ik(const struct ss_milenage_key *key, const uint8_t rand[16], uint8_t ik[16])
{
	uint8_t opc[32], res[16], ck[16], ak[6], res_len;
	int rc = -1;

	if (derive_opc(key, opc) == 0 && f2345(key, opc, rand, res, &res_len, ck, ik, ak, NULL) == 0)
		rc = 0;
	ss_ct_memzero(opc, sizeof(opc));
	ss_ct_memzero(res, sizeof(res));
	ss_ct_memzero(ck, sizeof(ck));
	ss_ct_memzero(ak, sizeof(ak));
	return rc;
}
