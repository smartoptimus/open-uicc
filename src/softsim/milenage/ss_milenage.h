/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#pragma once

#include <stddef.h>
#include <stdint.h>
#include "ss_tuak.h"

/* MILENAGE (3GPP TS 35.206) and the USIM side of 3GPP AKA (TS 33.102). The
 * kernel E_K is AES-128 through ss_utils_aes_encrypt(), so that an external
 * crypto implementation or key loader (crypto.h, ss_crypto_extension.h) is
 * used for it as well. */

#define SS_MILENAGE_IND_LEN 5

int ss_milenage_opc(uint8_t opc[16], const uint8_t k[16], const uint8_t op[16]);
int ss_milenage_f1(const uint8_t opc[16], const uint8_t k[16], const uint8_t rand[16], const uint8_t sqn[6],
		   const uint8_t amf[2], uint8_t mac_a[8], uint8_t mac_s[8]);
int ss_milenage_f2345(const uint8_t opc[16], const uint8_t k[16], const uint8_t rand[16], uint8_t res[8],
		      uint8_t ck[16], uint8_t ik[16], uint8_t ak[6], uint8_t ak_s[6]);
int ss_milenage_gsm(const uint8_t opc[16], const uint8_t k[16], const uint8_t rand[16], uint8_t sres[4], uint8_t kc[8]);

/*! Operator chosen constants of MILENAGE (TS 35.206 4.1): c1..c5 (128 bits
 *  each) and r1..r5 (rotations in bits, 0 to 127) */
struct ss_milenage_consts {
	uint8_t c[5][16];
	uint8_t r[5];
};

/*! f1 and f2..f5 with the constants mc; NULL for those of TS 35.206 */
int ss_milenage_f1_c(const struct ss_milenage_consts *mc, const uint8_t opc[16], const uint8_t k[16],
		     const uint8_t rand[16], const uint8_t sqn[6], const uint8_t amf[2], uint8_t mac_a[8],
		     uint8_t mac_s[8]);
int ss_milenage_f2345_c(const struct ss_milenage_consts *mc, const uint8_t opc[16], const uint8_t k[16],
			const uint8_t rand[16], uint8_t res[8], uint8_t ck[16], uint8_t ik[16], uint8_t ak[6],
			uint8_t ak_s[6]);

/* Algorithm of a subscriber key */
#define SS_AKA_MILENAGE 0
#define SS_AKA_TUAK 1
/* the test algorithm of 3GPP TS 34.108 8.1.2 ("XOR"), for test equipment */
#define SS_AKA_XOR 2
/* the SHA-1 based functions of 3GPP2 S.S0055 (ss_aka3gpp2.c): K only */
#define SS_AKA_3GPP2 3
/* COMP128-1 (ss_comp128.c): K only, the GSM context only (SRES and Kc of
 * A3/A8, no AKA) */
#define SS_AKA_COMP128V1 4

/*! Subscriber key material (EF A001, for Tuak also A00B). A zeroed key is
 *  a MILENAGE key. */
struct ss_milenage_key {
	/* K: 16 bytes for MILENAGE; tuak.key_len for Tuak */
	uint8_t k[32];
	/* OPc (16 bytes) or TOPc (32), or OP / TOP if opc_is_op is set */
	uint8_t opc[32];
	int opc_is_op;
	uint8_t alg;
	/* Tuak lengths; for AKA the MAC is 8 bytes, CK and IK 16 */
	struct ss_tuak_params tuak;
	/* the test algorithm and the 3GPP2 functions: RES length in bytes (4
	 * to 16; 1 to 16 for 3GPP2) */
	uint8_t xor_res_len;
	/* laboratory option: every SQN is accepted (no freshness check) */
	int sqn_unchecked;
	/* MILENAGE with constants of the operator */
	int has_consts;
	/* GSM context: SRES derivation function #2 of 3GPP TS 55.205 (the
	 * first 32 bits of RES) in place of c2 */
	int gsm_sres2;
	struct ss_milenage_consts consts;
};

/*! SQN state of the USIM (TS 33.102 Annex C.1.2): SEQ_MS for each IND */
struct ss_milenage_seq {
	uint64_t seq[1 << SS_MILENAGE_IND_LEN];
	/* limit of the accepted jump (C.2.1), typically 2^28 */
	uint64_t delta;
	/* IND whose SEQ_MS was updated, -1 for none */
	int8_t dirty_ind;
};

/*! Result of an authentication */
struct ss_milenage_result {
	uint8_t ik[16];
	uint8_t ck[16];
	/* 8 bytes for MILENAGE, tuak.res_len (at most 16) for Tuak */
	uint8_t res[16];
	uint8_t res_len;
	/* resynchronisation token after -2 */
	uint8_t auts[14];
};

#define SS_MILENAGE_OK 0
#define SS_MILENAGE_ERROR (-1)
#define SS_MILENAGE_SYNC_FAILURE (-2)
#define SS_MILENAGE_MAC_FAILURE (-3)

/*! Whether a key can be used for AKA (algorithm and lengths) */
int ss_aka_key_valid(const struct ss_milenage_key *key);

/*! GSM context of a USIM (TS 33.102 6.8.1.2): SRES = c2(RES), Kc = c3(CK,
 *  IK) with the algorithm of the key; with MILENAGE this is GSM-MILENAGE
 *  (TS 55.205), SRES derivation function #1, or #2 with gsm_sres2. With
 *  COMP128-1 SRES and Kc of A3/A8 themselves. Outputs may be NULL */
int ss_aka_gsm(const struct ss_milenage_key *key, const uint8_t rand[16], uint8_t sres[4], uint8_t kc[8]);

int ss_milenage_usim_check(const struct ss_milenage_key *key, struct ss_milenage_seq *seq,
			   struct ss_milenage_result *res, const uint8_t rand[16], const uint8_t autn[16]);

/*! IK = f4K(RAND) with the algorithm of the key, before AUTN is checked
 *  (the MAC modification of GBA_U, TS 33.220 5.3.2); 0 or -1 */
int ss_aka_ik(const struct ss_milenage_key *key, const uint8_t rand[16], uint8_t ik[16]);
