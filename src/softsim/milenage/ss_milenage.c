/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * MILENAGE algorithm set, 3GPP TS 35.206 clause 4:
 *
 *   OPc  = OP xor E_K(OP)
 *   TEMP = E_K(RAND xor OPc)
 *   OUT1 = E_K(TEMP xor rot(IN1 xor OPc, r1) xor c1) xor OPc,
 *          IN1 = SQN || AMF || SQN || AMF
 *   OUTi = E_K(rot(TEMP xor OPc, ri) xor ci) xor OPc, i = 2..5
 *
 * with r1..r5 = 64, 0, 32, 64, 96 bits and c1..c5 = 0, 1, 2, 4, 8 (in the
 * last byte), or constants the operator chose (4.1, ss_milenage_*_c()). f1 = OUT1[0..63], f1* = OUT1[64..127], f5 = OUT2[0..47],
 * f2 = OUT2[64..127], f3 = OUT3, f4 = OUT4, f5* = OUT5[0..47].
 *
 * GSM values from the UMTS ones (TS 33.102 6.8.1.2): SRES = c2(RES) =
 * RES[0..31] xor RES[32..63], Kc = c3(CK, IK) = CK1 xor CK2 xor IK1 xor IK2
 * (64 bit halves).
 */

#include <string.h>
#include <open-uicc/softsim/crypto.h>
#include "crypto/ss_aes.h"
#include "ss_milenage.h"

/* E_K: one AES-128 block (CBC with a zero IV over one block is ECB) */
static void e_k(const uint8_t k[16], const uint8_t in[16], uint8_t out[16])
{
	uint8_t buf[16];

	memcpy(buf, in, 16);
	ss_utils_aes_encrypt(buf, sizeof(buf), k, 16);
	memcpy(out, buf, 16);
	ss_ct_memzero(buf, sizeof(buf));
}

/* Left rotation of a 128 bit value by any number of bits */
static void rot(uint8_t out[16], const uint8_t in[16], unsigned int bits)
{
	unsigned int i, n = (bits % 128) / 8, b = bits % 8;

	for (i = 0; i < 16; i++) {
		out[i] = in[(i + n) % 16];
		if (b)
			out[i] = (uint8_t)(out[i] << b | in[(i + n + 1) % 16] >> (8 - b));
	}
}

/* The constants of TS 35.206 4.1 */
static const struct ss_milenage_consts std_consts = {
	.c = { { 0 },
	       { [15] = 0x01 },
	       { [15] = 0x02 },
	       { [15] = 0x04 },
	       { [15] = 0x08 } },
	.r = { 64, 0, 32, 64, 96 },
};

static void xor16(uint8_t *out, const uint8_t *a, const uint8_t *b)
{
	unsigned int i;

	for (i = 0; i < 16; i++)
		out[i] = a[i] ^ b[i];
}

/*! OPc from OP */
int ss_milenage_opc(uint8_t opc[16], const uint8_t k[16], const uint8_t op[16])
{
	uint8_t t[16];

	e_k(k, op, t);
	xor16(opc, t, op);
	ss_ct_memzero(t, sizeof(t));
	return 0;
}

static void temp_value(uint8_t temp[16], const uint8_t opc[16], const uint8_t k[16], const uint8_t rand[16])
{
	uint8_t t[16];

	xor16(t, rand, opc);
	e_k(k, t, temp);
	ss_ct_memzero(t, sizeof(t));
}

/*! f1 and f1*: network and resynchronisation authentication codes.
 *  mac_a or mac_s may be NULL. */
int ss_milenage_f1(const uint8_t opc[16], const uint8_t k[16], const uint8_t rand[16], const uint8_t sqn[6],
		   const uint8_t amf[2], uint8_t mac_a[8], uint8_t mac_s[8])
{
	return ss_milenage_f1_c(NULL, opc, k, rand, sqn, amf, mac_a, mac_s);
}

int ss_milenage_f1_c(const struct ss_milenage_consts *mc, const uint8_t opc[16], const uint8_t k[16],
		     const uint8_t rand[16], const uint8_t sqn[6], const uint8_t amf[2], uint8_t mac_a[8],
		     uint8_t mac_s[8])
{
	uint8_t temp[16], in1[16], t[16], out1[16];

	if (!mc)
		mc = &std_consts;
	temp_value(temp, opc, k, rand);

	memcpy(in1, sqn, 6);
	memcpy(in1 + 6, amf, 2);
	memcpy(in1 + 8, sqn, 6);
	memcpy(in1 + 14, amf, 2);

	xor16(t, in1, opc);
	rot(out1, t, mc->r[0]);
	xor16(t, out1, temp);
	xor16(t, t, mc->c[0]);
	e_k(k, t, out1);
	xor16(out1, out1, opc);

	if (mac_a)
		memcpy(mac_a, out1, 8);
	if (mac_s)
		memcpy(mac_s, out1 + 8, 8);

	ss_ct_memzero(temp, sizeof(temp));
	ss_ct_memzero(in1, sizeof(in1));
	ss_ct_memzero(t, sizeof(t));
	ss_ct_memzero(out1, sizeof(out1));
	return 0;
}

/* OUTi for i = 2..5 */
static void out_i(uint8_t out[16], const uint8_t temp_opc[16], const uint8_t opc[16], const uint8_t k[16],
		  unsigned int r, const uint8_t c[16])
{
	uint8_t t[16];

	rot(t, temp_opc, r);
	xor16(t, t, c);
	e_k(k, t, out);
	xor16(out, out, opc);
	ss_ct_memzero(t, sizeof(t));
}

/*! f2 (RES), f3 (CK), f4 (IK), f5 (AK) and f5* (AK for resynchronisation).
 *  Each output may be NULL. */
int ss_milenage_f2345(const uint8_t opc[16], const uint8_t k[16], const uint8_t rand[16], uint8_t res[8],
		      uint8_t ck[16], uint8_t ik[16], uint8_t ak[6], uint8_t ak_s[6])
{
	return ss_milenage_f2345_c(NULL, opc, k, rand, res, ck, ik, ak, ak_s);
}

int ss_milenage_f2345_c(const struct ss_milenage_consts *mc, const uint8_t opc[16], const uint8_t k[16],
			const uint8_t rand[16], uint8_t res[8], uint8_t ck[16], uint8_t ik[16], uint8_t ak[6],
			uint8_t ak_s[6])
{
	uint8_t temp[16], temp_opc[16], out[16];

	if (!mc)
		mc = &std_consts;
	temp_value(temp, opc, k, rand);
	xor16(temp_opc, temp, opc);

	if (res || ak) {
		out_i(out, temp_opc, opc, k, mc->r[1], mc->c[1]);
		if (ak)
			memcpy(ak, out, 6);
		if (res)
			memcpy(res, out + 8, 8);
	}
	if (ck)
		out_i(ck, temp_opc, opc, k, mc->r[2], mc->c[2]);
	if (ik)
		out_i(ik, temp_opc, opc, k, mc->r[3], mc->c[3]);
	if (ak_s) {
		out_i(out, temp_opc, opc, k, mc->r[4], mc->c[4]);
		memcpy(ak_s, out, 6);
	}

	ss_ct_memzero(temp, sizeof(temp));
	ss_ct_memzero(temp_opc, sizeof(temp_opc));
	ss_ct_memzero(out, sizeof(out));
	return 0;
}

/*! GSM authentication with MILENAGE: SRES and Kc (either may be NULL) */
int ss_milenage_gsm(const uint8_t opc[16], const uint8_t k[16], const uint8_t rand[16], uint8_t sres[4], uint8_t kc[8])
{
	uint8_t res[8], ck[16], ik[16];
	unsigned int i;

	ss_milenage_f2345(opc, k, rand, res, ck, ik, NULL, NULL);
	if (sres) {
		for (i = 0; i < 4; i++)
			sres[i] = res[i] ^ res[i + 4];
	}
	if (kc) {
		for (i = 0; i < 8; i++)
			kc[i] = ck[i] ^ ck[i + 8] ^ ik[i] ^ ik[i + 8];
	}
	ss_ct_memzero(res, sizeof(res));
	ss_ct_memzero(ck, sizeof(ck));
	ss_ct_memzero(ik, sizeof(ik));
	return 0;
}
