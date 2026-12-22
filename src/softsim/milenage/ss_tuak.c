/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Tuak, see ss_tuak.h.
 *
 * TS 35.231 numbers the bits of every variable from the most significant
 * one (bit 0), and places each field in the 1600-bit string IN in reverse
 * bit order; IN bit i is bit i of the Keccak state, which is bit i mod 8 of
 * state byte i / 8. Reversing the bits of a byte-aligned field therefore
 * comes down to reversing its bytes. IN (6.1 to 6.5):
 *   bytes   0..31   TOP or TOPc
 *   byte    32      INSTANCE
 *   bytes  33..39   ALGONAME "TUAK1.0"
 *   bytes  40..55   RAND (zero for TOPc)
 *   bytes  56..57   AMF, 58..63 SQN (f1, f1*; else zero)
 *   bytes  64..95   K (a 128-bit K in 64..79)
 *   byte    96      '1F' (bits 768..772), byte 135 '80' (bit 1087)
 * Outputs come back the same way: TOPc from bytes 0..31, MAC and RES from
 * byte 0 on, CK from 32, IK from 64, AK from 96.
 *
 * INSTANCE (6.2, 6.4), bit 0 the most significant: b0 b1 the function
 * (f1 00, f1* 10, f2-f5 01, f5* 11), b2..b4 the length of MAC or RES, b5
 * CK of 256 bits, b6 IK of 256 bits, b7 K of 256 bits; f5* sets b2..b6 to 0.
 */

#include <errno.h>
#include <string.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_keccak.h"
#include "ss_tuak.h"

static const uint8_t algoname[7] = { 'T', 'U', 'A', 'K', '1', '.', '0' };

#define FN_F1 0x00
#define FN_F1_STAR 0x80
#define FN_F2345 0x40
#define FN_F5_STAR 0xC0

int ss_tuak_params_valid(const struct ss_tuak_params *p)
{
	return (p->key_len == 16 || p->key_len == 32) && (p->mac_len == 8 || p->mac_len == 16 || p->mac_len == 32) &&
	       (p->res_len == 4 || p->res_len == 8 || p->res_len == 16 || p->res_len == 32) &&
	       (p->ck_len == 16 || p->ck_len == 32) && (p->ik_len == 16 || p->ik_len == 32) && p->iterations >= 1;
}

/* Copy a field into IN (or out of OUT) with its bytes reversed */
static void put_reversed(uint8_t *dst, const uint8_t *src, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		dst[i] = src[len - 1 - i];
}

/* Code of a MAC or RES length in bits 2..4 of INSTANCE */
static uint8_t len_code(uint8_t len)
{
	switch (len) {
	case 4:
		return 0;
	case 8:
		return 1;
	case 16:
		return 2;
	default:
		return 4;
	}
}

/* Build IN, apply the permutation as often as asked */
static void run(uint8_t st[SS_KECCAK_STATE], const uint8_t top[32], uint8_t instance, const uint8_t *rand,
		const uint8_t *amf, const uint8_t *sqn, const uint8_t *k, const struct ss_tuak_params *p)
{
	unsigned int i;

	memset(st, 0, SS_KECCAK_STATE);
	put_reversed(st, top, 32);
	st[32] = instance;
	put_reversed(st + 33, algoname, sizeof(algoname));
	if (rand)
		put_reversed(st + 40, rand, 16);
	if (amf && sqn) {
		/* AMF in bits 448..463, SQN in 464..511, each reversed */
		put_reversed(st + 56, amf, 2);
		put_reversed(st + 58, sqn, 6);
	}
	put_reversed(st + 64, k, p->key_len);
	st[96] = 0x1F;
	st[135] = 0x80;
	for (i = 0; i < p->iterations; i++)
		ss_keccak_f1600(st);
}

int ss_tuak_topc(uint8_t topc[32], const uint8_t top[32], const uint8_t *k, const struct ss_tuak_params *p)
{
	uint8_t st[SS_KECCAK_STATE];

	if (!ss_tuak_params_valid(p))
		return -EINVAL;
	run(st, top, p->key_len == 32 ? 0x01 : 0x00, NULL, NULL, NULL, k, p);
	put_reversed(topc, st, 32);
	ss_ct_memzero(st, sizeof(st));
	return 0;
}

int ss_tuak_f1(const uint8_t topc[32], const uint8_t *k, const struct ss_tuak_params *p, const uint8_t rand[16],
	       const uint8_t sqn[6], const uint8_t amf[2], uint8_t *mac_a, uint8_t *mac_s)
{
	uint8_t st[SS_KECCAK_STATE], instance;

	if (!ss_tuak_params_valid(p))
		return -EINVAL;
	instance = (uint8_t)(len_code(p->mac_len) << 3 | (p->key_len == 32 ? 0x01 : 0x00));
	if (mac_a) {
		run(st, topc, FN_F1 | instance, rand, amf, sqn, k, p);
		put_reversed(mac_a, st, p->mac_len);
	}
	if (mac_s) {
		run(st, topc, FN_F1_STAR | instance, rand, amf, sqn, k, p);
		put_reversed(mac_s, st, p->mac_len);
	}
	ss_ct_memzero(st, sizeof(st));
	return 0;
}

int ss_tuak_f2345(const uint8_t topc[32], const uint8_t *k, const struct ss_tuak_params *p, const uint8_t rand[16],
		  uint8_t *res, uint8_t *ck, uint8_t *ik, uint8_t ak[6], uint8_t ak_s[6])
{
	uint8_t st[SS_KECCAK_STATE], instance;

	if (!ss_tuak_params_valid(p))
		return -EINVAL;
	instance = (uint8_t)(len_code(p->res_len) << 3 | (p->ck_len == 32 ? 0x04 : 0x00) |
			     (p->ik_len == 32 ? 0x02 : 0x00) | (p->key_len == 32 ? 0x01 : 0x00));
	if (res || ck || ik || ak) {
		run(st, topc, FN_F2345 | instance, rand, NULL, NULL, k, p);
		if (res)
			put_reversed(res, st, p->res_len);
		if (ck)
			put_reversed(ck, st + 32, p->ck_len);
		if (ik)
			put_reversed(ik, st + 64, p->ik_len);
		if (ak)
			put_reversed(ak, st + 96, 6);
	}
	if (ak_s) {
		/* f5* carries no output lengths, only the key length */
		run(st, topc, FN_F5_STAR | (p->key_len == 32 ? 0x01 : 0x00), rand, NULL, NULL, k, p);
		put_reversed(ak_s, st + 96, 6);
	}
	ss_ct_memzero(st, sizeof(st));
	return 0;
}
