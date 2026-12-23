/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * DES (FIPS 46-3, the DEA of ISO 16609) and Triple DES (TDEA, NIST SP
 * 800-67: encrypt with K1, decrypt with K2, encrypt with K3; K3 = K1 for
 * two keys), see ss_des.h.
 *
 * The permutations are done bit by bit from the tables of FIPS 46-3 (bit 1
 * is the most significant bit of the first byte). The S-boxes are read
 * without a secret-dependent memory address: each lookup goes through all
 * 64 entries and keeps the wanted one with a mask, so the time does not
 * depend on the key or the data.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "ss_des.h"

/* Initial permutation */
static const uint8_t ip[64] = {
	58, 50, 42, 34, 26, 18, 10, 2,	60, 52, 44, 36, 28, 20, 12, 4,	62, 54, 46, 38, 30, 22,
	14, 6,	64, 56, 48, 40, 32, 24, 16, 8,	57, 49, 41, 33, 25, 17, 9,  1,	59, 51, 43, 35,
	27, 19, 11, 3,	61, 53, 45, 37, 29, 21, 13, 5,	63, 55, 47, 39, 31, 23, 15, 7,
};

/* Final permutation (the inverse of ip) */
static const uint8_t fp[64] = {
	40, 8,	48, 16, 56, 24, 64, 32, 39, 7,	47, 15, 55, 23, 63, 31, 38, 6,	46, 14, 54, 22,
	62, 30, 37, 5,	45, 13, 53, 21, 61, 29, 36, 4,	44, 12, 52, 20, 60, 28, 35, 3,	43, 11,
	51, 19, 59, 27, 34, 2,	42, 10, 50, 18, 58, 26, 33, 1,	41, 9,	49, 17, 57, 25,
};

/* Expansion of the 32-bit half to 48 bits */
static const uint8_t e[48] = {
	32, 1,	2,  3,	4,  5,	4,  5,	6,  7,	8,  9,	8,  9,	10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
	16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
};

/* Permutation of the S-box output */
static const uint8_t p[32] = {
	16, 7, 20, 21, 29, 12, 28, 17, 1,  15, 23, 26, 5,  18, 31, 10,
	2,  8, 24, 14, 32, 27, 3,  9,  19, 13, 30, 6,  22, 11, 4,  25,
};

/* Permuted choice 1: 56 key bits out of 64 (the parity bits are left) */
static const uint8_t pc1[56] = {
	57, 49, 41, 33, 25, 17, 9,  1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
	63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
};

/* Permuted choice 2: 48 bits of the 56 for a round key */
static const uint8_t pc2[48] = {
	14, 17, 11, 24, 1,  5,	3,  28, 15, 6,	21, 10, 23, 19, 12, 4,	26, 8,	16, 7,	27, 20, 13, 2,
	41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
};

/* Left shifts of the two key halves before each round */
static const uint8_t shifts[16] = { 1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1 };

/* S-boxes S1..S8, each 4 rows of 16 */
static const uint8_t sbox[8][64] = {
	{ 14, 4,  13, 1, 2,  15, 11, 8, 3, 10, 6, 12, 5,  9,  0,  7,  0,  15, 7,  4,  14, 2,
	  13, 1,  10, 6, 12, 11, 9,  5, 3, 8,  4, 1,  14, 8,  13, 6,  2,  11, 15, 12, 9,  7,
	  3,  10, 5,  0, 15, 12, 8,  2, 4, 9,  1, 7,  5,  11, 3,  14, 10, 0,  6,  13 },
	{ 15, 1,  8,  14, 6,  11, 3,  4, 9,  7,	 2, 13, 12, 0,	5,  10, 3,  13, 4,  7, 15, 2,
	  8,  14, 12, 0,  1,  10, 6,  9, 11, 5,	 0, 14, 7,  11, 10, 4,	13, 1,	5,  8, 12, 6,
	  9,  3,  2,  15, 13, 8,  10, 1, 3,  15, 4, 2,	11, 6,	7,  12, 0,  5,	14, 9 },
	{ 10, 0,  9,  14, 6, 3,	 15, 5,	 1,  13, 12, 7, 11, 4,	2,  8,	13, 7, 0,  9, 3, 4,
	  6,  10, 2,  8,  5, 14, 12, 11, 15, 1,	 13, 6, 4,  9,	8,  15, 3,  0, 11, 1, 2, 12,
	  5,  10, 14, 7,  1, 10, 13, 0,	 6,  9,	 8,  7, 4,  15, 14, 3,	11, 5, 2,  12 },
	{ 7, 13, 14, 3, 0, 6,  9, 10, 1,  2, 8,	 5, 11, 12, 4,	15, 13, 8,  11, 5, 6, 15,
	  0, 3,	 4,  7, 2, 12, 1, 10, 14, 9, 10, 6, 9,	0,  12, 11, 7,	13, 15, 1, 3, 14,
	  5, 2,	 8,  4, 3, 15, 0, 6,  10, 1, 13, 8, 9,	4,  5,	11, 12, 7,  2,	14 },
	{ 2,  12, 4, 1,	 7,  10, 11, 6, 8, 5,  3, 15, 13, 0,  14, 9,  14, 11, 2,  12, 4,  7,
	  13, 1,  5, 0,	 15, 10, 3,  9, 8, 6,  4, 2,  1,  11, 10, 13, 7,  8,  15, 9,  12, 5,
	  6,  3,  0, 14, 11, 8,	 12, 7, 1, 14, 2, 13, 6,  15, 0,  9,  10, 4,  5,  3 },
	{ 12, 1,  10, 15, 9,  2,  6, 8,	 0, 13, 3,  4,	14, 7,	5, 11, 10, 15, 4, 2, 7, 12,
	  9,  5,  6,  1,  13, 14, 0, 11, 3, 8,	9,  14, 15, 5,	2, 8,  12, 3,  7, 0, 4, 10,
	  1,  13, 11, 6,  4,  3,  2, 12, 9, 5,	15, 10, 11, 14, 1, 7,  6,  0,  8, 13 },
	{ 4, 11, 2,  14, 15, 0,	 8,  13, 3, 12, 9,  7, 5,  10, 6,  1,  13, 0,  11, 7,  4, 9,
	  1, 10, 14, 3,	 5,  12, 2,  15, 8, 6,	1,  4, 11, 13, 12, 3,  7,  14, 10, 15, 6, 8,
	  0, 5,	 9,  2,	 6,  11, 13, 8,	 1, 4,	10, 7, 9,  5,  0,  15, 14, 2,  3,  12 },
	{ 13, 2, 8,  4, 6, 15, 11, 1,  10, 9,  3, 14, 5,  0,  12, 7,  1,  15, 13, 8, 10, 3,
	  7,  4, 12, 5, 6, 11, 0,  14, 9,  2,  7, 11, 4,  1,  9,  12, 14, 2,  0,  6, 10, 13,
	  15, 3, 5,  8, 2, 1,  14, 7,  4,  10, 8, 13, 15, 12, 9,  0,  3,  5,  6,  11 },
};

/* out bit i (1 = the most significant of in_bits) = in bit table[i] */
static uint64_t permute(uint64_t in, unsigned int in_bits, const uint8_t *table, unsigned int out_bits)
{
	uint64_t out = 0;

	for (unsigned int i = 0; i < out_bits; i++)
		out = (out << 1) | ((in >> (in_bits - table[i])) & 1);
	return out;
}

/* S-box s at index i (0..63), reading every entry */
static uint32_t sbox_ct(unsigned int s, uint32_t i)
{
	uint32_t out = 0;

	for (uint32_t k = 0; k < 64; k++) {
		/* mask is all ones when k == i, else zero */
		uint32_t mask = ((k ^ i) - 1u) >> 8;

		out |= sbox[s][k] & mask;
	}
	return out & 0x0f;
}

/* The S-box input of 6 bits b1..b6 selects row b1b6 and column b2..b5;
 * the table above is row major, so the index is row * 16 + column */
static uint32_t f(uint32_t r, uint64_t k)
{
	uint64_t x = permute(r, 32, e, 48) ^ k;
	uint32_t out = 0;

	for (unsigned int s = 0; s < 8; s++) {
		uint32_t six = (uint32_t)(x >> (42 - 6 * s)) & 0x3f;
		uint32_t row = ((six >> 4) & 2) | (six & 1);
		uint32_t col = (six >> 1) & 0x0f;

		out = (out << 4) | sbox_ct(s, row * 16 + col);
	}
	return (uint32_t)permute(out, 32, p, 32);
}

static uint64_t load64(const uint8_t *b)
{
	uint64_t v = 0;

	for (int i = 0; i < 8; i++)
		v = (v << 8) | b[i];
	return v;
}

static void store64(uint8_t *b, uint64_t v)
{
	for (int i = 7; i >= 0; i--) {
		b[i] = (uint8_t)v;
		v >>= 8;
	}
}

void ss_des_setkey(struct ss_des_key *ks, const uint8_t key[8])
{
	uint64_t cd = permute(load64(key), 64, pc1, 56);
	uint32_t c = (uint32_t)(cd >> 28) & 0x0fffffff, d = (uint32_t)cd & 0x0fffffff;

	for (int round = 0; round < 16; round++) {
		for (int n = 0; n < shifts[round]; n++) {
			c = ((c << 1) | (c >> 27)) & 0x0fffffff;
			d = ((d << 1) | (d >> 27)) & 0x0fffffff;
		}
		ks->k[round] = permute(((uint64_t)c << 28) | d, 56, pc2, 48);
	}
}

void ss_des_block(const struct ss_des_key *ks, bool decrypt, const uint8_t in[8], uint8_t out[8])
{
	uint64_t x = permute(load64(in), 64, ip, 64);
	uint32_t l = (uint32_t)(x >> 32), r = (uint32_t)x;

	for (int round = 0; round < 16; round++) {
		uint32_t t = r;

		r = l ^ f(r, ks->k[decrypt ? 15 - round : round]);
		l = t;
	}
	/* the halves are swapped before the final permutation */
	store64(out, permute(((uint64_t)r << 32) | l, 64, fp, 64));
}

int ss_tdes_setkey(struct ss_tdes_key *ks, const uint8_t *key, size_t key_len)
{
	if (key_len != 8 && key_len != 16 && key_len != 24)
		return -1;
	ks->single = key_len == 8;
	ss_des_setkey(&ks->k[0], key);
	ss_des_setkey(&ks->k[1], key_len >= 16 ? key + 8 : key);
	ss_des_setkey(&ks->k[2], key_len == 24 ? key + 16 : key);
	return 0;
}

void ss_tdes_block(const struct ss_tdes_key *ks, bool decrypt, const uint8_t in[8], uint8_t out[8])
{
	uint8_t t[8];

	if (ks->single) {
		ss_des_block(&ks->k[0], decrypt, in, out);
		return;
	}
	if (!decrypt) {
		ss_des_block(&ks->k[0], false, in, t);
		ss_des_block(&ks->k[1], true, t, t);
		ss_des_block(&ks->k[2], false, t, out);
	} else {
		ss_des_block(&ks->k[2], true, in, t);
		ss_des_block(&ks->k[1], false, t, t);
		ss_des_block(&ks->k[0], true, t, out);
	}
	memset(t, 0, sizeof(t));
}

void ss_tdes_cbc(const struct ss_tdes_key *ks, bool decrypt, uint8_t iv[8], uint8_t *buf, size_t len)
{
	uint8_t t[8];

	for (size_t pos = 0; pos + 8 <= len; pos += 8) {
		uint8_t *b = buf + pos;

		if (!decrypt) {
			for (int i = 0; i < 8; i++)
				b[i] ^= iv[i];
			ss_tdes_block(ks, false, b, b);
			memcpy(iv, b, 8);
		} else {
			memcpy(t, b, 8);
			ss_tdes_block(ks, true, b, b);
			for (int i = 0; i < 8; i++)
				b[i] ^= iv[i];
			memcpy(iv, t, 8);
		}
	}
	memset(t, 0, sizeof(t));
}

void ss_tdes_ecb(const struct ss_tdes_key *ks, bool decrypt, uint8_t *buf, size_t len)
{
	for (size_t pos = 0; pos + 8 <= len; pos += 8)
		ss_tdes_block(ks, decrypt, buf + pos, buf + pos);
}

void ss_tdes_wipe(struct ss_tdes_key *ks)
{
	volatile uint8_t *v = (volatile uint8_t *)ks;

	for (size_t i = 0; i < sizeof(*ks); i++)
		v[i] = 0;
}
