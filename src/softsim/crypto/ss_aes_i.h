/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Bit-sliced AES building blocks shared by ss_aes.c (encryption, key
 * expansion) and ss_aes_dec.c (decryption); see ss_aes.c for the layout.
 */

#pragma once

#include <stdint.h>
#include <string.h>
#include "ss_aes.h"

#define LANES 0xFFFFu

typedef uint32_t planes_t[8];

static inline void pack(planes_t p, const uint8_t in[16])
{
	unsigned int k, j;

	for (k = 0; k < 8; k++) {
		uint32_t w = 0;

		for (j = 0; j < 16; j++)
			w |= (uint32_t)((in[j] >> k) & 1) << j;
		p[k] = w;
	}
}

static inline void unpack(uint8_t out[16], const planes_t p)
{
	unsigned int k, j;

	for (j = 0; j < 16; j++) {
		uint8_t b = 0;

		for (k = 0; k < 8; k++)
			b |= (uint8_t)(((p[k] >> j) & 1) << k);
		out[j] = b;
	}
}

/* Reduce a product polynomial of degree <= 14 modulo
 * m(x) = x^8 + x^4 + x^3 + x + 1: x^k = x^(k-4) + x^(k-5) + x^(k-7) + x^(k-8)
 * for k >= 8. */
static inline void reduce(uint32_t p[15], planes_t out)
{
	int k;

	for (k = 14; k >= 8; k--) {
		p[k - 4] ^= p[k];
		p[k - 5] ^= p[k];
		p[k - 7] ^= p[k];
		p[k - 8] ^= p[k];
	}
	for (k = 0; k < 8; k++)
		out[k] = p[k];
}

static inline void gf_mul(planes_t out, const planes_t a, const planes_t b)
{
	uint32_t p[15] = { 0 };
	unsigned int i, j;

	for (i = 0; i < 8; i++)
		for (j = 0; j < 8; j++)
			p[i + j] ^= a[i] & b[j];
	reduce(p, out);
}

/* Squaring is linear in GF(2^8): bit i moves to x^(2i) */
static inline void gf_sq(planes_t out, const planes_t a)
{
	uint32_t p[15] = { 0 };
	unsigned int i;

	for (i = 0; i < 8; i++)
		p[2 * i] = a[i];
	reduce(p, out);
}

/* x^254 = x^-1 (0 for x = 0) */
static inline void gf_inv(planes_t out, const planes_t x)
{
	planes_t t, x3, x7, x15, x31, x63, x127;

	gf_sq(t, x); /* x^2 */
	gf_mul(x3, t, x);
	gf_sq(t, x3); /* x^6 */
	gf_mul(x7, t, x);
	gf_sq(t, x7); /* x^14 */
	gf_mul(x15, t, x);
	gf_sq(t, x15); /* x^30 */
	gf_mul(x31, t, x);
	gf_sq(t, x31); /* x^62 */
	gf_mul(x63, t, x);
	gf_sq(t, x63); /* x^126 */
	gf_mul(x127, t, x);
	gf_sq(out, x127); /* x^254 */
}

/* Rotation of the 16 lanes */
static inline uint32_t ror16(uint32_t x, unsigned int n)
{
	return ((x >> n) | (x << (16 - n))) & LANES;
}

/* Each byte takes the byte n rows further down in its column */
static inline uint32_t rot_rows(uint32_t x, unsigned int n)
{
	switch (n) {
	case 1:
		return ((x >> 1) & 0x7777) | ((x << 3) & 0x8888);
	case 2:
		return ((x >> 2) & 0x3333) | ((x << 2) & 0xCCCC);
	default:
		return ((x >> 3) & 0x1111) | ((x << 1) & 0xEEEE);
	}
}

/* Multiplication of all bytes by x ({02}) */
static inline void xtime(planes_t out, const planes_t a)
{
	uint32_t hi = a[7];

	out[7] = a[6];
	out[6] = a[5];
	out[5] = a[4];
	out[4] = a[3] ^ hi;
	out[3] = a[2] ^ hi;
	out[2] = a[1];
	out[1] = a[0] ^ hi;
	out[0] = hi;
}

/* b_r = {02}a_r + {03}a_(r+1) + a_(r+2) + a_(r+3)
 *     = {02}(a_r + a_(r+1)) + a_(r+1) + a_(r+2) + a_(r+3) */
static inline void mix_columns(planes_t s)
{
	planes_t t, xt;
	unsigned int k;

	for (k = 0; k < 8; k++)
		t[k] = s[k] ^ rot_rows(s[k], 1);
	xtime(xt, t);
	for (k = 0; k < 8; k++)
		s[k] = xt[k] ^ rot_rows(s[k], 1) ^ rot_rows(s[k], 2) ^ rot_rows(s[k], 3);
}

static inline void add_round_key(planes_t s, const uint32_t rk[8])
{
	unsigned int k;

	for (k = 0; k < 8; k++)
		s[k] ^= rk[k];
}
