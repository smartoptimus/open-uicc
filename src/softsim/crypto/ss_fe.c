/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Montgomery arithmetic modulo a prime below 2^256, see ss_fe.h.
 */

#include <string.h>
#include "ss_fe.h"

/* 2^255 - 19 (RFC 7748) */
const struct ss_field ss_field_25519 = {
	.p = { { 0xffffffed, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0x7fffffff } },
	.n0 = 0x286bca1b,
	.rr = { { 0x000005a4, 0, 0, 0, 0, 0, 0, 0 } },
};

/* 2^256 - 2^224 + 2^192 + 2^96 - 1 (SEC 2 secp256r1) */
const struct ss_field ss_field_p256 = {
	.p = { { 0xffffffff, 0xffffffff, 0xffffffff, 0x00000000, 0x00000000, 0x00000000, 0x00000001, 0xffffffff } },
	.n0 = 0x00000001,
	.rr = { { 0x00000003, 0x00000000, 0xffffffff, 0xfffffffb, 0xfffffffe, 0xffffffff, 0xfffffffd, 0x00000004 } },
};

/* r = a - b over 256 bits; returns the borrow (0 or 1) */
static uint32_t sub_raw(uint32_t r[SS_FE_LIMBS], const uint32_t a[SS_FE_LIMBS], const uint32_t b[SS_FE_LIMBS])
{
	uint64_t d;
	uint32_t borrow = 0;
	unsigned int i;

	for (i = 0; i < SS_FE_LIMBS; i++) {
		d = (uint64_t)a[i] - b[i] - borrow;
		r[i] = (uint32_t)d;
		borrow = (uint32_t)(d >> 63);
	}
	return borrow;
}

/* r = mask ? b : a */
static void select(uint32_t r[SS_FE_LIMBS], const uint32_t a[SS_FE_LIMBS], const uint32_t b[SS_FE_LIMBS], uint32_t mask)
{
	unsigned int i;

	for (i = 0; i < SS_FE_LIMBS; i++)
		r[i] = (a[i] & ~mask) | (b[i] & mask);
}

void ss_fe_add(ss_fe *r, const ss_fe *a, const ss_fe *b, const struct ss_field *f)
{
	uint32_t sum[SS_FE_LIMBS], diff[SS_FE_LIMBS], carry = 0, borrow;
	uint64_t s;
	unsigned int i;

	for (i = 0; i < SS_FE_LIMBS; i++) {
		s = (uint64_t)a->v[i] + b->v[i] + carry;
		sum[i] = (uint32_t)s;
		carry = (uint32_t)(s >> 32);
	}
	borrow = sub_raw(diff, sum, f->p.v);
	/* the difference is right when the sum overflowed or is >= p */
	select(r->v, sum, diff, 0u - (carry | (borrow ^ 1)));
}

void ss_fe_sub(ss_fe *r, const ss_fe *a, const ss_fe *b, const struct ss_field *f)
{
	uint32_t diff[SS_FE_LIMBS], mask;
	uint64_t s;
	uint32_t carry = 0;
	unsigned int i;

	mask = 0u - sub_raw(diff, a->v, b->v);
	/* add p back when it went below 0 */
	for (i = 0; i < SS_FE_LIMBS; i++) {
		s = (uint64_t)diff[i] + (f->p.v[i] & mask) + carry;
		r->v[i] = (uint32_t)s;
		carry = (uint32_t)(s >> 32);
	}
}

void ss_fe_mul(ss_fe *r, const ss_fe *a, const ss_fe *b, const struct ss_field *f)
{
	/* CIOS (coarsely integrated operand scanning) */
	uint32_t t[SS_FE_LIMBS + 2], m, diff[SS_FE_LIMBS], borrow;
	uint64_t acc;
	unsigned int i, j;

	memset(t, 0, sizeof(t));
	for (i = 0; i < SS_FE_LIMBS; i++) {
		acc = 0;
		for (j = 0; j < SS_FE_LIMBS; j++) {
			acc += (uint64_t)a->v[j] * b->v[i] + t[j];
			t[j] = (uint32_t)acc;
			acc >>= 32;
		}
		acc += t[SS_FE_LIMBS];
		t[SS_FE_LIMBS] = (uint32_t)acc;
		t[SS_FE_LIMBS + 1] = (uint32_t)(acc >> 32);

		m = t[0] * f->n0;
		acc = (uint64_t)m * f->p.v[0] + t[0];
		acc >>= 32;
		for (j = 1; j < SS_FE_LIMBS; j++) {
			acc += (uint64_t)m * f->p.v[j] + t[j];
			t[j - 1] = (uint32_t)acc;
			acc >>= 32;
		}
		acc += t[SS_FE_LIMBS];
		t[SS_FE_LIMBS - 1] = (uint32_t)acc;
		t[SS_FE_LIMBS] = t[SS_FE_LIMBS + 1] + (uint32_t)(acc >> 32);
	}
	/* t < 2p: subtract p once if t >= p */
	borrow = sub_raw(diff, t, f->p.v);
	select(r->v, t, diff, 0u - (t[SS_FE_LIMBS] | (borrow ^ 1)));
	memset(t, 0, sizeof(t));
}

void ss_fe_to_mont(ss_fe *r, const ss_fe *a, const struct ss_field *f)
{
	ss_fe_mul(r, a, &f->rr, f);
}

void ss_fe_from_mont(ss_fe *r, const ss_fe *a, const struct ss_field *f)
{
	const ss_fe one = { { 1 } };

	ss_fe_mul(r, a, &one, f);
}

void ss_fe_pow(ss_fe *r, const ss_fe *a, const uint8_t e[32], const struct ss_field *f)
{
	const ss_fe one = { { 1 } };
	ss_fe acc, base = *a;
	int i;

	ss_fe_to_mont(&acc, &one, f);
	for (i = 0; i < 256; i++) {
		ss_fe_mul(&acc, &acc, &acc, f);
		if ((e[i / 8] >> (7 - i % 8)) & 1)
			ss_fe_mul(&acc, &acc, &base, f);
	}
	*r = acc;
}

void ss_fe_inv(ss_fe *r, const ss_fe *a, const struct ss_field *f)
{
	uint8_t e[32];
	ss_fe two = { { 2 } };

	/* p - 2, public */
	sub_raw(two.v, f->p.v, two.v);
	ss_fe_to_be(e, &two);
	ss_fe_pow(r, a, e, f);
}

void ss_fe_cswap(ss_fe *a, ss_fe *b, uint32_t bit)
{
	uint32_t mask = 0u - (bit & 1), t;
	unsigned int i;

	for (i = 0; i < SS_FE_LIMBS; i++) {
		t = mask & (a->v[i] ^ b->v[i]);
		a->v[i] ^= t;
		b->v[i] ^= t;
	}
}

uint32_t ss_fe_eq(const ss_fe *a, const ss_fe *b)
{
	uint32_t diff = 0;
	unsigned int i;

	for (i = 0; i < SS_FE_LIMBS; i++)
		diff |= a->v[i] ^ b->v[i];
	/* 0 -> all ones, else 0 */
	return ((diff | (0u - diff)) >> 31) - 1;
}

void ss_fe_reduce_once(ss_fe *a, const struct ss_field *f)
{
	uint32_t diff[SS_FE_LIMBS], borrow = sub_raw(diff, a->v, f->p.v);

	select(a->v, a->v, diff, borrow - 1);
}

void ss_fe_from_be(ss_fe *r, const uint8_t in[32])
{
	unsigned int i;

	for (i = 0; i < SS_FE_LIMBS; i++)
		r->v[i] = (uint32_t)in[31 - 4 * i] | (uint32_t)in[30 - 4 * i] << 8 | (uint32_t)in[29 - 4 * i] << 16 |
			  (uint32_t)in[28 - 4 * i] << 24;
}

void ss_fe_to_be(uint8_t out[32], const ss_fe *a)
{
	unsigned int i;

	for (i = 0; i < SS_FE_LIMBS; i++) {
		out[31 - 4 * i] = (uint8_t)a->v[i];
		out[30 - 4 * i] = (uint8_t)(a->v[i] >> 8);
		out[29 - 4 * i] = (uint8_t)(a->v[i] >> 16);
		out[28 - 4 * i] = (uint8_t)(a->v[i] >> 24);
	}
}

void ss_fe_from_le(ss_fe *r, const uint8_t in[32])
{
	unsigned int i;

	for (i = 0; i < SS_FE_LIMBS; i++)
		r->v[i] = (uint32_t)in[4 * i] | (uint32_t)in[4 * i + 1] << 8 | (uint32_t)in[4 * i + 2] << 16 |
			  (uint32_t)in[4 * i + 3] << 24;
}

void ss_fe_to_le(uint8_t out[32], const ss_fe *a)
{
	unsigned int i;

	for (i = 0; i < SS_FE_LIMBS; i++) {
		out[4 * i] = (uint8_t)a->v[i];
		out[4 * i + 1] = (uint8_t)(a->v[i] >> 8);
		out[4 * i + 2] = (uint8_t)(a->v[i] >> 16);
		out[4 * i + 3] = (uint8_t)(a->v[i] >> 24);
	}
}
