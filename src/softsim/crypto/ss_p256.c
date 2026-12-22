/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * secp256r1 (SEC 2 2.4.2) for ECDH. Points in projective coordinates
 * (X:Y:Z) with the complete addition formula for a = -3 of Renes, Costello
 * and Batina (2016, algorithm 4): it is also right for doubling and for the
 * point at infinity (0:1:0), so the Montgomery ladder runs the same steps
 * for every scalar.
 */

#include <string.h>
#include "ss_aes.h"
#include "ss_ec.h"
#include "ss_fe.h"

#define F (&ss_field_p256)

struct point {
	ss_fe x, y, z;
};

/* b, Gx, Gy, n of the curve, plain (not Montgomery form) */
static const ss_fe curve_b = { { 0x27d2604b, 0x3bce3c3e, 0xcc53b0f6, 0x651d06b0, 0x769886bc, 0xb3ebbd55, 0xaa3a93e7,
				 0x5ac635d8 } };
static const ss_fe gen_x = { { 0xd898c296, 0xf4a13945, 0x2deb33a0, 0x77037d81, 0x63a440f2, 0xf8bce6e5, 0xe12c4247,
			       0x6b17d1f2 } };
static const ss_fe gen_y = { { 0x37bf51f5, 0xcbb64068, 0x6b315ece, 0x2bce3357, 0x7c0f9e16, 0x8ee7eb4a, 0xfe1a7f9b,
			       0x4fe342e2 } };
static const uint8_t order[SS_P256_LEN] = { 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
					    0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
					    0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51 };
/* (p + 1) / 4, for square roots (p = 3 mod 4) */
static const uint8_t sqrt_exp[32] = { 0x3f, 0xff, 0xff, 0xff, 0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00,
				      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00,
				      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

/* r = p + q, all coordinates in Montgomery form; r may alias p or q */
static void point_add(struct point *r, const struct point *p, const struct point *q, const ss_fe *b)
{
	ss_fe t0, t1, t2, t3, t4, x3, y3, z3;

	ss_fe_mul(&t0, &p->x, &q->x, F);
	ss_fe_mul(&t1, &p->y, &q->y, F);
	ss_fe_mul(&t2, &p->z, &q->z, F);
	ss_fe_add(&t3, &p->x, &p->y, F);
	ss_fe_add(&t4, &q->x, &q->y, F);
	ss_fe_mul(&t3, &t3, &t4, F);
	ss_fe_add(&t4, &t0, &t1, F);
	ss_fe_sub(&t3, &t3, &t4, F);
	ss_fe_add(&t4, &p->y, &p->z, F);
	ss_fe_add(&x3, &q->y, &q->z, F);
	ss_fe_mul(&t4, &t4, &x3, F);
	ss_fe_add(&x3, &t1, &t2, F);
	ss_fe_sub(&t4, &t4, &x3, F);
	ss_fe_add(&x3, &p->x, &p->z, F);
	ss_fe_add(&y3, &q->x, &q->z, F);
	ss_fe_mul(&x3, &x3, &y3, F);
	ss_fe_add(&y3, &t0, &t2, F);
	ss_fe_sub(&y3, &x3, &y3, F);
	ss_fe_mul(&z3, b, &t2, F);
	ss_fe_sub(&x3, &y3, &z3, F);
	ss_fe_add(&z3, &x3, &x3, F);
	ss_fe_add(&x3, &x3, &z3, F);
	ss_fe_sub(&z3, &t1, &x3, F);
	ss_fe_add(&x3, &t1, &x3, F);
	ss_fe_mul(&y3, b, &y3, F);
	ss_fe_add(&t1, &t2, &t2, F);
	ss_fe_add(&t2, &t1, &t2, F);
	ss_fe_sub(&y3, &y3, &t2, F);
	ss_fe_sub(&y3, &y3, &t0, F);
	ss_fe_add(&t1, &y3, &y3, F);
	ss_fe_add(&y3, &t1, &y3, F);
	ss_fe_add(&t1, &t0, &t0, F);
	ss_fe_add(&t0, &t1, &t0, F);
	ss_fe_sub(&t0, &t0, &t2, F);
	ss_fe_mul(&t1, &t4, &y3, F);
	ss_fe_mul(&t2, &t0, &y3, F);
	ss_fe_mul(&y3, &x3, &z3, F);
	ss_fe_add(&y3, &y3, &t2, F);
	ss_fe_mul(&x3, &x3, &t3, F);
	ss_fe_sub(&x3, &x3, &t1, F);
	ss_fe_mul(&z3, &z3, &t4, F);
	ss_fe_mul(&t1, &t3, &t0, F);
	ss_fe_add(&z3, &z3, &t1, F);

	r->x = x3;
	r->y = y3;
	r->z = z3;
}

static void point_cswap(struct point *a, struct point *b, uint32_t bit)
{
	ss_fe_cswap(&a->x, &b->x, bit);
	ss_fe_cswap(&a->y, &b->y, bit);
	ss_fe_cswap(&a->z, &b->z, bit);
}

/* r = k * p (k big-endian, any value) */
static void point_mul(struct point *r, const uint8_t k[SS_P256_LEN], const struct point *p, const ss_fe *b)
{
	const ss_fe one = { { 1 } };
	struct point r0, r1 = *p;
	uint32_t bit;
	int i;

	memset(&r0, 0, sizeof(r0));
	ss_fe_to_mont(&r0.y, &one, F);
	for (i = 0; i < 256; i++) {
		bit = (k[i / 8] >> (7 - i % 8)) & 1;
		point_cswap(&r0, &r1, bit);
		point_add(&r1, &r0, &r1, b);
		point_add(&r0, &r0, &r0, b);
		point_cswap(&r0, &r1, bit);
	}
	*r = r0;
	ss_ct_memzero(&r0, sizeof(r0));
	ss_ct_memzero(&r1, sizeof(r1));
}

/* Affine x and y (plain) of p; false for the point at infinity */
static bool to_affine(ss_fe *x, ss_fe *y, const struct point *p)
{
	const ss_fe zero = { { 0 } };
	ss_fe zi;

	if (ss_fe_eq(&p->z, &zero))
		return false;
	ss_fe_inv(&zi, &p->z, F);
	ss_fe_mul(x, &p->x, &zi, F);
	ss_fe_mul(y, &p->y, &zi, F);
	ss_fe_from_mont(x, x, F);
	ss_fe_from_mont(y, y, F);
	return true;
}

/* y^2 = x^3 - 3x + b, x in Montgomery form */
static void curve_rhs(ss_fe *r, const ss_fe *x, const ss_fe *b)
{
	ss_fe t;

	ss_fe_mul(&t, x, x, F);
	ss_fe_mul(&t, &t, x, F);
	ss_fe_sub(&t, &t, x, F);
	ss_fe_sub(&t, &t, x, F);
	ss_fe_sub(&t, &t, x, F);
	ss_fe_add(r, &t, b, F);
}

/* Whether the big-endian value is below p (a field element) */
static bool below_p(const uint8_t v[32])
{
	ss_fe a, d;

	ss_fe_from_be(&a, v);
	d = a;
	ss_fe_reduce_once(&d, F);
	return ss_fe_eq(&a, &d) != 0;
}

/* Decode a public point (SEC 1 2.3.4) and check it is on the curve */
static bool decode_point(struct point *p, const uint8_t *in, size_t len, const ss_fe *b)
{
	const ss_fe one = { { 1 } };
	ss_fe rhs, y2, y;
	uint8_t y_bytes[32];

	if (!((len == SS_P256_COMPRESSED_LEN && (in[0] == 0x02 || in[0] == 0x03)) ||
	      (len == SS_P256_UNCOMPRESSED_LEN && in[0] == 0x04)))
		return false;
	if (!below_p(in + 1) || (len == SS_P256_UNCOMPRESSED_LEN && !below_p(in + 33)))
		return false;
	ss_fe_from_be(&p->x, in + 1);
	ss_fe_to_mont(&p->x, &p->x, F);
	curve_rhs(&rhs, &p->x, b);

	if (len == SS_P256_UNCOMPRESSED_LEN) {
		ss_fe_from_be(&y, in + 33);
		ss_fe_to_mont(&p->y, &y, F);
	} else {
		/* the root of the right side with the parity of in[0] */
		ss_fe_pow(&p->y, &rhs, sqrt_exp, F);
		ss_fe_from_mont(&y, &p->y, F);
		ss_fe_to_be(y_bytes, &y);
		if ((y_bytes[31] & 1) != (in[0] & 1))
			ss_fe_sub(&p->y, &(ss_fe){ { 0 } }, &p->y, F);
	}
	ss_fe_mul(&y2, &p->y, &p->y, F);
	if (!ss_fe_eq(&y2, &rhs))
		return false;
	ss_fe_to_mont(&p->z, &one, F);
	return true;
}

bool ss_p256_scalar_valid(const uint8_t k[SS_P256_LEN])
{
	uint32_t below = 0, decided = 0, nonzero = 0, lt, gt;
	unsigned int i;

	/* k < n, compared from the most significant byte, without branches */
	for (i = 0; i < SS_P256_LEN; i++) {
		lt = (uint32_t)(k[i] - order[i]) >> 31 & 1;
		gt = (uint32_t)(order[i] - k[i]) >> 31 & 1;
		below |= lt & ~decided;
		decided |= lt | gt;
		nonzero |= k[i];
	}
	return below && nonzero;
}

static void base_point(struct point *g)
{
	const ss_fe one = { { 1 } };

	ss_fe_to_mont(&g->x, &gen_x, F);
	ss_fe_to_mont(&g->y, &gen_y, F);
	ss_fe_to_mont(&g->z, &one, F);
}

bool ss_p256_public(uint8_t out[SS_P256_COMPRESSED_LEN], const uint8_t k[SS_P256_LEN])
{
	struct point g, q;
	ss_fe b, x, y;
	uint8_t y_bytes[32];

	if (!ss_p256_scalar_valid(k))
		return false;
	ss_fe_to_mont(&b, &curve_b, F);
	base_point(&g);
	point_mul(&q, k, &g, &b);
	if (!to_affine(&x, &y, &q))
		return false;
	ss_fe_to_be(out + 1, &x);
	ss_fe_to_be(y_bytes, &y);
	out[0] = 0x02 | (y_bytes[31] & 1);
	return true;
}

bool ss_p256_ecdh(uint8_t out[SS_P256_LEN], const uint8_t k[SS_P256_LEN], const uint8_t *q, size_t q_len)
{
	struct point peer, s;
	ss_fe b, x, y;
	bool ok;

	if (!ss_p256_scalar_valid(k))
		return false;
	ss_fe_to_mont(&b, &curve_b, F);
	if (!decode_point(&peer, q, q_len, &b))
		return false;
	point_mul(&s, k, &peer, &b);
	ok = to_affine(&x, &y, &s);
	if (ok)
		ss_fe_to_be(out, &x);
	ss_ct_memzero(&s, sizeof(s));
	ss_ct_memzero(&x, sizeof(x));
	return ok;
}
