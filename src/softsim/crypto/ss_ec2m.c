/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Elliptic curves over binary fields (see ss_ec2m.h). The scalar
 * multiplication is the ladder of Lopez and Dahab ("Fast multiplication on
 * elliptic curves over GF(2^m) without precomputation", CHES 1999;
 * Hankerson, Menezes, Vanstone, Guide to Elliptic Curve Cryptography,
 * algorithm 3.40), inversion the polynomial Euclidean algorithm (ibid. 2.48).
 */

#include <string.h>
#include "ss_ec2m.h"

#define L SS_EC2M_LIMBS

static void gf_copy(ss_gf2m r, const ss_gf2m a)
{
	memcpy(r, a, sizeof(ss_gf2m));
}

static void gf_zero(ss_gf2m r)
{
	memset(r, 0, sizeof(ss_gf2m));
}

static void gf_one(ss_gf2m r)
{
	gf_zero(r);
	r[0] = 1;
}

static bool gf_is_zero(const ss_gf2m a)
{
	uint32_t acc = 0;
	size_t i;

	for (i = 0; i < L; i++)
		acc |= a[i];
	return acc == 0;
}

static bool gf_eq(const ss_gf2m a, const ss_gf2m b)
{
	return memcmp(a, b, sizeof(ss_gf2m)) == 0;
}

static void gf_add(ss_gf2m r, const ss_gf2m a, const ss_gf2m b)
{
	size_t i;

	for (i = 0; i < L; i++)
		r[i] = a[i] ^ b[i];
}

static int gf_bit(const ss_gf2m a, size_t i)
{
	return (a[i / 32] >> (i % 32)) & 1;
}

static int gf_deg(const ss_gf2m a)
{
	int i;

	for (i = 32 * L - 1; i >= 0; i--) {
		if (gf_bit(a, (size_t)i))
			return i;
	}
	return -1;
}

/* r = a z^k (k < 32 L), truncated */
static void gf_shl(ss_gf2m r, const ss_gf2m a, size_t k)
{
	size_t w = k / 32, s = k % 32, i;
	ss_gf2m t;

	gf_zero(t);
	for (i = L; i-- > w;) {
		uint32_t v = a[i - w] << s;

		if (s && i - w > 0)
			v |= a[i - w - 1] >> (32 - s);
		t[i] = v;
	}
	gf_copy(r, t);
}

/* r = a b mod f */
static void gf_mul(const struct ss_ec2m_curve *c, ss_gf2m r, const ss_gf2m a, const ss_gf2m b)
{
	ss_gf2m t;
	size_t i, j;

	gf_zero(t);
	for (i = c->m; i-- > 0;) {
		uint32_t top = (uint32_t)gf_bit(t, c->m - 1), mask, bm;

		/* t = t z mod f */
		for (j = L; j-- > 0;)
			t[j] = t[j] << 1 | (j ? t[j - 1] >> 31 : 0);
		mask = 0u - top;
		for (j = 0; j < L; j++)
			t[j] ^= c->f[j] & mask;
		bm = 0u - (uint32_t)gf_bit(b, i);
		for (j = 0; j < L; j++)
			t[j] ^= a[j] & bm;
	}
	gf_copy(r, t);
}

static void gf_sqr(const struct ss_ec2m_curve *c, ss_gf2m r, const ss_gf2m a)
{
	gf_mul(c, r, a, a);
}

/* r = a^-1 mod f for a non-zero a */
static void gf_inv(const struct ss_ec2m_curve *c, ss_gf2m r, const ss_gf2m a)
{
	ss_gf2m u, v, g1, g2, t;
	int j;

	gf_copy(u, a);
	gf_copy(v, c->f);
	gf_one(g1);
	gf_zero(g2);
	while (gf_deg(u) > 0) {
		j = gf_deg(u) - gf_deg(v);
		if (j < 0) {
			gf_copy(t, u);
			gf_copy(u, v);
			gf_copy(v, t);
			gf_copy(t, g1);
			gf_copy(g1, g2);
			gf_copy(g2, t);
			j = -j;
		}
		gf_shl(t, v, (size_t)j);
		gf_add(u, u, t);
		gf_shl(t, g2, (size_t)j);
		gf_add(g1, g1, t);
	}
	gf_copy(r, g1);
}

static void gf_div(const struct ss_ec2m_curve *c, ss_gf2m r, const ss_gf2m a, const ss_gf2m b)
{
	ss_gf2m t;

	gf_inv(c, t, b);
	gf_mul(c, r, a, t);
}

void ss_gf2m_from_bytes(ss_gf2m a, const uint8_t *buf, size_t len)
{
	size_t i;

	gf_zero(a);
	for (i = 0; i < len && i < 4 * L; i++)
		a[i / 4] |= (uint32_t)buf[len - 1 - i] << (8 * (i % 4));
}

void ss_gf2m_to_bytes(const ss_gf2m a, uint8_t *buf, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		buf[len - 1 - i] = i < 4 * L ? (uint8_t)(a[i / 4] >> (8 * (i % 4))) : 0;
}

/* whether a has no bit at m or above */
static bool reduced(const struct ss_ec2m_curve *c, const ss_gf2m a)
{
	return gf_deg(a) < (int)c->m;
}

bool ss_ec2m_on_curve(const struct ss_ec2m_curve *c, const struct ss_ec2m_point *pt)
{
	ss_gf2m l, r, t;

	if (pt->inf || !reduced(c, pt->x) || !reduced(c, pt->y))
		return false;
	/* y^2 + x y = x^3 + a x^2 + b */
	gf_add(t, pt->y, pt->x);
	gf_mul(c, l, t, pt->y);
	gf_add(t, pt->x, c->a);
	gf_sqr(c, r, pt->x);
	gf_mul(c, r, r, t);
	gf_add(r, r, c->b);
	return gf_eq(l, r);
}

/* the half-trace of b for an odd m: a solution of z^2 + z = b if one
 * exists */
static void half_trace(const struct ss_ec2m_curve *c, ss_gf2m r, const ss_gf2m b)
{
	ss_gf2m t, s;
	size_t i;

	gf_copy(t, b);
	gf_copy(s, b);
	for (i = 1; i <= (c->m - 1) / 2; i++) {
		gf_sqr(c, t, t);
		gf_sqr(c, t, t);
		gf_add(s, s, t);
	}
	gf_copy(r, s);
}

int ss_ec2m_decode(const struct ss_ec2m_curve *c, struct ss_ec2m_point *pt, const uint8_t *buf, size_t len)
{
	memset(pt, 0, sizeof(*pt));
	if (len == 1 + 2 * c->len && buf[0] == 0x04) {
		ss_gf2m_from_bytes(pt->x, buf + 1, c->len);
		ss_gf2m_from_bytes(pt->y, buf + 1 + c->len, c->len);
	} else if (len == 1 + c->len && (buf[0] == 0x02 || buf[0] == 0x03)) {
		ss_gf2m beta, z, t;
		size_t i;

		ss_gf2m_from_bytes(pt->x, buf + 1, c->len);
		if (!reduced(c, pt->x))
			return -1;
		if (gf_is_zero(pt->x)) {
			/* y = b^(2^(m-1)) */
			gf_copy(pt->y, c->b);
			for (i = 1; i < c->m; i++)
				gf_sqr(c, pt->y, pt->y);
		} else {
			if (c->m % 2 == 0)
				return -1;
			/* beta = x + a + b / x^2, z^2 + z = beta, y = x z */
			gf_sqr(c, t, pt->x);
			gf_div(c, beta, c->b, t);
			gf_add(beta, beta, pt->x);
			gf_add(beta, beta, c->a);
			half_trace(c, z, beta);
			gf_sqr(c, t, z);
			gf_add(t, t, z);
			if (!gf_eq(t, beta))
				return -1;
			if ((z[0] & 1) != (buf[0] & 1))
				z[0] ^= 1;
			gf_mul(c, pt->y, pt->x, z);
		}
	} else {
		return -1;
	}
	return ss_ec2m_on_curve(c, pt) ? 0 : -1;
}

int ss_ec2m_encode(const struct ss_ec2m_curve *c, const struct ss_ec2m_point *pt, bool compressed, uint8_t *buf)
{
	if (pt->inf)
		return -1;
	ss_gf2m_to_bytes(pt->x, buf + 1, c->len);
	if (compressed) {
		ss_gf2m z;

		/* the bit is the last of y / x, 0 for x = 0 */
		if (gf_is_zero(pt->x))
			gf_zero(z);
		else
			gf_div(c, z, pt->y, pt->x);
		buf[0] = (uint8_t)(0x02 | (z[0] & 1));
		return (int)(1 + c->len);
	}
	buf[0] = 0x04;
	ss_gf2m_to_bytes(pt->y, buf + 1 + c->len, c->len);
	return (int)(1 + 2 * c->len);
}

int ss_ec2m_curve_init(struct ss_ec2m_curve *c, size_t m, size_t k1, size_t k2, size_t k3, const uint8_t *a,
		       size_t a_len, const uint8_t *b, size_t b_len, const uint8_t *g, size_t g_len, const uint8_t *n,
		       size_t n_len)
{
	struct ss_ec2m_point gp;

	memset(c, 0, sizeof(*c));
	if (m < 2 || m > SS_EC2M_MAX_M || k1 == 0 || k1 >= m)
		return -1;
	if ((k2 || k3) && !(k1 > k2 && k2 > k3 && k3 > 0))
		return -1;
	c->m = m;
	c->len = (m + 7) / 8;
	c->f[m / 32] |= 1u << (m % 32);
	c->f[k1 / 32] |= 1u << (k1 % 32);
	if (k2) {
		c->f[k2 / 32] |= 1u << (k2 % 32);
		c->f[k3 / 32] |= 1u << (k3 % 32);
	}
	c->f[0] |= 1;
	if (a_len > c->len + 1 || b_len > c->len + 1)
		return -1;
	ss_gf2m_from_bytes(c->a, a, a_len);
	ss_gf2m_from_bytes(c->b, b, b_len);
	if (!reduced(c, c->a) || !reduced(c, c->b) || gf_is_zero(c->b))
		return -1;
	if (ss_mpi_from_bytes(&c->n, n, n_len) < 0 || ss_mpi_is_zero(&c->n))
		return -1;
	if (ss_ec2m_decode(c, &gp, g, g_len) < 0)
		return -1;
	gf_copy(c->gx, gp.x);
	gf_copy(c->gy, gp.y);
	return 0;
}

void ss_ec2m_add(const struct ss_ec2m_curve *c, struct ss_ec2m_point *r, const struct ss_ec2m_point *p,
		 const struct ss_ec2m_point *q)
{
	ss_gf2m lam, t, x3, y3;

	if (p->inf) {
		*r = *q;
		return;
	}
	if (q->inf) {
		*r = *p;
		return;
	}
	if (gf_eq(p->x, q->x)) {
		/* Q = -P, or P = Q of order 2 (x = 0): infinity */
		if (!gf_eq(p->y, q->y) || gf_is_zero(p->x)) {
			memset(r, 0, sizeof(*r));
			r->inf = true;
			return;
		}
		/* doubling: lambda = x + y / x, x3 = l^2 + l + a, y3 = x^2 + (l + 1) x3 */
		gf_div(c, lam, p->y, p->x);
		gf_add(lam, lam, p->x);
		gf_sqr(c, x3, lam);
		gf_add(x3, x3, lam);
		gf_add(x3, x3, c->a);
		gf_sqr(c, y3, p->x);
		lam[0] ^= 1;
		gf_mul(c, t, lam, x3);
		gf_add(y3, y3, t);
		goto out;
	}
	/* lambda = (y1 + y2) / (x1 + x2), x3 = l^2 + l + x1 + x2 + a,
	 * y3 = l (x1 + x3) + x3 + y1 */
	gf_add(t, p->x, q->x);
	gf_add(lam, p->y, q->y);
	gf_div(c, lam, lam, t);
	gf_sqr(c, x3, lam);
	gf_add(x3, x3, lam);
	gf_add(x3, x3, t);
	gf_add(x3, x3, c->a);
	gf_add(t, p->x, x3);
	gf_mul(c, y3, lam, t);
	gf_add(y3, y3, x3);
	gf_add(y3, y3, p->y);
out:
	r->inf = false;
	gf_copy(r->x, x3);
	gf_copy(r->y, y3);
}

static void cswap(ss_gf2m a, ss_gf2m b, uint32_t bit)
{
	uint32_t mask = 0u - bit;
	size_t i;

	for (i = 0; i < L; i++) {
		uint32_t t = (a[i] ^ b[i]) & mask;

		a[i] ^= t;
		b[i] ^= t;
	}
}

void ss_ec2m_mul(const struct ss_ec2m_curve *c, struct ss_ec2m_point *r, const struct ss_mpi *k,
		 const struct ss_ec2m_point *pt)
{
	ss_gf2m x, y, x1, z1, x2, z2, t, u, v;
	size_t bits = ss_mpi_bits(k), i;
	struct ss_ec2m_point g;

	/* r may be the same point as pt: work on a copy */
	if (pt) {
		g = *pt;
	} else {
		memset(&g, 0, sizeof(g));
		gf_copy(g.x, c->gx);
		gf_copy(g.y, c->gy);
	}
	pt = &g;
	memset(r, 0, sizeof(*r));
	if (bits == 0 || pt->inf) {
		r->inf = true;
		return;
	}
	if (gf_is_zero(pt->x)) {
		/* a point of order 2 */
		if (ss_mpi_is_odd(k))
			*r = *pt;
		else
			r->inf = true;
		return;
	}
	gf_copy(x, pt->x);
	gf_copy(y, pt->y);
	/* (X1, Z1) = P, (X2, Z2) = 2 P */
	gf_copy(x1, x);
	gf_one(z1);
	gf_sqr(c, z2, x);
	gf_sqr(c, x2, z2);
	gf_add(x2, x2, c->b);
	for (i = bits - 1; i-- > 0;) {
		uint32_t bit = (uint32_t)ss_mpi_bit(k, i);

		/* with the bit set the roles of the two points swap */
		cswap(x1, x2, bit);
		cswap(z1, z2, bit);
		/* (X2, Z2) = (X1, Z1) + (X2, Z2) */
		gf_mul(c, t, x1, z2);
		gf_mul(c, u, x2, z1);
		gf_add(v, t, u);
		gf_sqr(c, z2, v);
		gf_mul(c, t, t, u);
		gf_mul(c, x2, x, z2);
		gf_add(x2, x2, t);
		/* (X1, Z1) = 2 (X1, Z1) */
		gf_sqr(c, t, x1);
		gf_sqr(c, u, z1);
		gf_mul(c, z1, t, u);
		gf_sqr(c, t, t);
		gf_sqr(c, u, u);
		gf_mul(c, u, u, c->b);
		gf_add(x1, t, u);
		cswap(x1, x2, bit);
		cswap(z1, z2, bit);
	}
	if (gf_is_zero(z1)) {
		r->inf = true;
		return;
	}
	if (gf_is_zero(z2)) {
		/* (k + 1) P = O: k P = -P */
		gf_copy(r->x, x);
		gf_add(r->y, x, y);
		return;
	}
	/* x3 = X1 / Z1; y3 = (x + x3) [(X1 + x Z1)(X2 + x Z2) + (x^2 + y) Z1 Z2] / (x Z1 Z2) + y */
	gf_div(c, r->x, x1, z1);
	gf_mul(c, t, x, z1);
	gf_add(t, t, x1);
	gf_mul(c, u, x, z2);
	gf_add(u, u, x2);
	gf_mul(c, t, t, u);
	gf_sqr(c, u, x);
	gf_add(u, u, y);
	gf_mul(c, v, z1, z2);
	gf_mul(c, u, u, v);
	gf_add(t, t, u);
	gf_mul(c, v, v, x);
	gf_div(c, t, t, v);
	gf_add(u, x, r->x);
	gf_mul(c, t, t, u);
	gf_add(r->y, t, y);
}
