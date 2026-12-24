/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Elliptic curves over prime fields (see ss_ecp.h). Points inside are in
 * Jacobian coordinates (X / Z^2, Y / Z^3) with the field elements in the
 * Montgomery form; the doubling and addition formulas are dbl-2007-bl and
 * add-2007-bl of the Explicit-Formulas Database (Bernstein, Lange), for any
 * a.
 */

#include <string.h>
#include "ss_ecp.h"

struct jac {
	struct ss_mpi x, y, z;
};

static void fmul(const struct ss_ecp_curve *c, struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b)
{
	ss_mpi_mont_mul(&c->p, r, a, b);
}

static void fadd(const struct ss_ecp_curve *c, struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b)
{
	ss_mpi_mod_add(r, a, b, &c->p.m);
}

static void fsub(const struct ss_ecp_curve *c, struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b)
{
	ss_mpi_mod_sub(r, a, b, &c->p.m);
}

/* plain a * b mod p of a context */
static void pmul(const struct ss_mpi_mont *ctx, struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b)
{
	struct ss_mpi t;

	ss_mpi_mont_to(ctx, &t, a);
	ss_mpi_mont_mul(ctx, r, &t, b);
}

int ss_mpi_sqrt_mod(struct ss_mpi *x, const struct ss_mpi *a, const struct ss_mpi_mont *p)
{
	struct ss_mpi e, t, q, z, cc, r, b, one, pm1;
	size_t s = 0, m, i;

	if (ss_mpi_is_zero(a)) {
		ss_mpi_zero(x);
		return 0;
	}
	ss_mpi_set_u32(&one, 1);
	ss_mpi_sub_u32(&pm1, &p->m, 1);
	/* Euler's criterion */
	ss_mpi_shr(&e, &pm1, 1);
	ss_mpi_mont_exp(p, &t, a, &e, 0);
	if (ss_mpi_cmp(&t, &one) != 0)
		return -1;
	if ((p->m.d[0] & 3) == 3) {
		ss_mpi_add_u32(&e, &p->m, 1);
		ss_mpi_shr(&e, &e, 2);
		ss_mpi_mont_exp(p, x, a, &e, 0);
		return 0;
	}
	/* p - 1 = q 2^s */
	q = pm1;
	while (!ss_mpi_is_odd(&q)) {
		ss_mpi_shr(&q, &q, 1);
		s++;
	}
	/* a non-residue */
	ss_mpi_set_u32(&z, 2);
	for (;;) {
		ss_mpi_shr(&e, &pm1, 1);
		ss_mpi_mont_exp(p, &t, &z, &e, 0);
		if (ss_mpi_cmp(&t, &pm1) == 0)
			break;
		ss_mpi_add_u32(&z, &z, 1);
	}
	m = s;
	ss_mpi_mont_exp(p, &cc, &z, &q, 0);
	ss_mpi_mont_exp(p, &t, a, &q, 0);
	ss_mpi_add_u32(&e, &q, 1);
	ss_mpi_shr(&e, &e, 1);
	ss_mpi_mont_exp(p, &r, a, &e, 0);
	while (ss_mpi_cmp(&t, &one) != 0) {
		struct ss_mpi u = t;

		for (i = 0; i < m && ss_mpi_cmp(&u, &one) != 0; i++)
			pmul(p, &u, &u, &u);
		if (i == m)
			return -1;
		b = cc;
		for (s = 0; s + i + 1 < m; s++)
			pmul(p, &b, &b, &b);
		m = i;
		pmul(p, &cc, &b, &b);
		pmul(p, &t, &t, &cc);
		pmul(p, &r, &r, &b);
	}
	*x = r;
	return 0;
}

/* y^2 = x^3 + a x + b with x, y plain */
bool ss_ecp_on_curve(const struct ss_ecp_curve *c, const struct ss_ecp_point *pt)
{
	struct ss_mpi x, y, l, r;

	if (pt->inf)
		return false;
	if (ss_mpi_cmp(&pt->x, &c->p.m) >= 0 || ss_mpi_cmp(&pt->y, &c->p.m) >= 0)
		return false;
	ss_mpi_mont_to(&c->p, &x, &pt->x);
	ss_mpi_mont_to(&c->p, &y, &pt->y);
	fmul(c, &l, &y, &y);
	fmul(c, &r, &x, &x);
	fadd(c, &r, &r, &c->a);
	fmul(c, &r, &r, &x);
	fadd(c, &r, &r, &c->b);
	return ss_mpi_cmp(&l, &r) == 0;
}

int ss_ecp_curve_init(struct ss_ecp_curve *c, const uint8_t *p, size_t p_len, const uint8_t *a, size_t a_len,
		      const uint8_t *b, size_t b_len, const uint8_t *g, size_t g_len, const uint8_t *n, size_t n_len)
{
	struct ss_mpi pm, am, bm;
	struct ss_ecp_point gp;

	memset(c, 0, sizeof(*c));
	if (ss_mpi_from_bytes(&pm, p, p_len) < 0 || ss_mpi_bits(&pm) > SS_ECP_MAX_BITS ||
	    ss_mpi_mont_init(&c->p, &pm) < 0 || ss_mpi_cmp_u32(&pm, 3) <= 0)
		return -1;
	c->len = ss_mpi_bytes(&pm);
	if (ss_mpi_from_bytes(&am, a, a_len) < 0 || ss_mpi_from_bytes(&bm, b, b_len) < 0 || ss_mpi_cmp(&am, &pm) >= 0 ||
	    ss_mpi_cmp(&bm, &pm) >= 0)
		return -1;
	if (ss_mpi_from_bytes(&c->n, n, n_len) < 0 || ss_mpi_is_zero(&c->n))
		return -1;
	ss_mpi_mont_to(&c->p, &c->a, &am);
	ss_mpi_mont_to(&c->p, &c->b, &bm);
	if (ss_ecp_decode(c, &gp, g, g_len) < 0)
		return -1;
	c->gx = gp.x;
	c->gy = gp.y;
	return 0;
}

int ss_ecp_decode(const struct ss_ecp_curve *c, struct ss_ecp_point *pt, const uint8_t *buf, size_t len)
{
	memset(pt, 0, sizeof(*pt));
	if (len == 1 + 2 * c->len && buf[0] == 0x04) {
		ss_mpi_from_bytes(&pt->x, buf + 1, c->len);
		ss_mpi_from_bytes(&pt->y, buf + 1 + c->len, c->len);
	} else if (len == 1 + c->len && (buf[0] == 0x02 || buf[0] == 0x03)) {
		struct ss_mpi x, r, y2;

		ss_mpi_from_bytes(&pt->x, buf + 1, c->len);
		if (ss_mpi_cmp(&pt->x, &c->p.m) >= 0)
			return -1;
		/* y^2 = x^3 + a x + b */
		ss_mpi_mont_to(&c->p, &x, &pt->x);
		fmul(c, &r, &x, &x);
		fadd(c, &r, &r, &c->a);
		fmul(c, &r, &r, &x);
		fadd(c, &r, &r, &c->b);
		ss_mpi_mont_from(&c->p, &y2, &r);
		if (ss_mpi_sqrt_mod(&pt->y, &y2, &c->p) < 0)
			return -1;
		if (ss_mpi_is_odd(&pt->y) != (buf[0] & 1) && !ss_mpi_is_zero(&pt->y))
			ss_mpi_sub(&pt->y, &c->p.m, &pt->y);
	} else {
		return -1;
	}
	return ss_ecp_on_curve(c, pt) ? 0 : -1;
}

int ss_ecp_encode(const struct ss_ecp_curve *c, const struct ss_ecp_point *pt, bool compressed, uint8_t *buf)
{
	if (pt->inf)
		return -1;
	ss_mpi_to_bytes(&pt->x, buf + 1, c->len);
	if (compressed) {
		buf[0] = ss_mpi_is_odd(&pt->y) ? 0x03 : 0x02;
		return (int)(1 + c->len);
	}
	buf[0] = 0x04;
	ss_mpi_to_bytes(&pt->y, buf + 1 + c->len, c->len);
	return (int)(1 + 2 * c->len);
}

static void dbl(const struct ss_ecp_curve *c, struct jac *r, const struct jac *p)
{
	struct ss_mpi xx, yy, yyyy, zz, s, m, t, u;

	if (ss_mpi_is_zero(&p->z) || ss_mpi_is_zero(&p->y)) {
		ss_mpi_zero(&r->z);
		return;
	}
	fmul(c, &xx, &p->x, &p->x);
	fmul(c, &yy, &p->y, &p->y);
	fmul(c, &yyyy, &yy, &yy);
	fmul(c, &zz, &p->z, &p->z);
	/* S = 2 ((X + YY)^2 - XX - YYYY) */
	fadd(c, &t, &p->x, &yy);
	fmul(c, &t, &t, &t);
	fsub(c, &t, &t, &xx);
	fsub(c, &t, &t, &yyyy);
	fadd(c, &s, &t, &t);
	/* M = 3 XX + a ZZ^2 */
	fadd(c, &m, &xx, &xx);
	fadd(c, &m, &m, &xx);
	fmul(c, &t, &zz, &zz);
	fmul(c, &t, &t, &c->a);
	fadd(c, &m, &m, &t);
	/* Z3 = (Y + Z)^2 - YY - ZZ, before X and Y are overwritten */
	fadd(c, &u, &p->y, &p->z);
	fmul(c, &u, &u, &u);
	fsub(c, &u, &u, &yy);
	fsub(c, &r->z, &u, &zz);
	/* X3 = M^2 - 2 S */
	fmul(c, &t, &m, &m);
	fsub(c, &t, &t, &s);
	fsub(c, &t, &t, &s);
	r->x = t;
	/* Y3 = M (S - T) - 8 YYYY */
	fsub(c, &u, &s, &t);
	fmul(c, &u, &u, &m);
	fadd(c, &yyyy, &yyyy, &yyyy);
	fadd(c, &yyyy, &yyyy, &yyyy);
	fadd(c, &yyyy, &yyyy, &yyyy);
	fsub(c, &r->y, &u, &yyyy);
}

static void add(const struct ss_ecp_curve *c, struct jac *r, const struct jac *p, const struct jac *q)
{
	struct ss_mpi z1z1, z2z2, u1, u2, s1, s2, h, i, j, rr, v, t;

	if (ss_mpi_is_zero(&p->z)) {
		*r = *q;
		return;
	}
	if (ss_mpi_is_zero(&q->z)) {
		*r = *p;
		return;
	}
	fmul(c, &z1z1, &p->z, &p->z);
	fmul(c, &z2z2, &q->z, &q->z);
	fmul(c, &u1, &p->x, &z2z2);
	fmul(c, &u2, &q->x, &z1z1);
	fmul(c, &s1, &p->y, &q->z);
	fmul(c, &s1, &s1, &z2z2);
	fmul(c, &s2, &q->y, &p->z);
	fmul(c, &s2, &s2, &z1z1);
	if (ss_mpi_cmp(&u1, &u2) == 0) {
		if (ss_mpi_cmp(&s1, &s2) == 0)
			dbl(c, r, p);
		else
			ss_mpi_zero(&r->z);
		return;
	}
	fsub(c, &h, &u2, &u1);
	fadd(c, &i, &h, &h);
	fmul(c, &i, &i, &i);
	fmul(c, &j, &h, &i);
	fsub(c, &rr, &s2, &s1);
	fadd(c, &rr, &rr, &rr);
	fmul(c, &v, &u1, &i);
	/* Z3 = ((Z1 + Z2)^2 - Z1Z1 - Z2Z2) H */
	fadd(c, &t, &p->z, &q->z);
	fmul(c, &t, &t, &t);
	fsub(c, &t, &t, &z1z1);
	fsub(c, &t, &t, &z2z2);
	fmul(c, &r->z, &t, &h);
	/* X3 = r^2 - J - 2 V */
	fmul(c, &t, &rr, &rr);
	fsub(c, &t, &t, &j);
	fsub(c, &t, &t, &v);
	fsub(c, &t, &t, &v);
	r->x = t;
	/* Y3 = r (V - X3) - 2 S1 J */
	fsub(c, &v, &v, &t);
	fmul(c, &v, &v, &rr);
	fmul(c, &s1, &s1, &j);
	fadd(c, &s1, &s1, &s1);
	fsub(c, &r->y, &v, &s1);
}

static void to_jac(const struct ss_ecp_curve *c, struct jac *j, const struct ss_ecp_point *pt)
{
	struct ss_mpi one;

	if (pt->inf) {
		memset(j, 0, sizeof(*j));
		return;
	}
	ss_mpi_mont_to(&c->p, &j->x, &pt->x);
	ss_mpi_mont_to(&c->p, &j->y, &pt->y);
	ss_mpi_set_u32(&one, 1);
	ss_mpi_mont_to(&c->p, &j->z, &one);
}

static void from_jac(const struct ss_ecp_curve *c, struct ss_ecp_point *pt, const struct jac *j)
{
	struct ss_mpi z, zi, zi2;

	memset(pt, 0, sizeof(*pt));
	if (ss_mpi_is_zero(&j->z)) {
		pt->inf = true;
		return;
	}
	ss_mpi_mont_from(&c->p, &z, &j->z);
	ss_mpi_inv(&zi, &z, &c->p.m);
	ss_mpi_mont_to(&c->p, &zi, &zi);
	fmul(c, &zi2, &zi, &zi);
	fmul(c, &pt->x, &j->x, &zi2);
	fmul(c, &zi2, &zi2, &zi);
	fmul(c, &pt->y, &j->y, &zi2);
	ss_mpi_mont_from(&c->p, &pt->x, &pt->x);
	ss_mpi_mont_from(&c->p, &pt->y, &pt->y);
}

static void cswap(struct jac *a, struct jac *b, uint32_t bit)
{
	uint32_t mask = 0u - bit, *pa = (uint32_t *)a, *pb = (uint32_t *)b;
	size_t i;

	for (i = 0; i < sizeof(*a) / sizeof(uint32_t); i++) {
		uint32_t t = (pa[i] ^ pb[i]) & mask;

		pa[i] ^= t;
		pb[i] ^= t;
	}
}

void ss_ecp_mul(const struct ss_ecp_curve *c, struct ss_ecp_point *r, const struct ss_mpi *k,
		const struct ss_ecp_point *pt)
{
	struct ss_ecp_point g;
	struct jac r0, r1;
	size_t bits = ss_mpi_bits(&c->n), i;

	if (!pt) {
		memset(&g, 0, sizeof(g));
		g.x = c->gx;
		g.y = c->gy;
		pt = &g;
	}
	if (ss_mpi_bits(k) > bits)
		bits = ss_mpi_bits(k);
	memset(&r0, 0, sizeof(r0));
	to_jac(c, &r1, pt);
	/* R1 - R0 = P throughout */
	for (i = bits; i-- > 0;) {
		uint32_t bit = (uint32_t)ss_mpi_bit(k, i);

		cswap(&r0, &r1, bit);
		add(c, &r1, &r0, &r1);
		dbl(c, &r0, &r0);
		cswap(&r0, &r1, bit);
	}
	from_jac(c, r, &r0);
	memset(&r0, 0, sizeof(r0));
	memset(&r1, 0, sizeof(r1));
}

void ss_ecp_add(const struct ss_ecp_curve *c, struct ss_ecp_point *r, const struct ss_ecp_point *p,
		const struct ss_ecp_point *q)
{
	struct jac a, b;

	to_jac(c, &a, p);
	to_jac(c, &b, q);
	add(c, &a, &a, &b);
	from_jac(c, r, &a);
}
