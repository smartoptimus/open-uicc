/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * EdDSA and X448 (see ss_ed.h). Both curves a x^2 + y^2 = 1 + d x^2 y^2 in
 * projective coordinates with the complete addition add-2008-bbjlp
 * (Bernstein, Birkner, Joye, Lange, Peters, "Twisted Edwards curves", 2008),
 * also for doubling; the field arithmetic is that of ss_mpi.
 */

#include <string.h>
#include "ss_aes.h"
#include "ss_ecp.h"
#include "ss_ed.h"
#include "ss_hash.h"

struct ed {
	struct ss_mpi_mont p;
	struct ss_mpi a, d; /* Montgomery form */
	struct ss_mpi l; /* the group order */
	struct ss_mpi bx, by; /* base point, plain */
	size_t len, bits; /* encoded length, bits of a field element */
};

struct pt {
	struct ss_mpi x, y, z;
};

static void mpi_hex(struct ss_mpi *r, const char *hex)
{
	uint8_t buf[64];
	size_t n = strlen(hex) / 2, i;

	for (i = 0; i < n; i++) {
		unsigned int v = 0, j;

		for (j = 0; j < 2; j++) {
			char ch = hex[2 * i + j];

			v = v << 4 | (unsigned int)(ch <= '9' ? ch - '0' : ch - 'a' + 10);
		}
		buf[i] = (uint8_t)v;
	}
	ss_mpi_from_bytes(r, buf, n);
}

static void setup(struct ed *e, enum ss_ed_curve curve)
{
	struct ss_mpi p, t;

	memset(e, 0, sizeof(*e));
	if (curve == SS_ED25519) {
		/* p = 2^255 - 19, a = -1, d = -121665 / 121666 (RFC 8032 5.1) */
		ss_mpi_zero(&p);
		ss_mpi_set_bit(&p, 255);
		ss_mpi_sub_u32(&p, &p, 19);
		ss_mpi_mont_init(&e->p, &p);
		ss_mpi_sub_u32(&t, &p, 1);
		ss_mpi_mont_to(&e->p, &e->a, &t);
		mpi_hex(&t, "52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3");
		ss_mpi_mont_to(&e->p, &e->d, &t);
		mpi_hex(&e->l, "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed");
		mpi_hex(&e->bx, "216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a");
		mpi_hex(&e->by, "6666666666666666666666666666666666666666666666666666666666666658");
		e->len = SS_ED25519_LEN;
		e->bits = 255;
	} else {
		/* p = 2^448 - 2^224 - 1, a = 1, d = -39081 (RFC 8032 5.2) */
		ss_mpi_zero(&p);
		ss_mpi_set_bit(&p, 448);
		ss_mpi_zero(&t);
		ss_mpi_set_bit(&t, 224);
		ss_mpi_sub(&p, &p, &t);
		ss_mpi_sub_u32(&p, &p, 1);
		ss_mpi_mont_init(&e->p, &p);
		ss_mpi_set_u32(&t, 1);
		ss_mpi_mont_to(&e->p, &e->a, &t);
		ss_mpi_sub_u32(&t, &p, 39081);
		ss_mpi_mont_to(&e->p, &e->d, &t);
		mpi_hex(&e->l,
			"3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc5"
			"8f552378c292ab5844f3");
		mpi_hex(&e->bx,
			"4f1970c66bed0ded221d15a622bf36da9e146570470f1767ea6de324a3d3a46412ae1af72ab66511433b80e18b"
			"00938e2626a82bc70cc05e");
		mpi_hex(&e->by,
			"693f46716eb6bc248876203756c9c7624bea73736ca3984087789c1e05a0c2d73ad3ff1ce67c39c4fdbd132c4e"
			"d7c8ad9808795bf230fa14");
		e->len = SS_ED448_LEN;
		e->bits = 448;
	}
}

static void fmul(const struct ed *e, struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b)
{
	ss_mpi_mont_mul(&e->p, r, a, b);
}

static void fadd(const struct ed *e, struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b)
{
	ss_mpi_mod_add(r, a, b, &e->p.m);
}

static void fsub(const struct ed *e, struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b)
{
	ss_mpi_mod_sub(r, a, b, &e->p.m);
}

/* r = p + q (add-2008-bbjlp) */
static void padd(const struct ed *e, struct pt *r, const struct pt *p, const struct pt *q)
{
	struct ss_mpi a, b, c, d, ee, f, g, t, u;

	fmul(e, &a, &p->z, &q->z);
	fmul(e, &b, &a, &a);
	fmul(e, &c, &p->x, &q->x);
	fmul(e, &d, &p->y, &q->y);
	fmul(e, &ee, &c, &d);
	fmul(e, &ee, &ee, &e->d);
	fsub(e, &f, &b, &ee);
	fadd(e, &g, &b, &ee);
	/* X3 = A F ((X1 + Y1)(X2 + Y2) - C - D) */
	fadd(e, &t, &p->x, &p->y);
	fadd(e, &u, &q->x, &q->y);
	fmul(e, &t, &t, &u);
	fsub(e, &t, &t, &c);
	fsub(e, &t, &t, &d);
	fmul(e, &t, &t, &f);
	fmul(e, &r->x, &t, &a);
	/* Y3 = A G (D - a C) */
	fmul(e, &u, &c, &e->a);
	fsub(e, &u, &d, &u);
	fmul(e, &u, &u, &g);
	fmul(e, &r->y, &u, &a);
	fmul(e, &r->z, &f, &g);
}

static void pmul(const struct ed *e, struct pt *r, const struct ss_mpi *k, const struct pt *p)
{
	struct pt r0, r1;
	struct ss_mpi one;
	size_t i, n;

	ss_mpi_set_u32(&one, 1);
	ss_mpi_zero(&r0.x);
	ss_mpi_mont_to(&e->p, &r0.y, &one);
	r0.z = r0.y;
	r1 = *p;
	n = ss_mpi_bits(k) > e->bits + 2 ? ss_mpi_bits(k) : e->bits + 2;
	for (i = n; i-- > 0;) {
		uint32_t bit = (uint32_t)ss_mpi_bit(k, i), mask = 0u - bit, *a = (uint32_t *)&r0, *b = (uint32_t *)&r1;
		size_t j;

		for (j = 0; j < sizeof(r0) / sizeof(uint32_t); j++) {
			uint32_t t = (a[j] ^ b[j]) & mask;

			a[j] ^= t;
			b[j] ^= t;
		}
		padd(e, &r1, &r0, &r1);
		padd(e, &r0, &r0, &r0);
		for (j = 0; j < sizeof(r0) / sizeof(uint32_t); j++) {
			uint32_t t = (a[j] ^ b[j]) & mask;

			a[j] ^= t;
			b[j] ^= t;
		}
	}
	*r = r0;
}

static void base(const struct ed *e, struct pt *b)
{
	struct ss_mpi one;

	ss_mpi_set_u32(&one, 1);
	ss_mpi_mont_to(&e->p, &b->x, &e->bx);
	ss_mpi_mont_to(&e->p, &b->y, &e->by);
	ss_mpi_mont_to(&e->p, &b->z, &one);
}

/* little-endian bytes */
static void from_le(struct ss_mpi *r, const uint8_t *buf, size_t len)
{
	uint8_t be[2 * SS_ED_MAX_LEN + 2];
	size_t i;

	for (i = 0; i < len; i++)
		be[i] = buf[len - 1 - i];
	ss_mpi_from_bytes(r, be, len);
}

static void to_le(const struct ss_mpi *a, uint8_t *buf, size_t len)
{
	uint8_t be[SS_ED_MAX_LEN];
	size_t i;

	ss_mpi_to_bytes(a, be, len);
	for (i = 0; i < len; i++)
		buf[i] = be[len - 1 - i];
}

static void encode(const struct ed *e, uint8_t *out, const struct pt *p)
{
	struct ss_mpi zi, x, y;

	ss_mpi_mont_from(&e->p, &zi, &p->z);
	ss_mpi_inv(&zi, &zi, &e->p.m);
	ss_mpi_mont_to(&e->p, &zi, &zi);
	fmul(e, &x, &p->x, &zi);
	fmul(e, &y, &p->y, &zi);
	ss_mpi_mont_from(&e->p, &x, &x);
	ss_mpi_mont_from(&e->p, &y, &y);
	memset(out, 0, e->len);
	to_le(&y, out, e->len);
	if (ss_mpi_is_odd(&x))
		out[e->len - 1] |= 0x80;
}

/* RFC 8032 5.1.3, 5.2.3 */
static int decode(const struct ed *e, struct pt *p, const uint8_t *in)
{
	uint8_t buf[SS_ED_MAX_LEN];
	struct ss_mpi y, yy, u, v, x, one;
	int sign = in[e->len - 1] >> 7;

	memcpy(buf, in, e->len);
	buf[e->len - 1] &= 0x7f;
	from_le(&y, buf, e->len);
	if (ss_mpi_cmp(&y, &e->p.m) >= 0)
		return -1;
	ss_mpi_set_u32(&one, 1);
	ss_mpi_mont_to(&e->p, &one, &one);
	ss_mpi_mont_to(&e->p, &y, &y);
	/* x^2 = (y^2 - 1) / (d y^2 - a) */
	fmul(e, &yy, &y, &y);
	fsub(e, &u, &yy, &one);
	fmul(e, &v, &yy, &e->d);
	fsub(e, &v, &v, &e->a);
	ss_mpi_mont_from(&e->p, &v, &v);
	if (ss_mpi_inv(&v, &v, &e->p.m) < 0)
		return -1;
	ss_mpi_mont_to(&e->p, &v, &v);
	fmul(e, &u, &u, &v);
	ss_mpi_mont_from(&e->p, &u, &u);
	if (ss_mpi_sqrt_mod(&x, &u, &e->p) < 0)
		return -1;
	if (ss_mpi_is_zero(&x) && sign)
		return -1;
	if (ss_mpi_is_odd(&x) != sign)
		ss_mpi_sub(&x, &e->p.m, &x);
	ss_mpi_mont_to(&e->p, &p->x, &x);
	p->y = y;
	p->z = one;
	return 0;
}

/* the digest of RFC 8032: SHA-512, or SHAKE256 (114 bytes) after dom4 */
static void hash_init(enum ss_ed_curve curve, struct ss_hash *h, bool dom)
{
	static const uint8_t dom4[10] = { 'S', 'i', 'g', 'E', 'd', '4', '4', '8', 0, 0 };

	if (curve == SS_ED25519) {
		ss_hash_init(h, SS_HASH_SHA512);
	} else {
		ss_hash_init(h, SS_HASH_SHAKE256);
		if (dom)
			ss_hash_update(h, dom4, sizeof(dom4));
	}
}

static void hash_final(enum ss_ed_curve curve, struct ss_hash *h, uint8_t *out)
{
	if (curve == SS_ED25519)
		ss_hash_final(h, out);
	else
		ss_hash_xof(h, out, 2 * SS_ED448_LEN);
}

size_t ss_ed_len(enum ss_ed_curve curve)
{
	return curve == SS_ED25519 ? SS_ED25519_LEN : SS_ED448_LEN;
}

/* the scalar and the prefix of a private key */
static void expand(const struct ed *e, enum ss_ed_curve curve, const uint8_t *priv, struct ss_mpi *s, uint8_t *prefix)
{
	uint8_t h[2 * SS_ED448_LEN];
	struct ss_hash ctx;

	hash_init(curve, &ctx, false);
	ss_hash_update(&ctx, priv, e->len);
	hash_final(curve, &ctx, h);
	if (curve == SS_ED25519) {
		h[0] &= 0xf8;
		h[31] &= 0x7f;
		h[31] |= 0x40;
	} else {
		h[0] &= 0xfc;
		h[56] = 0;
		h[55] |= 0x80;
	}
	from_le(s, h, e->len);
	memcpy(prefix, h + e->len, e->len);
	ss_ct_memzero(h, sizeof(h));
}

void ss_ed_public(enum ss_ed_curve curve, uint8_t *pub, const uint8_t *priv)
{
	uint8_t prefix[SS_ED_MAX_LEN];
	struct ss_mpi s;
	struct ed e;
	struct pt b, a;

	setup(&e, curve);
	expand(&e, curve, priv, &s, prefix);
	base(&e, &b);
	pmul(&e, &a, &s, &b);
	encode(&e, pub, &a);
	ss_ct_memzero(&s, sizeof(s));
	ss_ct_memzero(prefix, sizeof(prefix));
}

/* r = H(dom || parts) mod L */
static void hash_mod_l(const struct ed *e, enum ss_ed_curve curve, struct ss_mpi *r, const uint8_t *p1, size_t l1,
		       const uint8_t *p2, size_t l2, const uint8_t *msg, size_t len)
{
	uint8_t h[2 * SS_ED448_LEN];
	struct ss_hash ctx;
	struct ss_mpi t;

	hash_init(curve, &ctx, true);
	ss_hash_update(&ctx, p1, l1);
	if (p2)
		ss_hash_update(&ctx, p2, l2);
	ss_hash_update(&ctx, msg, len);
	hash_final(curve, &ctx, h);
	from_le(&t, h, 2 * e->len);
	ss_mpi_mod(r, &t, &e->l);
}

void ss_ed_sign(enum ss_ed_curve curve, uint8_t *sig, const uint8_t *priv, const uint8_t *msg, size_t len)
{
	uint8_t prefix[SS_ED_MAX_LEN], pub[SS_ED_MAX_LEN];
	struct ss_mpi s, r, k;
	struct ed e;
	struct pt b, p;

	setup(&e, curve);
	expand(&e, curve, priv, &s, prefix);
	base(&e, &b);
	pmul(&e, &p, &s, &b);
	encode(&e, pub, &p);
	hash_mod_l(&e, curve, &r, prefix, e.len, NULL, 0, msg, len);
	pmul(&e, &p, &r, &b);
	encode(&e, sig, &p);
	hash_mod_l(&e, curve, &k, sig, e.len, pub, e.len, msg, len);
	/* S = r + k s mod L */
	ss_mpi_mod(&s, &s, &e.l);
	ss_mpi_mod_mul(&k, &k, &s, &e.l);
	ss_mpi_mod_add(&k, &k, &r, &e.l);
	to_le(&k, sig + e.len, e.len);
	ss_ct_memzero(&s, sizeof(s));
	ss_ct_memzero(&r, sizeof(r));
	ss_ct_memzero(prefix, sizeof(prefix));
}

bool ss_ed_verify(enum ss_ed_curve curve, const uint8_t *pub, const uint8_t *sig, const uint8_t *msg, size_t len)
{
	uint8_t l1[SS_ED_MAX_LEN], l2[SS_ED_MAX_LEN];
	struct ss_mpi s, k;
	struct ed e;
	struct pt a, r, b, sb, ka;

	setup(&e, curve);
	from_le(&s, sig + e.len, e.len);
	if (ss_mpi_cmp(&s, &e.l) >= 0 || decode(&e, &a, pub) < 0 || decode(&e, &r, sig) < 0)
		return false;
	hash_mod_l(&e, curve, &k, sig, e.len, pub, e.len, msg, len);
	/* [S]B = R + [k]A */
	base(&e, &b);
	pmul(&e, &sb, &s, &b);
	pmul(&e, &ka, &k, &a);
	padd(&e, &ka, &ka, &r);
	encode(&e, l1, &sb);
	encode(&e, l2, &ka);
	return memcmp(l1, l2, e.len) == 0;
}

bool ss_x448(uint8_t out[SS_X448_LEN], const uint8_t scalar[SS_X448_LEN], const uint8_t *u)
{
	static const uint8_t five[SS_X448_LEN] = { 5 };
	struct ss_mpi_mont pm;
	struct ss_mpi p, k, x1, x2, z2, x3, z3, a, aa, b, bb, ee, c, d, da, cb, a24, t;
	uint8_t kb[SS_X448_LEN], acc = 0;
	uint32_t swap = 0;
	size_t i, j;

	ss_mpi_zero(&p);
	ss_mpi_set_bit(&p, 448);
	ss_mpi_zero(&t);
	ss_mpi_set_bit(&t, 224);
	ss_mpi_sub(&p, &p, &t);
	ss_mpi_sub_u32(&p, &p, 1);
	ss_mpi_mont_init(&pm, &p);
	/* decodeScalar448 */
	memcpy(kb, scalar, SS_X448_LEN);
	kb[0] &= 0xfc;
	kb[55] |= 0x80;
	from_le(&k, kb, SS_X448_LEN);
	from_le(&t, u ? u : five, SS_X448_LEN);
	ss_mpi_mod(&t, &t, &p);
	ss_mpi_mont_to(&pm, &x1, &t);
	ss_mpi_set_u32(&t, 1);
	ss_mpi_mont_to(&pm, &x2, &t);
	ss_mpi_zero(&z2);
	x3 = x1;
	z3 = x2;
	ss_mpi_set_u32(&t, 39081);
	ss_mpi_mont_to(&pm, &a24, &t);
	/* RFC 7748 5 */
	for (i = 448; i-- > 0;) {
		uint32_t kt = (uint32_t)ss_mpi_bit(&k, i), mask;
		struct ss_mpi *pairs[4] = { &x2, &x3, &z2, &z3 };

		swap ^= kt;
		mask = 0u - swap;
		for (j = 0; j < 2; j++) {
			size_t w;

			for (w = 0; w < SS_MPI_LIMBS; w++) {
				uint32_t v = (pairs[2 * j]->d[w] ^ pairs[2 * j + 1]->d[w]) & mask;

				pairs[2 * j]->d[w] ^= v;
				pairs[2 * j + 1]->d[w] ^= v;
			}
		}
		swap = kt;
		ss_mpi_mod_add(&a, &x2, &z2, &p);
		ss_mpi_mont_mul(&pm, &aa, &a, &a);
		ss_mpi_mod_sub(&b, &x2, &z2, &p);
		ss_mpi_mont_mul(&pm, &bb, &b, &b);
		ss_mpi_mod_sub(&ee, &aa, &bb, &p);
		ss_mpi_mod_add(&c, &x3, &z3, &p);
		ss_mpi_mod_sub(&d, &x3, &z3, &p);
		ss_mpi_mont_mul(&pm, &da, &d, &a);
		ss_mpi_mont_mul(&pm, &cb, &c, &b);
		ss_mpi_mod_add(&t, &da, &cb, &p);
		ss_mpi_mont_mul(&pm, &x3, &t, &t);
		ss_mpi_mod_sub(&t, &da, &cb, &p);
		ss_mpi_mont_mul(&pm, &t, &t, &t);
		ss_mpi_mont_mul(&pm, &z3, &x1, &t);
		ss_mpi_mont_mul(&pm, &x2, &aa, &bb);
		ss_mpi_mont_mul(&pm, &t, &a24, &ee);
		ss_mpi_mod_add(&t, &aa, &t, &p);
		ss_mpi_mont_mul(&pm, &z2, &ee, &t);
	}
	if (swap) {
		x2 = x3;
		z2 = z3;
	}
	ss_mpi_mont_from(&pm, &z2, &z2);
	ss_mpi_mont_from(&pm, &x2, &x2);
	if (ss_mpi_is_zero(&z2)) {
		ss_mpi_zero(&t);
	} else {
		ss_mpi_inv(&z2, &z2, &p);
		ss_mpi_mod_mul(&t, &x2, &z2, &p);
	}
	to_le(&t, out, SS_X448_LEN);
	ss_ct_memzero(kb, sizeof(kb));
	ss_ct_memzero(&k, sizeof(k));
	for (i = 0; i < SS_X448_LEN; i++)
		acc |= out[i];
	return acc != 0;
}
