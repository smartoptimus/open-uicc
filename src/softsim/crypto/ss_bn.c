/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Modular arithmetic for the OTASP key exchanges (see ss_bn.h): Montgomery
 * multiplication on 32-bit limbs (least significant limb first), the
 * exponentiation multiplying at every bit and keeping the product by a
 * mask, so that the sequence of operations depends on the lengths only.
 */

#include <string.h>
#include "ss_aes.h"
#include "ss_bn.h"

#define LIMBS (SS_BN_MAX_BYTES / 4)

struct mont {
	uint32_t m[LIMBS];
	uint32_t r2[LIMBS]; /* R^2 mod m, R = 2^(32 n) */
	uint32_t minv; /* -m^-1 mod 2^32 */
	size_t n;
};

/* r = a - b (n limbs); the borrow */
static uint32_t sub(uint32_t *r, const uint32_t *a, const uint32_t *b, size_t n)
{
	uint64_t borrow = 0;
	size_t i;

	for (i = 0; i < n; i++) {
		uint64_t d = (uint64_t)a[i] - b[i] - borrow;

		r[i] = (uint32_t)d;
		borrow = (d >> 32) & 1;
	}
	return (uint32_t)borrow;
}

/* r = mask ? a : r */
static void select_(uint32_t *r, const uint32_t *a, uint32_t mask, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		r[i] = (r[i] & ~mask) | (a[i] & mask);
}

/* r = (2 r + bit) mod m for r < m */
static void dbl_add(uint32_t *r, uint32_t bit, const uint32_t *m, size_t n)
{
	uint32_t t[LIMBS], carry = bit, top, borrow, mask;
	size_t i;

	for (i = 0; i < n; i++) {
		uint32_t v = r[i];

		r[i] = v << 1 | carry;
		carry = v >> 31;
	}
	top = carry;
	borrow = sub(t, r, m, n);
	/* subtract when the doubled value has a carry out, or no borrow */
	mask = (uint32_t)0 - (top | (borrow ^ 1));
	select_(r, t, mask, n);
	ss_ct_memzero(t, sizeof(t));
}

/* r = a mod m from bytes, most significant first */
static void reduce(uint32_t *r, const uint8_t *a, size_t len, const struct mont *c)
{
	size_t i;
	int j;

	memset(r, 0, c->n * 4);
	for (i = 0; i < len; i++)
		for (j = 7; j >= 0; j--)
			dbl_add(r, (a[i] >> j) & 1, c->m, c->n);
}

/* r = a b / R mod m, for a, b < m (CIOS) */
static void mont_mul(uint32_t *r, const uint32_t *a, const uint32_t *b, const struct mont *c)
{
	uint32_t t[LIMBS + 2] = { 0 }, u[LIMBS], borrow, mask;
	size_t i, j, n = c->n;

	for (i = 0; i < n; i++) {
		uint64_t carry = 0, s;
		uint32_t q;

		for (j = 0; j < n; j++) {
			s = (uint64_t)t[j] + (uint64_t)a[j] * b[i] + carry;
			t[j] = (uint32_t)s;
			carry = s >> 32;
		}
		s = (uint64_t)t[n] + carry;
		t[n] = (uint32_t)s;
		t[n + 1] = (uint32_t)(s >> 32);

		q = t[0] * c->minv;
		s = (uint64_t)t[0] + (uint64_t)q * c->m[0];
		carry = s >> 32;
		for (j = 1; j < n; j++) {
			s = (uint64_t)t[j] + (uint64_t)q * c->m[j] + carry;
			t[j - 1] = (uint32_t)s;
			carry = s >> 32;
		}
		s = (uint64_t)t[n] + carry;
		t[n - 1] = (uint32_t)s;
		t[n] = t[n + 1] + (uint32_t)(s >> 32);
	}
	borrow = sub(u, t, c->m, n);
	/* t < 2 m: subtract unless t < m */
	mask = (uint32_t)0 - (t[n] | (borrow ^ 1));
	memcpy(r, t, n * 4);
	select_(r, u, mask, n);
	ss_ct_memzero(t, sizeof(t));
	ss_ct_memzero(u, sizeof(u));
}

static int setup(struct mont *c, const uint8_t *m, size_t m_len)
{
	uint32_t x;
	size_t i;
	int k;

	/* leading zero bytes do not count */
	while (m_len && !m[0]) {
		m++;
		m_len--;
	}
	if (!m_len || m_len > SS_BN_MAX_BYTES || !(m[m_len - 1] & 1))
		return -1;
	memset(c, 0, sizeof(*c));
	c->n = (m_len + 3) / 4;
	for (i = 0; i < m_len; i++)
		c->m[i / 4] |= (uint32_t)m[m_len - 1 - i] << (8 * (i % 4));
	/* -m^-1 mod 2^32 by Newton's iteration: x = m^-1 to 5 bits at first */
	x = c->m[0];
	for (k = 0; k < 5; k++)
		x *= 2 - c->m[0] * x;
	c->minv = (uint32_t)0 - x;
	/* R^2 mod m: 1 doubled 64 n times */
	c->r2[0] = 1;
	if (c->n == 1 && c->m[0] == 1)
		c->r2[0] = 0;
	for (i = 0; i < 64 * c->n; i++)
		dbl_add(c->r2, 0, c->m, c->n);
	return 0;
}

static void to_bytes(uint8_t *out, size_t out_len, const uint32_t *a, size_t n)
{
	size_t i;

	for (i = 0; i < out_len; i++)
		out[out_len - 1 - i] = i / 4 < n ? (uint8_t)(a[i / 4] >> (8 * (i % 4))) : 0;
}

int ss_bn_modexp(uint8_t *out, const uint8_t *base, size_t base_len, const uint8_t *exp, size_t exp_len,
		 const uint8_t *m, size_t m_len)
{
	struct mont c;
	uint32_t b[LIMBS], acc[LIMBS], t[LIMBS], one[LIMBS] = { 1 };
	size_t i;
	int j;

	if (setup(&c, m, m_len) < 0)
		return -1;
	reduce(t, base, base_len, &c);
	mont_mul(b, t, c.r2, &c);
	/* acc = R mod m, the Montgomery form of 1 */
	mont_mul(acc, one, c.r2, &c);
	for (i = 0; i < exp_len; i++) {
		for (j = 7; j >= 0; j--) {
			uint32_t mask = (uint32_t)0 - (uint32_t)((exp[i] >> j) & 1);

			mont_mul(acc, acc, acc, &c);
			mont_mul(t, acc, b, &c);
			select_(acc, t, mask, c.n);
		}
	}
	mont_mul(t, acc, one, &c);
	to_bytes(out, m_len, t, c.n);
	ss_ct_memzero(b, sizeof(b));
	ss_ct_memzero(acc, sizeof(acc));
	ss_ct_memzero(t, sizeof(t));
	ss_ct_memzero(&c, sizeof(c));
	return 0;
}

int ss_bn_modmul(uint8_t *out, const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len, const uint8_t *m,
		 size_t m_len)
{
	struct mont c;
	uint32_t x[LIMBS], y[LIMBS], t[LIMBS];

	if (setup(&c, m, m_len) < 0)
		return -1;
	reduce(x, a, a_len, &c);
	reduce(y, b, b_len, &c);
	/* x y / R, then times R^2 / R */
	mont_mul(t, x, y, &c);
	mont_mul(x, t, c.r2, &c);
	to_bytes(out, m_len, x, c.n);
	ss_ct_memzero(x, sizeof(x));
	ss_ct_memzero(y, sizeof(y));
	ss_ct_memzero(t, sizeof(t));
	ss_ct_memzero(&c, sizeof(c));
	return 0;
}

int ss_bn_is_zero(const uint8_t *a, size_t len)
{
	uint8_t acc = 0;
	size_t i;

	for (i = 0; i < len; i++)
		acc |= a[i];
	return acc == 0;
}

int ss_bn_modinv_prime(uint8_t *out, const uint8_t *a, size_t a_len, const uint8_t *m, size_t m_len)
{
	uint8_t e[SS_BN_MAX_BYTES], r[SS_BN_MAX_BYTES];
	size_t i;
	int borrow = 2;

	if (!m_len || m_len > SS_BN_MAX_BYTES)
		return -1;
	/* a mod m must not be zero */
	if (ss_bn_modmul(r, a, a_len, (const uint8_t *)"\x01", 1, m, m_len) < 0 || ss_bn_is_zero(r, m_len))
		return -1;
	/* e = m - 2 */
	memcpy(e, m, m_len);
	for (i = m_len; i-- > 0 && borrow;) {
		int v = e[i] - borrow;

		borrow = v < 0;
		e[i] = (uint8_t)(v + (borrow ? 256 : 0));
	}
	if (borrow)
		return -1;
	return ss_bn_modexp(out, a, a_len, e, m_len, m, m_len);
}
