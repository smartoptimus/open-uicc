/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Unsigned multiple precision integers (see ss_mpi.h).
 *
 * Montgomery multiplication is the CIOS method (Koc, Acar, Kaliski,
 * "Analyzing and comparing Montgomery multiplication algorithms", 1996),
 * the exponentiation a fixed window of 4 bits whose table entry is chosen by
 * reading all of them. Inverses: the binary algorithm for an odd modulus
 * (Menezes et al., Handbook of Applied Cryptography 14.61, with the
 * coefficients kept modulo m), Newton's iteration modulo a power of two and
 * the Chinese remainder theorem for an even one.
 */

#include <string.h>
#include "ss_mpi.h"

#define N SS_MPI_LIMBS

void ss_mpi_zero(struct ss_mpi *a)
{
	memset(a, 0, sizeof(*a));
}

void ss_mpi_set_u32(struct ss_mpi *a, uint32_t v)
{
	ss_mpi_zero(a);
	a->d[0] = v;
}

int ss_mpi_from_bytes(struct ss_mpi *a, const uint8_t *buf, size_t len)
{
	size_t i;

	ss_mpi_zero(a);
	/* leading zeros do not count */
	while (len > 0 && buf[0] == 0) {
		buf++;
		len--;
	}
	if (len > SS_MPI_BYTES)
		return -1;
	for (i = 0; i < len; i++)
		a->d[i / 4] |= (uint32_t)buf[len - 1 - i] << (8 * (i % 4));
	return 0;
}

int ss_mpi_to_bytes(const struct ss_mpi *a, uint8_t *buf, size_t len)
{
	size_t i;

	if (ss_mpi_bytes(a) > len)
		return -1;
	for (i = 0; i < len; i++)
		buf[len - 1 - i] = i < SS_MPI_BYTES ? (uint8_t)(a->d[i / 4] >> (8 * (i % 4))) : 0;
	return 0;
}

/* significant limbs */
static size_t limbs(const struct ss_mpi *a)
{
	size_t n = N;

	while (n > 0 && a->d[n - 1] == 0)
		n--;
	return n;
}

size_t ss_mpi_bits(const struct ss_mpi *a)
{
	size_t n = limbs(a);
	uint32_t top;
	size_t bits;

	if (n == 0)
		return 0;
	top = a->d[n - 1];
	bits = 32 * (n - 1);
	while (top) {
		bits++;
		top >>= 1;
	}
	return bits;
}

size_t ss_mpi_bytes(const struct ss_mpi *a)
{
	return (ss_mpi_bits(a) + 7) / 8;
}

int ss_mpi_bit(const struct ss_mpi *a, size_t i)
{
	if (i >= SS_MPI_BITS)
		return 0;
	return (a->d[i / 32] >> (i % 32)) & 1;
}

void ss_mpi_set_bit(struct ss_mpi *a, size_t i)
{
	if (i < SS_MPI_BITS)
		a->d[i / 32] |= 1u << (i % 32);
}

bool ss_mpi_is_zero(const struct ss_mpi *a)
{
	uint32_t acc = 0;
	size_t i;

	for (i = 0; i < N; i++)
		acc |= a->d[i];
	return acc == 0;
}

bool ss_mpi_is_odd(const struct ss_mpi *a)
{
	return a->d[0] & 1;
}

int ss_mpi_cmp(const struct ss_mpi *a, const struct ss_mpi *b)
{
	size_t i = N;

	while (i-- > 0) {
		if (a->d[i] != b->d[i])
			return a->d[i] > b->d[i] ? 1 : -1;
	}
	return 0;
}

int ss_mpi_cmp_u32(const struct ss_mpi *a, uint32_t v)
{
	struct ss_mpi b;

	ss_mpi_set_u32(&b, v);
	return ss_mpi_cmp(a, &b);
}

/* r = a + b over n limbs; the carry */
static uint32_t add_n(uint32_t *r, const uint32_t *a, const uint32_t *b, size_t n)
{
	uint64_t c = 0;
	size_t i;

	for (i = 0; i < n; i++) {
		c += (uint64_t)a[i] + b[i];
		r[i] = (uint32_t)c;
		c >>= 32;
	}
	return (uint32_t)c;
}

/* r = a - b over n limbs; the borrow */
static uint32_t sub_n(uint32_t *r, const uint32_t *a, const uint32_t *b, size_t n)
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

/* r = mask ? a : r over n limbs */
static void select_n(uint32_t *r, const uint32_t *a, uint32_t mask, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		r[i] = (r[i] & ~mask) | (a[i] & mask);
}

uint32_t ss_mpi_add(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b)
{
	return add_n(r->d, a->d, b->d, N);
}

uint32_t ss_mpi_sub(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b)
{
	return sub_n(r->d, a->d, b->d, N);
}

uint32_t ss_mpi_add_u32(struct ss_mpi *r, const struct ss_mpi *a, uint32_t v)
{
	struct ss_mpi b;

	ss_mpi_set_u32(&b, v);
	return ss_mpi_add(r, a, &b);
}

uint32_t ss_mpi_sub_u32(struct ss_mpi *r, const struct ss_mpi *a, uint32_t v)
{
	struct ss_mpi b;

	ss_mpi_set_u32(&b, v);
	return ss_mpi_sub(r, a, &b);
}

void ss_mpi_shl(struct ss_mpi *r, const struct ss_mpi *a, size_t k)
{
	size_t w = k / 32, s = k % 32, i;
	struct ss_mpi t;

	ss_mpi_zero(&t);
	for (i = N; i-- > w;) {
		uint32_t v = a->d[i - w] << s;

		if (s && i - w > 0)
			v |= a->d[i - w - 1] >> (32 - s);
		t.d[i] = v;
	}
	*r = t;
}

void ss_mpi_shr(struct ss_mpi *r, const struct ss_mpi *a, size_t k)
{
	size_t w = k / 32, s = k % 32, i;
	struct ss_mpi t;

	ss_mpi_zero(&t);
	for (i = 0; i + w < N; i++) {
		uint32_t v = a->d[i + w] >> s;

		if (s && i + w + 1 < N)
			v |= a->d[i + w + 1] << (32 - s);
		t.d[i] = v;
	}
	*r = t;
}

/* r = a * b mod 2^SS_MPI_BITS; the bits above (non-zero: overflow) */
static uint32_t mul_trunc(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b)
{
	size_t na = limbs(a), nb = limbs(b), i, j;
	uint32_t over = 0;
	struct ss_mpi t;

	ss_mpi_zero(&t);
	for (i = 0; i < na; i++) {
		uint64_t c = 0;

		for (j = 0; j < nb; j++) {
			uint64_t v = (uint64_t)a->d[i] * b->d[j] + c;

			if (i + j < N) {
				v += t.d[i + j];
				t.d[i + j] = (uint32_t)v;
			} else {
				over |= (uint32_t)v;
			}
			c = v >> 32;
		}
		if (i + nb < N)
			t.d[i + nb] = (uint32_t)c;
		else
			over |= (uint32_t)c;
	}
	*r = t;
	return over;
}

int ss_mpi_mul(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b)
{
	return mul_trunc(r, a, b) ? -1 : 0;
}

int ss_mpi_div(struct ss_mpi *q, struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b)
{
	size_t nb = limbs(b) + 1, bits = ss_mpi_bits(a), i;
	struct ss_mpi qq, rr, t;

	if (nb == 1)
		return -1;
	if (nb > N)
		nb = N;
	ss_mpi_zero(&qq);
	ss_mpi_zero(&rr);
	/* the remainder stays below 2 b, so nb limbs are enough for it */
	for (i = bits; i-- > 0;) {
		uint32_t carry = 0, borrow;
		size_t j;

		for (j = 0; j < nb; j++) {
			uint32_t v = rr.d[j];

			rr.d[j] = v << 1 | carry;
			carry = v >> 31;
		}
		rr.d[0] |= (uint32_t)ss_mpi_bit(a, i);
		borrow = sub_n(t.d, rr.d, b->d, nb);
		if (!borrow || carry) {
			memcpy(rr.d, t.d, nb * sizeof(uint32_t));
			ss_mpi_set_bit(&qq, i);
		}
	}
	if (q)
		*q = qq;
	if (r)
		*r = rr;
	return 0;
}

uint32_t ss_mpi_mod_u32(const struct ss_mpi *a, uint32_t v)
{
	uint64_t r = 0;
	size_t i = N;

	while (i-- > 0)
		r = ((r << 32) | a->d[i]) % v;
	return (uint32_t)r;
}

int ss_mpi_mod(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *m)
{
	if (ss_mpi_cmp(a, m) < 0) {
		if (ss_mpi_is_zero(m))
			return -1;
		*r = *a;
		return 0;
	}
	return ss_mpi_div(NULL, r, a, m);
}

void ss_mpi_gcd(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b)
{
	struct ss_mpi u = *a, v = *b;
	size_t shift = 0;

	if (ss_mpi_is_zero(&u)) {
		*r = v;
		return;
	}
	if (ss_mpi_is_zero(&v)) {
		*r = u;
		return;
	}
	while (!ss_mpi_is_odd(&u) && !ss_mpi_is_odd(&v)) {
		ss_mpi_shr(&u, &u, 1);
		ss_mpi_shr(&v, &v, 1);
		shift++;
	}
	while (!ss_mpi_is_odd(&u))
		ss_mpi_shr(&u, &u, 1);
	while (!ss_mpi_is_zero(&v)) {
		while (!ss_mpi_is_odd(&v))
			ss_mpi_shr(&v, &v, 1);
		if (ss_mpi_cmp(&u, &v) > 0) {
			struct ss_mpi t = u;

			u = v;
			v = t;
		}
		ss_mpi_sub(&v, &v, &u);
	}
	ss_mpi_shl(r, &u, shift);
}

void ss_mpi_mod_add(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b, const struct ss_mpi *m)
{
	struct ss_mpi t, u;
	uint32_t carry = ss_mpi_add(&t, a, b), borrow = ss_mpi_sub(&u, &t, m);

	/* t - m when t >= m (or t overflowed) */
	select_n(t.d, u.d, 0u - (carry | (borrow ^ 1)), N);
	*r = t;
}

void ss_mpi_mod_sub(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b, const struct ss_mpi *m)
{
	struct ss_mpi t, u;
	uint32_t borrow = ss_mpi_sub(&t, a, b);

	ss_mpi_add(&u, &t, m);
	select_n(t.d, u.d, 0u - borrow, N);
	*r = t;
}

/* (x + m) / 2 or x / 2, whichever is whole, for x < m and an odd m */
static void half_mod(struct ss_mpi *x, const struct ss_mpi *m)
{
	uint32_t carry = 0;

	if (ss_mpi_is_odd(x))
		carry = ss_mpi_add(x, x, m);
	ss_mpi_shr(x, x, 1);
	if (carry)
		ss_mpi_set_bit(x, SS_MPI_BITS - 1);
}

/* a^-1 mod an odd m, a < m */
static int inv_odd(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *m)
{
	struct ss_mpi u = *a, v = *m, x1, x2;

	if (ss_mpi_is_zero(&u))
		return -1;
	ss_mpi_set_u32(&x1, 1);
	ss_mpi_zero(&x2);
	while (ss_mpi_cmp_u32(&u, 1) != 0 && ss_mpi_cmp_u32(&v, 1) != 0) {
		if (ss_mpi_is_zero(&u) || ss_mpi_is_zero(&v))
			return -1;
		while (!ss_mpi_is_odd(&u)) {
			ss_mpi_shr(&u, &u, 1);
			half_mod(&x1, m);
		}
		while (!ss_mpi_is_odd(&v)) {
			ss_mpi_shr(&v, &v, 1);
			half_mod(&x2, m);
		}
		if (ss_mpi_cmp(&u, &v) >= 0) {
			ss_mpi_sub(&u, &u, &v);
			ss_mpi_mod_sub(&x1, &x1, &x2, m);
		} else {
			ss_mpi_sub(&v, &v, &u);
			ss_mpi_mod_sub(&x2, &x2, &x1, m);
		}
	}
	*r = ss_mpi_cmp_u32(&u, 1) == 0 ? x1 : x2;
	return 0;
}

/* keep the low bits of a */
static void mask_bits(struct ss_mpi *a, size_t bits)
{
	size_t i;

	for (i = 0; i < N; i++) {
		if (32 * i >= bits)
			a->d[i] = 0;
		else if (32 * i + 32 > bits)
			a->d[i] &= (1u << (bits - 32 * i)) - 1;
	}
}

/* a^-1 mod 2^s for an odd a: Newton's iteration x = x (2 - a x) */
static void inv_pow2(struct ss_mpi *r, const struct ss_mpi *a, size_t s)
{
	struct ss_mpi x, t, two;
	size_t prec;

	ss_mpi_set_u32(&x, 1);
	ss_mpi_set_u32(&two, 2);
	for (prec = 1; prec < s; prec *= 2) {
		mul_trunc(&t, a, &x);
		ss_mpi_sub(&t, &two, &t);
		mul_trunc(&x, &x, &t);
		mask_bits(&x, s);
	}
	mask_bits(&x, s);
	*r = x;
}

int ss_mpi_inv(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *m)
{
	struct ss_mpi aa, mo, x1, x2, t, y;
	size_t s = 0;

	if (ss_mpi_cmp_u32(m, 2) < 0 || ss_mpi_mod(&aa, a, m) < 0)
		return -1;
	if (ss_mpi_is_odd(m))
		return inv_odd(r, &aa, m);
	/* m = mo 2^s with mo odd; a must be odd */
	if (!ss_mpi_is_odd(&aa))
		return -1;
	mo = *m;
	while (!ss_mpi_is_odd(&mo)) {
		ss_mpi_shr(&mo, &mo, 1);
		s++;
	}
	if (ss_mpi_cmp_u32(&mo, 1) == 0) {
		ss_mpi_set_u32(&x1, 0);
	} else {
		ss_mpi_mod(&t, &aa, &mo);
		if (inv_odd(&x1, &t, &mo) < 0)
			return -1;
	}
	inv_pow2(&x2, &aa, s);
	/* x = x1 + mo ((x2 - x1) mo^-1 mod 2^s) */
	inv_pow2(&y, &mo, s);
	ss_mpi_sub(&t, &x2, &x1);
	mask_bits(&t, s);
	mul_trunc(&t, &t, &y);
	mask_bits(&t, s);
	if (ss_mpi_mul(&t, &t, &mo) < 0)
		return -1;
	ss_mpi_add(r, &t, &x1);
	return 0;
}

/* r = 2 r mod m for r < m over n limbs */
static void dbl_mod(uint32_t *r, const uint32_t *m, size_t n)
{
	uint32_t t[N], carry = 0, borrow;
	size_t i;

	for (i = 0; i < n; i++) {
		uint32_t v = r[i];

		r[i] = v << 1 | carry;
		carry = v >> 31;
	}
	borrow = sub_n(t, r, m, n);
	select_n(r, t, 0u - (carry | (borrow ^ 1)), n);
}

int ss_mpi_mont_init(struct ss_mpi_mont *ctx, const struct ss_mpi *m)
{
	uint32_t inv = 1;
	size_t i;

	if (!ss_mpi_is_odd(m) || ss_mpi_cmp_u32(m, 3) < 0)
		return -1;
	memset(ctx, 0, sizeof(*ctx));
	ctx->m = *m;
	ctx->n = limbs(m);
	/* Newton: inv = m0^-1 mod 2^32 */
	for (i = 0; i < 5; i++)
		inv *= 2 - m->d[0] * inv;
	ctx->minv = 0u - inv;
	/* R^2 mod m by doubling 1 */
	ss_mpi_set_u32(&ctx->r2, 1);
	for (i = 0; i < 64 * ctx->n; i++)
		dbl_mod(ctx->r2.d, m->d, ctx->n);
	return 0;
}

void ss_mpi_mont_mul(const struct ss_mpi_mont *ctx, struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b)
{
	size_t n = ctx->n, i, j;
	uint32_t t[N + 2], u[N + 1];
	const uint32_t *m = ctx->m.d;
	uint32_t borrow;

	memset(t, 0, sizeof(t));
	for (i = 0; i < n; i++) {
		uint64_t c = 0, v;
		uint32_t q;

		for (j = 0; j < n; j++) {
			v = (uint64_t)a->d[j] * b->d[i] + t[j] + c;
			t[j] = (uint32_t)v;
			c = v >> 32;
		}
		v = (uint64_t)t[n] + c;
		t[n] = (uint32_t)v;
		t[n + 1] = (uint32_t)(v >> 32);
		q = t[0] * ctx->minv;
		v = (uint64_t)q * m[0] + t[0];
		c = v >> 32;
		for (j = 1; j < n; j++) {
			v = (uint64_t)q * m[j] + t[j] + c;
			t[j - 1] = (uint32_t)v;
			c = v >> 32;
		}
		v = (uint64_t)t[n] + c;
		t[n - 1] = (uint32_t)v;
		t[n] = t[n + 1] + (uint32_t)(v >> 32);
	}
	/* t < 2 m: subtract m once if t >= m */
	borrow = sub_n(u, t, m, n);
	select_n(t, u, 0u - ((t[n] & 1) | (borrow ^ 1)), n);
	ss_mpi_zero(r);
	memcpy(r->d, t, n * sizeof(uint32_t));
}

void ss_mpi_mont_to(const struct ss_mpi_mont *ctx, struct ss_mpi *r, const struct ss_mpi *a)
{
	ss_mpi_mont_mul(ctx, r, a, &ctx->r2);
}

void ss_mpi_mont_from(const struct ss_mpi_mont *ctx, struct ss_mpi *r, const struct ss_mpi *a)
{
	struct ss_mpi one;

	ss_mpi_set_u32(&one, 1);
	ss_mpi_mont_mul(ctx, r, a, &one);
}

void ss_mpi_mont_exp(const struct ss_mpi_mont *ctx, struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *e,
		     size_t ebits)
{
	struct ss_mpi tab[16], acc, base, sel;
	size_t i, k, w;

	if (ebits == 0)
		ebits = ss_mpi_bits(e);
	ss_mpi_mod(&base, a, &ctx->m);
	/* tab[i] = a^i in the Montgomery form; tab[0] = R mod m */
	ss_mpi_set_u32(&acc, 1);
	ss_mpi_mont_to(ctx, &tab[0], &acc);
	ss_mpi_mont_to(ctx, &tab[1], &base);
	for (i = 2; i < 16; i++)
		ss_mpi_mont_mul(ctx, &tab[i], &tab[i - 1], &tab[1]);
	acc = tab[0];
	w = (ebits + 3) / 4;
	while (w-- > 0) {
		uint32_t idx = 0;

		for (k = 0; k < 4; k++) {
			ss_mpi_mont_mul(ctx, &acc, &acc, &acc);
			idx |= (uint32_t)ss_mpi_bit(e, 4 * w + k) << k;
		}
		ss_mpi_zero(&sel);
		for (i = 0; i < 16; i++)
			select_n(sel.d, tab[i].d, 0u - (uint32_t)(i == idx), ctx->n);
		ss_mpi_mont_mul(ctx, &acc, &acc, &sel);
	}
	ss_mpi_mont_from(ctx, r, &acc);
	memset(tab, 0, sizeof(tab));
}

int ss_mpi_mod_mul(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b, const struct ss_mpi *m)
{
	struct ss_mpi_mont ctx;
	struct ss_mpi x, y;

	if (ss_mpi_mont_init(&ctx, m) < 0)
		return -1;
	ss_mpi_mod(&x, a, m);
	ss_mpi_mod(&y, b, m);
	ss_mpi_mont_to(&ctx, &x, &x);
	ss_mpi_mont_mul(&ctx, r, &x, &y);
	return 0;
}

int ss_mpi_mod_exp(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *e, const struct ss_mpi *m)
{
	struct ss_mpi_mont ctx;

	if (ss_mpi_mont_init(&ctx, m) < 0)
		return -1;
	ss_mpi_mont_exp(&ctx, r, a, e, 0);
	return 0;
}

int ss_mpi_random_below(struct ss_mpi *r, const struct ss_mpi *m, ss_mpi_rng rng, void *arg)
{
	size_t bits = ss_mpi_bits(m), bytes = (bits + 7) / 8, tries;
	uint8_t buf[SS_MPI_BYTES];

	if (bits < 2)
		return -1;
	for (tries = 0; tries < 1000; tries++) {
		if (rng(arg, buf, bytes) < 0)
			return -1;
		if (bits % 8)
			buf[0] &= (uint8_t)((1u << (bits % 8)) - 1);
		ss_mpi_from_bytes(r, buf, bytes);
		if (!ss_mpi_is_zero(r) && ss_mpi_cmp(r, m) < 0) {
			memset(buf, 0, bytes);
			return 0;
		}
	}
	return -1;
}

static const uint16_t small_primes[] = {
	3,   5,	  7,   11,  13,	 17,  19,  23,	29,  31,  37,  41,  43,	 47,  53,  59,	61,  67,  71,  73,  79,
	83,  89,  97,  101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191,
	193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311,
	313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439,
	443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541, 547, 557, 563, 569, 571, 577,
	587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653, 659, 661, 673, 677, 683, 691, 701, 709,
	719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797, 809, 811, 821, 823, 827, 829, 839, 853, 857,
	859, 863, 877, 881, 883, 887, 907, 911, 919, 929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997,
};

bool ss_mpi_is_prime(const struct ss_mpi *a, int rounds, ss_mpi_rng rng, void *arg)
{
	struct ss_mpi_mont ctx;
	struct ss_mpi m1, d, x, b, three;
	size_t s = 0, i;
	int k;

	if (ss_mpi_cmp_u32(a, 2) == 0)
		return true;
	if (ss_mpi_cmp_u32(a, 2) < 0 || !ss_mpi_is_odd(a))
		return false;
	for (i = 0; i < sizeof(small_primes) / sizeof(small_primes[0]); i++) {
		if (ss_mpi_cmp_u32(a, small_primes[i]) == 0)
			return true;
		if (ss_mpi_mod_u32(a, small_primes[i]) == 0)
			return false;
	}
	if (ss_mpi_mont_init(&ctx, a) < 0)
		return false;
	ss_mpi_sub_u32(&m1, a, 1);
	d = m1;
	while (!ss_mpi_is_odd(&d)) {
		ss_mpi_shr(&d, &d, 1);
		s++;
	}
	/* bases in [2, a - 2] */
	ss_mpi_sub_u32(&three, a, 3);
	for (k = 0; k < rounds; k++) {
		if (ss_mpi_random_below(&b, &three, rng, arg) < 0)
			return false;
		ss_mpi_add_u32(&b, &b, 1);
		ss_mpi_mont_exp(&ctx, &x, &b, &d, 0);
		if (ss_mpi_cmp_u32(&x, 1) == 0 || ss_mpi_cmp(&x, &m1) == 0)
			continue;
		for (i = 1; i < s; i++) {
			ss_mpi_mod_mul(&x, &x, &x, a);
			if (ss_mpi_cmp(&x, &m1) == 0)
				break;
		}
		if (i >= s)
			return false;
	}
	return true;
}

int ss_mpi_gen_prime(struct ss_mpi *p, size_t bits, const struct ss_mpi *e, ss_mpi_rng rng, void *arg)
{
	size_t bytes = (bits + 7) / 8, tries;
	uint8_t buf[SS_MPI_BYTES / 2 + 1];
	int rounds = bits >= 1024 ? 5 : bits >= 512 ? 7 : bits >= 256 ? 10 : 20;

	if (bits < 16 || bits > SS_MPI_BITS / 2)
		return -1;
	for (tries = 0; tries < 100000; tries++) {
		struct ss_mpi t, g;

		if (rng(arg, buf, bytes) < 0)
			return -1;
		ss_mpi_from_bytes(p, buf, bytes);
		mask_bits(p, bits);
		ss_mpi_set_bit(p, bits - 1);
		ss_mpi_set_bit(p, bits - 2);
		p->d[0] |= 1;
		if (e) {
			ss_mpi_sub_u32(&t, p, 1);
			ss_mpi_gcd(&g, &t, e);
			if (ss_mpi_cmp_u32(&g, 1) != 0)
				continue;
		}
		if (ss_mpi_is_prime(p, rounds, rng, arg)) {
			memset(buf, 0, sizeof(buf));
			return 0;
		}
	}
	return -1;
}
