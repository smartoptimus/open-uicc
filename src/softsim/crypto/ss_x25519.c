/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * X25519 (RFC 7748 section 5): Montgomery ladder on the u coordinate.
 */

#include <string.h>
#include "ss_aes.h"
#include "ss_ec.h"
#include "ss_fe.h"

bool ss_x25519(uint8_t out[SS_X25519_LEN], const uint8_t scalar[SS_X25519_LEN], const uint8_t *u)
{
	const struct ss_field *f = &ss_field_25519;
	static const uint8_t base[SS_X25519_LEN] = { 9 };
	const ss_fe one = { { 1 } }, a24_plain = { { 121665 } };
	uint8_t k[SS_X25519_LEN], u_bytes[SS_X25519_LEN], zero[SS_X25519_LEN] = { 0 };
	ss_fe x1, x2, z2, x3, z3, a, aa, b, bb, e, c, d, da, cb, a24, t;
	uint32_t swap = 0, bit;
	int i;
	bool ok;

	/* clamp the scalar (decodeScalar25519) */
	memcpy(k, scalar, sizeof(k));
	k[0] &= 248;
	k[31] &= 127;
	k[31] |= 64;
	/* the top bit of u is ignored, a value >= p is reduced */
	memcpy(u_bytes, u ? u : base, sizeof(u_bytes));
	u_bytes[31] &= 127;
	ss_fe_from_le(&x1, u_bytes);
	ss_fe_reduce_once(&x1, f);

	ss_fe_to_mont(&x1, &x1, f);
	ss_fe_to_mont(&a24, &a24_plain, f);
	ss_fe_to_mont(&x2, &one, f);
	memset(&z2, 0, sizeof(z2));
	x3 = x1;
	z3 = x2;

	for (i = 254; i >= 0; i--) {
		bit = (k[i / 8] >> (i % 8)) & 1;
		swap ^= bit;
		ss_fe_cswap(&x2, &x3, swap);
		ss_fe_cswap(&z2, &z3, swap);
		swap = bit;

		ss_fe_add(&a, &x2, &z2, f);
		ss_fe_mul(&aa, &a, &a, f);
		ss_fe_sub(&b, &x2, &z2, f);
		ss_fe_mul(&bb, &b, &b, f);
		ss_fe_sub(&e, &aa, &bb, f);
		ss_fe_add(&c, &x3, &z3, f);
		ss_fe_sub(&d, &x3, &z3, f);
		ss_fe_mul(&da, &d, &a, f);
		ss_fe_mul(&cb, &c, &b, f);
		ss_fe_add(&t, &da, &cb, f);
		ss_fe_mul(&x3, &t, &t, f);
		ss_fe_sub(&t, &da, &cb, f);
		ss_fe_mul(&t, &t, &t, f);
		ss_fe_mul(&z3, &x1, &t, f);
		ss_fe_mul(&x2, &aa, &bb, f);
		ss_fe_mul(&t, &a24, &e, f);
		ss_fe_add(&t, &aa, &t, f);
		ss_fe_mul(&z2, &e, &t, f);
	}
	ss_fe_cswap(&x2, &x3, swap);
	ss_fe_cswap(&z2, &z3, swap);

	ss_fe_inv(&z2, &z2, f);
	ss_fe_mul(&x2, &x2, &z2, f);
	ss_fe_from_mont(&x2, &x2, f);
	ss_fe_to_le(out, &x2);
	ok = ss_ct_memcmp(out, zero, SS_X25519_LEN) != 0;

	ss_ct_memzero(k, sizeof(k));
	ss_ct_memzero(&x2, sizeof(x2));
	ss_ct_memzero(&z2, sizeof(z2));
	ss_ct_memzero(&x3, sizeof(x3));
	ss_ct_memzero(&z3, sizeof(z3));
	return ok;
}
