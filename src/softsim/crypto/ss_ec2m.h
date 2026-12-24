/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Elliptic curves y^2 + x y = x^3 + a x^2 + b over a binary field GF(2^m)
 * in polynomial basis, m up to 571, the reduction polynomial a trinomial or
 * a pentanomial (SEC 1 2.2.2, ANSI X9.62), as the Java Card ECKey sets
 * them: point encoding and decoding (SEC 1 2.3.3, 2.3.4, compressed points
 * with the half-trace, odd m), scalar multiplication by the Montgomery
 * ladder of Lopez and Dahab on x and Z, the addition of affine points.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "ss_mpi.h"

#define SS_EC2M_MAX_M 571
#define SS_EC2M_LIMBS ((SS_EC2M_MAX_M + 32) / 32)

typedef uint32_t ss_gf2m[SS_EC2M_LIMBS];

struct ss_ec2m_curve {
	size_t m; /* degree */
	ss_gf2m f; /* the reduction polynomial, bit m set */
	ss_gf2m a, b;
	ss_gf2m gx, gy;
	struct ss_mpi n; /* order of the generator */
	size_t len; /* bytes of a field element */
};

struct ss_ec2m_point {
	ss_gf2m x, y;
	bool inf;
};

/* Domain parameters: m and the exponents of the middle terms (k2 = k3 = 0
 * for a trinomial x^m + x^k1 + 1; m > k1 > k2 > k3 > 0 otherwise); a, b
 * and n big-endian, the generator encoded. -1 if invalid. */
int ss_ec2m_curve_init(struct ss_ec2m_curve *c, size_t m, size_t k1, size_t k2, size_t k3, const uint8_t *a,
		       size_t a_len, const uint8_t *b, size_t b_len, const uint8_t *g, size_t g_len, const uint8_t *n,
		       size_t n_len);
int ss_ec2m_decode(const struct ss_ec2m_curve *c, struct ss_ec2m_point *pt, const uint8_t *buf, size_t len);
int ss_ec2m_encode(const struct ss_ec2m_curve *c, const struct ss_ec2m_point *pt, bool compressed, uint8_t *buf);
bool ss_ec2m_on_curve(const struct ss_ec2m_curve *c, const struct ss_ec2m_point *pt);
/* r = k P (P NULL: the generator) */
void ss_ec2m_mul(const struct ss_ec2m_curve *c, struct ss_ec2m_point *r, const struct ss_mpi *k,
		 const struct ss_ec2m_point *pt);
void ss_ec2m_add(const struct ss_ec2m_curve *c, struct ss_ec2m_point *r, const struct ss_ec2m_point *p,
		 const struct ss_ec2m_point *q);
/* A field element to and from len big-endian bytes */
void ss_gf2m_from_bytes(ss_gf2m a, const uint8_t *buf, size_t len);
void ss_gf2m_to_bytes(const ss_gf2m a, uint8_t *buf, size_t len);
