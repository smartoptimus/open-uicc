/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Elliptic curves y^2 = x^3 + a x + b over a prime field of up to 521 bits
 * (SEC 1 2.2.1, ANSI X9.62) with any domain parameters, as the Java Card
 * ECKey interface sets them: point encoding and decoding (SEC 1 2.3.3,
 * 2.3.4, compressed points with the square roots of Tonelli and Shanks),
 * scalar multiplication by a Montgomery ladder over all the bits of the
 * order, and the sum of two products for signature verification.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "ss_mpi.h"

#define SS_ECP_MAX_BITS 521
#define SS_ECP_MAX_BYTES ((SS_ECP_MAX_BITS + 7) / 8)

struct ss_ecp_curve {
	struct ss_mpi_mont p;
	struct ss_mpi a, b; /* in the Montgomery form */
	struct ss_mpi gx, gy; /* the generator, affine, plain */
	struct ss_mpi n; /* its order */
	size_t len; /* bytes of a field element */
};

/* An affine point; inf for the point at infinity */
struct ss_ecp_point {
	struct ss_mpi x, y;
	bool inf;
};

/* Domain parameters from big-endian bytes, the generator encoded (SEC 1
 * 2.3.4). -1 if p is not odd and above 3, too long, a or b not below p, n
 * zero, or G not on the curve. */
int ss_ecp_curve_init(struct ss_ecp_curve *c, const uint8_t *p, size_t p_len, const uint8_t *a, size_t a_len,
		      const uint8_t *b, size_t b_len, const uint8_t *g, size_t g_len, const uint8_t *n, size_t n_len);

/* Decode a point: 04 x y, 02 or 03 x; -1 if invalid or not on the curve */
int ss_ecp_decode(const struct ss_ecp_curve *c, struct ss_ecp_point *pt, const uint8_t *buf, size_t len);
/* Encode a point uncompressed (1 + 2 len bytes) or compressed (1 + len);
 * the length, -1 for the point at infinity */
int ss_ecp_encode(const struct ss_ecp_curve *c, const struct ss_ecp_point *pt, bool compressed, uint8_t *buf);
bool ss_ecp_on_curve(const struct ss_ecp_curve *c, const struct ss_ecp_point *pt);

/* r = k P (P NULL: the generator) */
void ss_ecp_mul(const struct ss_ecp_curve *c, struct ss_ecp_point *r, const struct ss_mpi *k,
		const struct ss_ecp_point *pt);
/* r = P + Q */
void ss_ecp_add(const struct ss_ecp_curve *c, struct ss_ecp_point *r, const struct ss_ecp_point *p,
		const struct ss_ecp_point *q);

/* x = sqrt(a) mod an odd prime p, a < p; -1 if a is not a square */
int ss_mpi_sqrt_mod(struct ss_mpi *x, const struct ss_mpi *a, const struct ss_mpi_mont *p);
