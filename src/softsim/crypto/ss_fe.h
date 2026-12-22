/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Arithmetic modulo a 256-bit (or smaller) odd prime with Montgomery
 * multiplication (R = 2^256), eight 32-bit limbs, least significant first.
 * All operations take the same time for every value of their operands
 * (the exponent of ss_fe_pow is public).
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>

#define SS_FE_LIMBS 8

typedef struct {
	uint32_t v[SS_FE_LIMBS];
} ss_fe;

struct ss_field {
	ss_fe p;
	/* -p^-1 mod 2^32 */
	uint32_t n0;
	/* R^2 mod p */
	ss_fe rr;
};

extern const struct ss_field ss_field_25519;
extern const struct ss_field ss_field_p256;

/* Operands and results are reduced (< p); results may alias operands */
void ss_fe_add(ss_fe *r, const ss_fe *a, const ss_fe *b, const struct ss_field *f);
void ss_fe_sub(ss_fe *r, const ss_fe *a, const ss_fe *b, const struct ss_field *f);
/* a * b / R mod p */
void ss_fe_mul(ss_fe *r, const ss_fe *a, const ss_fe *b, const struct ss_field *f);
void ss_fe_to_mont(ss_fe *r, const ss_fe *a, const struct ss_field *f);
void ss_fe_from_mont(ss_fe *r, const ss_fe *a, const struct ss_field *f);
/* Montgomery form in and out; e is a plain big-endian 32-byte exponent */
void ss_fe_pow(ss_fe *r, const ss_fe *a, const uint8_t e[32], const struct ss_field *f);
/* a^(p-2): the inverse, 0 for 0 */
void ss_fe_inv(ss_fe *r, const ss_fe *a, const struct ss_field *f);

/* swap a and b when bit is 1 */
void ss_fe_cswap(ss_fe *a, ss_fe *b, uint32_t bit);
/* all ones when a == b, else 0 */
uint32_t ss_fe_eq(const ss_fe *a, const ss_fe *b);
/* a mod p for any 256-bit a below 2p... and up to 2^256 (one subtraction
 * per call, call twice for values below 3p) */
void ss_fe_reduce_once(ss_fe *a, const struct ss_field *f);

void ss_fe_from_be(ss_fe *r, const uint8_t in[32]);
void ss_fe_to_be(uint8_t out[32], const ss_fe *a);
void ss_fe_from_le(ss_fe *r, const uint8_t in[32]);
void ss_fe_to_le(uint8_t out[32], const ss_fe *a);
