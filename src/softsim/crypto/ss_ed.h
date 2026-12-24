/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * EdDSA (RFC 8032) on Ed25519 and Ed448 without context or prehash, and the
 * X448 function of RFC 7748 (X25519 is ss_x25519() of ss_ec.h).
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum ss_ed_curve {
	SS_ED25519,
	SS_ED448,
};

#define SS_ED25519_LEN 32
#define SS_ED448_LEN 57
#define SS_ED_MAX_LEN SS_ED448_LEN
#define SS_X448_LEN 56

/* Key length (32 or 57; signatures are twice that) */
size_t ss_ed_len(enum ss_ed_curve curve);
/* The public key of a private key (both ss_ed_len() bytes) */
void ss_ed_public(enum ss_ed_curve curve, uint8_t *pub, const uint8_t *priv);
/* sig (2 ss_ed_len() bytes) of msg */
void ss_ed_sign(enum ss_ed_curve curve, uint8_t *sig, const uint8_t *priv, const uint8_t *msg, size_t len);
bool ss_ed_verify(enum ss_ed_curve curve, const uint8_t *pub, const uint8_t *sig, const uint8_t *msg, size_t len);

/* out = X448(scalar, u), u 5 when NULL; false for an all-zero result */
bool ss_x448(uint8_t out[SS_X448_LEN], const uint8_t scalar[SS_X448_LEN], const uint8_t *u);
