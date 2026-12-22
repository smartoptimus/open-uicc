/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Elliptic curve Diffie-Hellman for the SUCI protection schemes of 3GPP TS
 * 33.501 Annex C: X25519 (RFC 7748, profile A) and secp256r1 (SEC 2,
 * profile B). Constant time in the private key.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SS_X25519_LEN 32
#define SS_P256_LEN 32
/* compressed point: '02' or '03', then x */
#define SS_P256_COMPRESSED_LEN 33
/* uncompressed point: '04', x, y */
#define SS_P256_UNCOMPRESSED_LEN 65

/* out = X25519(scalar, u) (RFC 7748 5); u_base 9 when u is NULL. Returns
 * false when the result is all zeros (a low-order point). */
bool ss_x25519(uint8_t out[SS_X25519_LEN], const uint8_t scalar[SS_X25519_LEN], const uint8_t *u);

/* Whether k (big-endian) is a valid private key: 0 < k < n */
bool ss_p256_scalar_valid(const uint8_t k[SS_P256_LEN]);
/* public key k*G, compressed */
bool ss_p256_public(uint8_t out[SS_P256_COMPRESSED_LEN], const uint8_t k[SS_P256_LEN]);
/* shared secret: x coordinate of k*Q, with Q compressed or uncompressed
 * (checked to be on the curve). False for an invalid point. */
bool ss_p256_ecdh(uint8_t out[SS_P256_LEN], const uint8_t k[SS_P256_LEN], const uint8_t *q, size_t q_len);
