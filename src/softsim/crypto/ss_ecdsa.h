/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * ECDSA (ANSI X9.62, SEC 1 4.1) over a prime curve of ss_curves.c, the
 * signature in the plain format of BSI TR-03111 (r || s, each of the length
 * of the order): the signatures of GlobalPlatform tokens and receipts (Card
 * Specification v2.3.1 B.4.3).
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "ss_curves.h"
#include "ss_mpi.h"

/* The length of the order of the curve in bytes; 0 for a binary curve */
size_t ss_ecdsa_order_len(const struct ss_curve *c);
/* A public key (an encoded point) on the curve; a private key below the
 * order and not zero */
/* Whether own domain parameters of a prime curve make a curve to use
 * (SEC 1 3.1.1.2.1, the checks a card can make): p an odd prime, a and b
 * below p, 4a^3 + 27b^2 not 0 mod p, G on the curve, n a prime of at least
 * min_bits bits with nG the point at infinity, h (1 when 0) with hn within
 * the Hasse bound (hn - (p + 1))^2 <= 4p; rng for the primality tests */
bool ss_ecdsa_curve_valid(const struct ss_curve *c, size_t min_bits, ss_mpi_rng rng, void *arg);
bool ss_ecdsa_public_valid(const struct ss_curve *c, const uint8_t *q, size_t q_len);
bool ss_ecdsa_private_valid(const struct ss_curve *c, const uint8_t *d, size_t d_len);
/* Verify sig (2 order lengths) of the digest h with the public key q
 * (uncompressed or compressed point) */
bool ss_ecdsa_verify(const struct ss_curve *c, const uint8_t *q, size_t q_len, const uint8_t *h, size_t h_len,
		     const uint8_t *sig, size_t sig_len);
/* Sign the digest h with the private key d (d_len bytes); the signature
 * (2 order lengths) in sig, its length, -1 on an error */
int ss_ecdsa_sign(const struct ss_curve *c, const uint8_t *d, size_t d_len, const uint8_t *h, size_t h_len,
		  uint8_t *sig, ss_mpi_rng rng, void *arg);

/* The public key (uncompressed, 1 + 2 p_len bytes) of a private key d; its
 * length, -1 on an error */
int ss_ec_public(const struct ss_curve *c, const uint8_t *d, size_t d_len, uint8_t *q);
/* A key pair: d (order length bytes) a random value below the order and not
 * zero, q its public key (uncompressed); the length of q, -1 on an error */
int ss_ec_keygen(const struct ss_curve *c, uint8_t *d, uint8_t *q, ss_mpi_rng rng, void *arg);
/* ECKA (BSI TR-03111 4.3.1): the shared secret value Z (p_len bytes, the x
 * coordinate of [d h^-1 mod n][h]Q) of the private key d and the public key
 * q (checked on the curve); its length, -1 on an error or the point at
 * infinity */
int ss_ecka(const struct ss_curve *c, const uint8_t *d, size_t d_len, const uint8_t *q, size_t q_len, uint8_t *z);
