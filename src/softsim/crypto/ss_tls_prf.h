/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The pseudo-random function of TLS 1.0 (RFC 2246 5): P_MD5 of the first
 * half of the secret XOR P_SHA-1 of the second half, over the label and the
 * seed. The CSIM computes the master secret, the verify data and the key
 * block of the IP-based location services with it (S.S0110 6.3).
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

/* The first out_len bytes of PRF(secret, label, seed1 + seed2) */
void ss_tls10_prf(uint8_t *out, size_t out_len, const uint8_t *secret, size_t secret_len, const char *label,
		  const uint8_t *seed1, size_t seed1_len, const uint8_t *seed2, size_t seed2_len);
