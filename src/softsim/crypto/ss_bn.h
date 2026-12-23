/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Modular arithmetic on unsigned integers of up to SS_BN_MAX_BYTES bytes
 * for the Diffie-Hellman key exchanges of OTASP (3GPP2 C.S0016 5): numbers
 * are byte strings, the most significant byte first; the modulus is odd.
 * The time does not depend on the values of the numbers, only on their
 * lengths.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

#define SS_BN_MAX_BYTES 128

/* out (m_len bytes) = base ^ exp mod m; -1 if m is even, zero, or longer
 * than SS_BN_MAX_BYTES (base and exp may be of any length) */
int ss_bn_modexp(uint8_t *out, const uint8_t *base, size_t base_len, const uint8_t *exp, size_t exp_len,
		 const uint8_t *m, size_t m_len);

/* out (m_len bytes) = a * b mod m; the same conditions */
int ss_bn_modmul(uint8_t *out, const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len, const uint8_t *m,
		 size_t m_len);

/* out (m_len bytes) = a ^ -1 mod m for a prime m (a ^ (m - 2)); -1 also if
 * a mod m is zero or m is smaller than 3 */
int ss_bn_modinv_prime(uint8_t *out, const uint8_t *a, size_t a_len, const uint8_t *m, size_t m_len);

/* Whether a number is zero */
int ss_bn_is_zero(const uint8_t *a, size_t len);
