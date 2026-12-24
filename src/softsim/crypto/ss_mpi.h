/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Unsigned integers of up to SS_MPI_BITS bits for the public key algorithms
 * of the Java Card API (RSA, DSA, Diffie-Hellman, elliptic curves): 32-bit
 * limbs, least significant first, every limb of the array significant.
 * Modular arithmetic with an odd modulus goes through Montgomery
 * multiplication; the exponentiation and the multiplications do not branch
 * on the values, only on the lengths of the modulus and the exponent.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* RSA 4096 and a carry */
#define SS_MPI_BITS 4160
#define SS_MPI_LIMBS (SS_MPI_BITS / 32)
#define SS_MPI_BYTES (SS_MPI_BITS / 8)

struct ss_mpi {
	uint32_t d[SS_MPI_LIMBS];
};

/* A modulus prepared for Montgomery multiplication (odd, at least 3) */
struct ss_mpi_mont {
	struct ss_mpi m;
	struct ss_mpi r2; /* R^2 mod m, R = 2^(32 n) */
	uint32_t minv; /* -m^-1 mod 2^32 */
	size_t n; /* limbs of m */
};

/* A random source: fills buf, 0 or a negative error */
typedef int (*ss_mpi_rng)(void *arg, uint8_t *buf, size_t len);

void ss_mpi_zero(struct ss_mpi *a);
void ss_mpi_set_u32(struct ss_mpi *a, uint32_t v);
/* From big-endian bytes; -1 if the value has more than SS_MPI_BITS bits */
int ss_mpi_from_bytes(struct ss_mpi *a, const uint8_t *buf, size_t len);
/* To len big-endian bytes, zeros in front; -1 if the value does not fit */
int ss_mpi_to_bytes(const struct ss_mpi *a, uint8_t *buf, size_t len);
/* Significant bits (0 for zero) and bytes */
size_t ss_mpi_bits(const struct ss_mpi *a);
size_t ss_mpi_bytes(const struct ss_mpi *a);
/* Bit i (0 is the least significant) */
int ss_mpi_bit(const struct ss_mpi *a, size_t i);
void ss_mpi_set_bit(struct ss_mpi *a, size_t i);
bool ss_mpi_is_zero(const struct ss_mpi *a);
bool ss_mpi_is_odd(const struct ss_mpi *a);
/* -1, 0, 1 */
int ss_mpi_cmp(const struct ss_mpi *a, const struct ss_mpi *b);
int ss_mpi_cmp_u32(const struct ss_mpi *a, uint32_t v);

/* r = a + b, the carry out of SS_MPI_BITS; r = a - b, the borrow */
uint32_t ss_mpi_add(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b);
uint32_t ss_mpi_sub(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b);
uint32_t ss_mpi_add_u32(struct ss_mpi *r, const struct ss_mpi *a, uint32_t v);
uint32_t ss_mpi_sub_u32(struct ss_mpi *r, const struct ss_mpi *a, uint32_t v);
/* r = a << k, r = a >> k (bits shifted out of SS_MPI_BITS are lost) */
void ss_mpi_shl(struct ss_mpi *r, const struct ss_mpi *a, size_t k);
void ss_mpi_shr(struct ss_mpi *r, const struct ss_mpi *a, size_t k);
/* r = a * b; -1 if the product has more than SS_MPI_BITS bits */
int ss_mpi_mul(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b);
/* q = a / b, r = a mod b (either may be NULL); -1 if b is zero */
int ss_mpi_div(struct ss_mpi *q, struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b);
/* a mod v for a small v (not zero) */
uint32_t ss_mpi_mod_u32(const struct ss_mpi *a, uint32_t v);
/* r = gcd(a, b) */
void ss_mpi_gcd(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b);
/* r = a^-1 mod m (any modulus above 1); -1 if gcd(a, m) is not 1 */
int ss_mpi_inv(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *m);

/* Prepare an odd modulus of at least 3; -1 otherwise */
int ss_mpi_mont_init(struct ss_mpi_mont *ctx, const struct ss_mpi *m);
/* r = a * b * R^-1 mod m for a, b < m */
void ss_mpi_mont_mul(const struct ss_mpi_mont *ctx, struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b);
/* Into and out of the Montgomery form, a < m */
void ss_mpi_mont_to(const struct ss_mpi_mont *ctx, struct ss_mpi *r, const struct ss_mpi *a);
void ss_mpi_mont_from(const struct ss_mpi_mont *ctx, struct ss_mpi *r, const struct ss_mpi *a);
/* r = a^e mod m of the context, any a; the time depends on the bits of e
 * (ebits; 0: the significant bits) and the limbs of m only */
void ss_mpi_mont_exp(const struct ss_mpi_mont *ctx, struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *e,
		     size_t ebits);

/* Modular arithmetic with a < m, b < m: r = a + b, a - b mod m */
void ss_mpi_mod_add(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b, const struct ss_mpi *m);
void ss_mpi_mod_sub(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b, const struct ss_mpi *m);
/* r = a mod m for any a; -1 if m is zero */
int ss_mpi_mod(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *m);
/* r = a * b mod m, r = a^e mod m for an odd m; -1 otherwise */
int ss_mpi_mod_mul(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *b, const struct ss_mpi *m);
int ss_mpi_mod_exp(struct ss_mpi *r, const struct ss_mpi *a, const struct ss_mpi *e, const struct ss_mpi *m);

/* A uniform random number with 0 < r < m; -1 if the source fails or m < 2 */
int ss_mpi_random_below(struct ss_mpi *r, const struct ss_mpi *m, ss_mpi_rng rng, void *arg);
/* Miller-Rabin with random bases (FIPS 186-4 C.3.1) after trial division */
bool ss_mpi_is_prime(const struct ss_mpi *a, int rounds, ss_mpi_rng rng, void *arg);
/* A random prime of exactly bits bits with the two top bits set (so a
 * product of two has 2 bits bits); with e given, gcd(p - 1, e) = 1. -1 if
 * the source fails or bits is out of range (16 to SS_MPI_BITS / 2). */
int ss_mpi_gen_prime(struct ss_mpi *p, size_t bits, const struct ss_mpi *e, ss_mpi_rng rng, void *arg);
