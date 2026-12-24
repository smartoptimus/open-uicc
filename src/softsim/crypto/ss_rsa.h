/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * RSA for the Java Card API: the primitives with a plain or a Chinese
 * remainder private key, key generation (FIPS 186-4 B.3.3 in outline: two
 * random primes with the top two bits set, gcd(p - 1, e) = 1, d = e^-1 mod
 * lcm(p - 1, q - 1)), and the encodings of PKCS #1 v2.2 (RFC 8017: v1.5
 * signatures and encryption, PSS, OAEP with MGF1).
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "ss_hash.h"
#include "ss_mpi.h"

#define SS_RSA_MAX_BYTES 512

struct ss_rsa_crt {
	struct ss_mpi p, q, dp, dq, qinv;
};

/* out (k bytes) = in^e mod n, in a k-byte big-endian number below n */
int ss_rsa_exp(uint8_t *out, const uint8_t *in, size_t k, const struct ss_mpi *e, const struct ss_mpi *n);
/* the same with the CRT key; k is the length of n = p q */
int ss_rsa_crt(uint8_t *out, const uint8_t *in, size_t k, const struct ss_rsa_crt *key);

/* A key pair of bits bits (e given, odd, at least 3): n, d and the CRT
 * parameters */
int ss_rsa_generate(size_t bits, const struct ss_mpi *e, struct ss_mpi *n, struct ss_mpi *d, struct ss_rsa_crt *crt,
		    ss_mpi_rng rng, void *arg);

/* EMSA-PKCS1-v1_5 (RFC 8017 9.2): em (k bytes) for a digest of alg; with
 * MD5, SHA-1, RIPEMD-160 and the SHA-2 digests. -1 if k is too short. */
int ss_rsa_pkcs1_sig_encode(uint8_t *em, size_t k, enum ss_hash_alg alg, const uint8_t *digest);
/* EME-PKCS1-v1_5 (7.2): encode (random non-zero padding), decode (the
 * length of the message, -1 if invalid) */
int ss_rsa_pkcs1_enc_encode(uint8_t *em, size_t k, const uint8_t *msg, size_t len, ss_mpi_rng rng, void *arg);
int ss_rsa_pkcs1_enc_decode(uint8_t *msg, size_t max, const uint8_t *em, size_t k);
/* EMSA-PSS (9.1) with MGF1 of the same digest, salt of slen bytes;
 * modbits is the bit length of n (em is ceil((modbits - 1) / 8) bytes) */
int ss_rsa_pss_encode(uint8_t *em, size_t modbits, enum ss_hash_alg alg, const uint8_t *digest, size_t slen,
		      ss_mpi_rng rng, void *arg);
bool ss_rsa_pss_verify(const uint8_t *em, size_t modbits, enum ss_hash_alg alg, const uint8_t *digest, size_t slen);
/* EME-OAEP (7.1) with an empty label, MGF1 and the label digest of alg */
int ss_rsa_oaep_encode(uint8_t *em, size_t k, enum ss_hash_alg alg, const uint8_t *msg, size_t len, ss_mpi_rng rng,
		       void *arg);
int ss_rsa_oaep_decode(uint8_t *msg, size_t max, const uint8_t *em, size_t k, enum ss_hash_alg alg);
/* MGF1 (B.2.1): out ^= MGF1(seed, len) */
void ss_rsa_mgf1_xor(uint8_t *out, size_t len, enum ss_hash_alg alg, const uint8_t *seed, size_t seed_len);
