/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The message digests of the Java Card API behind one interface: MD5
 * (RFC 1321), SHA-1 and the SHA-2 family (NIST FIPS 180-4), RIPEMD-160
 * (ISO/IEC 10118-3), SHA-3 and SHAKE256 (NIST FIPS 202). The state of a
 * Merkle-Damgard digest between blocks can be read and set (the
 * InitializedMessageDigest and the intermediate digests of the Java Card
 * Signature algorithms).
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum ss_hash_alg {
	SS_HASH_MD5,
	SS_HASH_SHA1,
	SS_HASH_RIPEMD160,
	SS_HASH_SHA224,
	SS_HASH_SHA256,
	SS_HASH_SHA384,
	SS_HASH_SHA512,
	SS_HASH_SHA3_224,
	SS_HASH_SHA3_256,
	SS_HASH_SHA3_384,
	SS_HASH_SHA3_512,
	SS_HASH_SHAKE256,
	SS_HASH_SM3,
};

#define SS_HASH_MAX_LEN 64
#define SS_HASH_MAX_BLOCK 144

struct ss_hash {
	enum ss_hash_alg alg;
	union {
		uint32_t h32[8];
		uint64_t h64[8];
		uint8_t keccak[200];
	} s;
	uint8_t buf[SS_HASH_MAX_BLOCK];
	size_t buf_len;
	uint64_t total; /* bytes */
};

/* Output and block lengths in bytes (SHAKE256: 0 and the rate) */
size_t ss_hash_len(enum ss_hash_alg alg);
size_t ss_hash_block(enum ss_hash_alg alg);

void ss_hash_init(struct ss_hash *ctx, enum ss_hash_alg alg);
void ss_hash_update(struct ss_hash *ctx, const uint8_t *data, size_t len);
/* ss_hash_len() bytes; wipes the context */
void ss_hash_final(struct ss_hash *ctx, uint8_t *out);
/* SHAKE256: absorbs the padding once, then squeezes len bytes per call */
void ss_hash_xof(struct ss_hash *ctx, uint8_t *out, size_t len);
void ss_hash(enum ss_hash_alg alg, uint8_t *out, const uint8_t *data, size_t len);

/* Whether the state between blocks can be read and set */
bool ss_hash_has_state(enum ss_hash_alg alg);
/* The chaining value in the byte order of the digest (ss_hash_len() bytes,
 * the full width for SHA-224 and SHA-384) after whole blocks; total is the
 * length hashed so far. -1 with a partial block or a sponge. */
int ss_hash_get_state(const struct ss_hash *ctx, uint8_t *state, size_t *state_len, uint64_t *total);
/* Continue from a chaining value of the full width after total bytes (a
 * multiple of the block length) */
int ss_hash_set_state(struct ss_hash *ctx, enum ss_hash_alg alg, const uint8_t *state, size_t state_len,
		      uint64_t total);

/* HMAC (RFC 2104) with any digest but SHAKE256 */
struct ss_hmac {
	struct ss_hash inner, outer;
};
void ss_hmac_init(struct ss_hmac *ctx, enum ss_hash_alg alg, const uint8_t *key, size_t key_len);
void ss_hmac_update(struct ss_hmac *ctx, const uint8_t *data, size_t len);
void ss_hmac_final(struct ss_hmac *ctx, uint8_t *out);
