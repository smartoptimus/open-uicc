/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SHA-256 (NIST FIPS 180-4), HMAC-SHA-256 (RFC 2104) and the key derivation
 * function of ANSI X9.63 (SEC 1 3.6.1) with SHA-256.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

#define SS_SHA256_LEN 32
#define SS_SHA256_BLOCK 64

struct ss_sha256_ctx {
	uint32_t h[8];
	uint8_t buf[SS_SHA256_BLOCK];
	size_t buf_len;
	uint64_t total;
};

/* One block into the chaining value (FIPS 180-4 6.2.2) */
void ss_sha256_compress(uint32_t h[8], const uint8_t block[SS_SHA256_BLOCK]);
void ss_sha256_init(struct ss_sha256_ctx *ctx);
void ss_sha256_update(struct ss_sha256_ctx *ctx, const uint8_t *data, size_t len);
/* Also wipes the context */
void ss_sha256_final(struct ss_sha256_ctx *ctx, uint8_t out[SS_SHA256_LEN]);
void ss_sha256(uint8_t out[SS_SHA256_LEN], const uint8_t *data, size_t len);

void ss_hmac_sha256(uint8_t out[SS_SHA256_LEN], const uint8_t *key, size_t key_len, const uint8_t *data, size_t len);

/* out_len bytes of Hash(Z || counter || shared_info) for counter 1, 2, ... */
void ss_x963_kdf_sha256(uint8_t *out, size_t out_len, const uint8_t *z, size_t z_len, const uint8_t *shared_info,
			size_t shared_info_len);
