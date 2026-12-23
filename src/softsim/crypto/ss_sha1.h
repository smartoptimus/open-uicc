/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SHA-1 (NIST FIPS 180-4), HMAC-SHA-1 (RFC 2104) and the pseudo-random
 * number generator of FIPS 186-2 change notice 1, algorithm 1 for general
 * purposes (no "mod q"), as EAP-SIM and EAP-AKA use it (RFC 4186 7, RFC
 * 4187 7 and appendix A).
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

#define SS_SHA1_LEN 20
#define SS_SHA1_BLOCK 64

struct ss_sha1_ctx {
	uint32_t h[5];
	uint8_t buf[SS_SHA1_BLOCK];
	size_t buf_len;
	uint64_t total;
};

/* The compression function: h (initially the IV, ss_sha1_iv) updated with
 * one block, without the message padding */
void ss_sha1_compress(uint32_t h[5], const uint8_t block[SS_SHA1_BLOCK]);
extern const uint32_t ss_sha1_iv[5];

void ss_sha1_init(struct ss_sha1_ctx *ctx);
void ss_sha1_update(struct ss_sha1_ctx *ctx, const uint8_t *data, size_t len);
/* Also wipes the context */
void ss_sha1_final(struct ss_sha1_ctx *ctx, uint8_t out[SS_SHA1_LEN]);
void ss_sha1(uint8_t out[SS_SHA1_LEN], const uint8_t *data, size_t len);

void ss_hmac_sha1(uint8_t out[SS_SHA1_LEN], const uint8_t *key, size_t key_len, const uint8_t *data, size_t len);

/* The first out_len bytes of the FIPS 186-2 generator with the 20-byte
 * seed-key xkey and the optional user input XSEED_j = 0 */
void ss_fips186_2_prf(uint8_t *out, size_t out_len, const uint8_t xkey[SS_SHA1_LEN]);
