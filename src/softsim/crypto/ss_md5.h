/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * MD5 (RFC 1321): the hash of CHAP, of the Mobile IP authenticators and of
 * the HRPD access authentication the CSIM computes (C.S0023 4.8.1); HMAC-MD5
 * (RFC 2104).
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

#define SS_MD5_LEN 16

struct ss_md5_ctx {
	uint32_t h[4];
	uint8_t buf[64];
	size_t buf_len;
	uint64_t total;
};

/* One block into the chaining value (the RFC 1321 3.4 step) */
void ss_md5_compress(uint32_t h[4], const uint8_t *p);
void ss_md5_init(struct ss_md5_ctx *ctx);
void ss_md5_update(struct ss_md5_ctx *ctx, const uint8_t *data, size_t len);
/* Also wipes the context */
void ss_md5_final(struct ss_md5_ctx *ctx, uint8_t out[SS_MD5_LEN]);
void ss_md5(uint8_t out[SS_MD5_LEN], const uint8_t *data, size_t len);

void ss_hmac_md5(uint8_t out[SS_MD5_LEN], const uint8_t *key, size_t key_len, const uint8_t *data, size_t len);
