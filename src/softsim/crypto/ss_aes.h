/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

/* AES (NIST FIPS 197) with 128, 192 and 256 bit keys, in constant time: no
 * table lookups and no branches depend on the key or the data. */

#define SS_AES_BLOCK 16
#define SS_AES_MAX_ROUNDS 14

/*! Expanded key: the round keys in bit-sliced form (see ss_aes.c) */
struct ss_aes_ctx {
	uint32_t rk[SS_AES_MAX_ROUNDS + 1][8];
	unsigned int rounds;
};

int ss_aes_setkey(struct ss_aes_ctx *ctx, const uint8_t *key, size_t key_len);
void ss_aes_encrypt_block(const struct ss_aes_ctx *ctx, const uint8_t in[SS_AES_BLOCK], uint8_t out[SS_AES_BLOCK]);
void ss_aes_decrypt_block(const struct ss_aes_ctx *ctx, const uint8_t in[SS_AES_BLOCK], uint8_t out[SS_AES_BLOCK]);
void ss_aes_clear(struct ss_aes_ctx *ctx);

/* Modes (ss_aes_modes.c) */
void ss_aes_cbc_encrypt(const struct ss_aes_ctx *ctx, const uint8_t iv[SS_AES_BLOCK], uint8_t *data, size_t len);
void ss_aes_cbc_decrypt(const struct ss_aes_ctx *ctx, const uint8_t iv[SS_AES_BLOCK], uint8_t *data, size_t len);
void ss_aes_cmac_subkeys(const struct ss_aes_ctx *ctx, uint8_t k1[SS_AES_BLOCK], uint8_t k2[SS_AES_BLOCK]);
void ss_aes_cmac(uint8_t out[SS_AES_BLOCK], const uint8_t *key, size_t key_len, const uint8_t *data1, size_t len1,
		 const uint8_t *data2, size_t len2);
void ss_aes_ctr(const struct ss_aes_ctx *ctx, const uint8_t icb[SS_AES_BLOCK], uint8_t *data, size_t len);

/* Constant time helpers (ss_aes_modes.c) */
int ss_ct_memcmp(const void *a, const void *b, size_t len);
void ss_ct_memzero(void *ptr, size_t len);
