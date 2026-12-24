/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The SM4 block cipher (GB/T 32907-2016, GM/T 0002-2012): 128-bit blocks
 * and keys, 32 rounds.
 */

#pragma once

#include <stdint.h>

#define SS_SM4_BLOCK 16

struct ss_sm4_ctx {
	uint32_t rk[32]; /* the round keys */
};

void ss_sm4_setkey(struct ss_sm4_ctx *ctx, const uint8_t key[16]);
void ss_sm4_encrypt(const struct ss_sm4_ctx *ctx, const uint8_t in[16], uint8_t out[16]);
void ss_sm4_decrypt(const struct ss_sm4_ctx *ctx, const uint8_t in[16], uint8_t out[16]);
