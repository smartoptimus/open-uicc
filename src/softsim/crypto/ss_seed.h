/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The SEED block cipher (RFC 4269, KISA): 128-bit blocks and keys.
 */

#pragma once

#include <stdint.h>

#define SS_SEED_BLOCK 16

struct ss_seed_ctx {
	uint32_t k[32]; /* Ki0, Ki1 of rounds 1 to 16 */
};

void ss_seed_setkey(struct ss_seed_ctx *ctx, const uint8_t key[16]);
void ss_seed_encrypt(const struct ss_seed_ctx *ctx, const uint8_t in[16], uint8_t out[16]);
void ss_seed_decrypt(const struct ss_seed_ctx *ctx, const uint8_t in[16], uint8_t out[16]);
