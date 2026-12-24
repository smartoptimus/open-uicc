/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SHA-256, HMAC-SHA-256 and the X9.63 KDF, see ss_sha256.h.
 */

#include <string.h>
#include "ss_aes.h"
#include "ss_sha256.h"

/* First 32 bits of the fractional parts of the cube roots of the first 64
 * primes (FIPS 180-4 4.2.2) */
static const uint32_t k[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static uint32_t ror(uint32_t x, unsigned int n)
{
	return x >> n | x << (32 - n);
}

void ss_sha256_compress(uint32_t h[8], const uint8_t block[SS_SHA256_BLOCK])
{
	uint32_t w[64], s[8], t1, t2;
	unsigned int i;

	for (i = 0; i < 16; i++)
		w[i] = (uint32_t)block[4 * i] << 24 | (uint32_t)block[4 * i + 1] << 16 |
		       (uint32_t)block[4 * i + 2] << 8 | block[4 * i + 3];
	for (i = 16; i < 64; i++)
		w[i] = (ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10)) + w[i - 7] +
		       (ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3)) + w[i - 16];
	memcpy(s, h, sizeof(s));
	for (i = 0; i < 64; i++) {
		t1 = s[7] + (ror(s[4], 6) ^ ror(s[4], 11) ^ ror(s[4], 25)) + ((s[4] & s[5]) ^ (~s[4] & s[6])) + k[i] +
		     w[i];
		t2 = (ror(s[0], 2) ^ ror(s[0], 13) ^ ror(s[0], 22)) + ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
		memmove(s + 1, s, 7 * sizeof(s[0]));
		s[4] += t1;
		s[0] = t1 + t2;
	}
	for (i = 0; i < 8; i++)
		h[i] += s[i];
	ss_ct_memzero(w, sizeof(w));
	ss_ct_memzero(s, sizeof(s));
}

void ss_sha256_init(struct ss_sha256_ctx *ctx)
{
	/* fractional parts of the square roots of the first 8 primes */
	static const uint32_t iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
					0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

	memcpy(ctx->h, iv, sizeof(iv));
	ctx->buf_len = 0;
	ctx->total = 0;
}

void ss_sha256_update(struct ss_sha256_ctx *ctx, const uint8_t *data, size_t len)
{
	size_t n;

	ctx->total += len;
	while (len) {
		n = SS_SHA256_BLOCK - ctx->buf_len;
		if (n > len)
			n = len;
		memcpy(ctx->buf + ctx->buf_len, data, n);
		ctx->buf_len += n;
		data += n;
		len -= n;
		if (ctx->buf_len == SS_SHA256_BLOCK) {
			ss_sha256_compress(ctx->h, ctx->buf);
			ctx->buf_len = 0;
		}
	}
}

void ss_sha256_final(struct ss_sha256_ctx *ctx, uint8_t out[SS_SHA256_LEN])
{
	uint64_t bits = ctx->total * 8;
	unsigned int i;

	/* '80', zeros up to 56 mod 64, the length in bits */
	ctx->buf[ctx->buf_len++] = 0x80;
	if (ctx->buf_len > SS_SHA256_BLOCK - 8) {
		memset(ctx->buf + ctx->buf_len, 0, SS_SHA256_BLOCK - ctx->buf_len);
		ss_sha256_compress(ctx->h, ctx->buf);
		ctx->buf_len = 0;
	}
	memset(ctx->buf + ctx->buf_len, 0, SS_SHA256_BLOCK - 8 - ctx->buf_len);
	for (i = 0; i < 8; i++)
		ctx->buf[SS_SHA256_BLOCK - 1 - i] = (uint8_t)(bits >> (8 * i));
	ss_sha256_compress(ctx->h, ctx->buf);
	for (i = 0; i < 8; i++) {
		out[4 * i] = (uint8_t)(ctx->h[i] >> 24);
		out[4 * i + 1] = (uint8_t)(ctx->h[i] >> 16);
		out[4 * i + 2] = (uint8_t)(ctx->h[i] >> 8);
		out[4 * i + 3] = (uint8_t)ctx->h[i];
	}
	ss_ct_memzero(ctx, sizeof(*ctx));
}

void ss_sha256(uint8_t out[SS_SHA256_LEN], const uint8_t *data, size_t len)
{
	struct ss_sha256_ctx ctx;

	ss_sha256_init(&ctx);
	ss_sha256_update(&ctx, data, len);
	ss_sha256_final(&ctx, out);
}

void ss_hmac_sha256(uint8_t out[SS_SHA256_LEN], const uint8_t *key, size_t key_len, const uint8_t *data, size_t len)
{
	uint8_t k0[SS_SHA256_BLOCK], pad[SS_SHA256_BLOCK], inner[SS_SHA256_LEN];
	struct ss_sha256_ctx ctx;
	unsigned int i;

	/* a key longer than a block is hashed first */
	memset(k0, 0, sizeof(k0));
	if (key_len > SS_SHA256_BLOCK)
		ss_sha256(k0, key, key_len);
	else
		memcpy(k0, key, key_len);

	for (i = 0; i < SS_SHA256_BLOCK; i++)
		pad[i] = k0[i] ^ 0x36;
	ss_sha256_init(&ctx);
	ss_sha256_update(&ctx, pad, sizeof(pad));
	ss_sha256_update(&ctx, data, len);
	ss_sha256_final(&ctx, inner);

	for (i = 0; i < SS_SHA256_BLOCK; i++)
		pad[i] = k0[i] ^ 0x5c;
	ss_sha256_init(&ctx);
	ss_sha256_update(&ctx, pad, sizeof(pad));
	ss_sha256_update(&ctx, inner, sizeof(inner));
	ss_sha256_final(&ctx, out);

	ss_ct_memzero(k0, sizeof(k0));
	ss_ct_memzero(pad, sizeof(pad));
	ss_ct_memzero(inner, sizeof(inner));
}

void ss_x963_kdf_sha256(uint8_t *out, size_t out_len, const uint8_t *z, size_t z_len, const uint8_t *shared_info,
			size_t shared_info_len)
{
	uint8_t counter[4], block[SS_SHA256_LEN];
	struct ss_sha256_ctx ctx;
	uint32_t i = 1;
	size_t n;

	while (out_len) {
		counter[0] = (uint8_t)(i >> 24);
		counter[1] = (uint8_t)(i >> 16);
		counter[2] = (uint8_t)(i >> 8);
		counter[3] = (uint8_t)i;
		ss_sha256_init(&ctx);
		ss_sha256_update(&ctx, z, z_len);
		ss_sha256_update(&ctx, counter, sizeof(counter));
		ss_sha256_update(&ctx, shared_info, shared_info_len);
		ss_sha256_final(&ctx, block);
		n = out_len < sizeof(block) ? out_len : sizeof(block);
		memcpy(out, block, n);
		out += n;
		out_len -= n;
		i++;
	}
	ss_ct_memzero(block, sizeof(block));
}
