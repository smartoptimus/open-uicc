/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * MD5 of RFC 1321 section 3: four rounds of 16 steps over 64-byte blocks,
 * the words little-endian; the constants T[i] = floor(2^32 |sin(i)|).
 */

#include <string.h>
#include "ss_aes.h"
#include "ss_md5.h"

static const uint32_t t[64] = {
	0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
	0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
	0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
	0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
	0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
	0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
	0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
	0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
};

/* rotation amounts of the four steps of each round */
static const uint8_t rot[4][4] = { { 7, 12, 17, 22 }, { 5, 9, 14, 20 }, { 4, 11, 16, 23 }, { 6, 10, 15, 21 } };

static uint32_t rotl(uint32_t x, unsigned int n)
{
	return (x << n) | (x >> (32 - n));
}

static void block(uint32_t h[4], const uint8_t *p)
{
	uint32_t x[16], a = h[0], b = h[1], c = h[2], d = h[3], f, tmp;
	unsigned int i, k;

	for (i = 0; i < 16; i++)
		x[i] = (uint32_t)p[4 * i] | (uint32_t)p[4 * i + 1] << 8 | (uint32_t)p[4 * i + 2] << 16 |
		       (uint32_t)p[4 * i + 3] << 24;
	for (i = 0; i < 64; i++) {
		switch (i / 16) {
		case 0:
			/* F, words in order */
			f = (b & c) | (~b & d);
			k = i;
			break;
		case 1:
			/* G, words 1 + 5 i */
			f = (b & d) | (c & ~d);
			k = (1 + 5 * i) % 16;
			break;
		case 2:
			/* H, words 5 + 3 i */
			f = b ^ c ^ d;
			k = (5 + 3 * i) % 16;
			break;
		default:
			/* I, words 7 i */
			f = c ^ (b | ~d);
			k = (7 * i) % 16;
			break;
		}
		tmp = d;
		d = c;
		c = b;
		b = b + rotl(a + f + x[k] + t[i], rot[i / 16][i % 4]);
		a = tmp;
	}
	h[0] += a;
	h[1] += b;
	h[2] += c;
	h[3] += d;
	ss_ct_memzero(x, sizeof(x));
}

void ss_md5_compress(uint32_t h[4], const uint8_t *p)
{
	block(h, p);
}

void ss_md5_init(struct ss_md5_ctx *ctx)
{
	memset(ctx, 0, sizeof(*ctx));
	ctx->h[0] = 0x67452301;
	ctx->h[1] = 0xefcdab89;
	ctx->h[2] = 0x98badcfe;
	ctx->h[3] = 0x10325476;
}

void ss_md5_update(struct ss_md5_ctx *ctx, const uint8_t *data, size_t len)
{
	ctx->total += len;
	while (len) {
		size_t n = 64 - ctx->buf_len;

		if (n > len)
			n = len;
		memcpy(ctx->buf + ctx->buf_len, data, n);
		ctx->buf_len += n;
		data += n;
		len -= n;
		if (ctx->buf_len == 64) {
			block(ctx->h, ctx->buf);
			ctx->buf_len = 0;
		}
	}
}

void ss_md5_final(struct ss_md5_ctx *ctx, uint8_t out[SS_MD5_LEN])
{
	uint64_t bits = ctx->total * 8;
	uint8_t pad[72] = { 0x80 };
	size_t n = (ctx->buf_len < 56 ? 56 : 120) - ctx->buf_len;
	int i;

	/* '1', zeros to 56 mod 64, the bit length little-endian */
	for (i = 0; i < 8; i++)
		pad[n + i] = (uint8_t)(bits >> (8 * i));
	ss_md5_update(ctx, pad, n + 8);
	for (i = 0; i < 16; i++)
		out[i] = (uint8_t)(ctx->h[i / 4] >> (8 * (i % 4)));
	ss_ct_memzero(ctx, sizeof(*ctx));
}

void ss_md5(uint8_t out[SS_MD5_LEN], const uint8_t *data, size_t len)
{
	struct ss_md5_ctx ctx;

	ss_md5_init(&ctx);
	ss_md5_update(&ctx, data, len);
	ss_md5_final(&ctx, out);
}

void ss_hmac_md5(uint8_t out[SS_MD5_LEN], const uint8_t *key, size_t key_len, const uint8_t *data, size_t len)
{
	uint8_t k0[64], pad[64], inner[SS_MD5_LEN];
	struct ss_md5_ctx ctx;
	unsigned int i;

	/* a key longer than a block is hashed first */
	memset(k0, 0, sizeof(k0));
	if (key_len > sizeof(k0))
		ss_md5(k0, key, key_len);
	else
		memcpy(k0, key, key_len);
	for (i = 0; i < sizeof(pad); i++)
		pad[i] = k0[i] ^ 0x36;
	ss_md5_init(&ctx);
	ss_md5_update(&ctx, pad, sizeof(pad));
	ss_md5_update(&ctx, data, len);
	ss_md5_final(&ctx, inner);
	for (i = 0; i < sizeof(pad); i++)
		pad[i] = k0[i] ^ 0x5c;
	ss_md5_init(&ctx);
	ss_md5_update(&ctx, pad, sizeof(pad));
	ss_md5_update(&ctx, inner, sizeof(inner));
	ss_md5_final(&ctx, out);
	ss_ct_memzero(k0, sizeof(k0));
	ss_ct_memzero(pad, sizeof(pad));
	ss_ct_memzero(inner, sizeof(inner));
}
