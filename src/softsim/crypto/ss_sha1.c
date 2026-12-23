/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SHA-1, HMAC-SHA-1 and the FIPS 186-2 generator, see ss_sha1.h.
 */

#include <string.h>
#include "ss_aes.h"
#include "ss_sha1.h"

/* Initial hash value (FIPS 180-4 5.3.1), also t of FIPS 186-2 */
const uint32_t ss_sha1_iv[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };

static uint32_t rol(uint32_t x, unsigned int n)
{
	return x << n | x >> (32 - n);
}

/* The compression function (FIPS 180-4 6.1.2) */
void ss_sha1_compress(uint32_t h[5], const uint8_t block[SS_SHA1_BLOCK])
{
	uint32_t w[80], a, b, c, d, e, f, k, t;
	unsigned int i;

	for (i = 0; i < 16; i++)
		w[i] = (uint32_t)block[4 * i] << 24 | (uint32_t)block[4 * i + 1] << 16 |
		       (uint32_t)block[4 * i + 2] << 8 | block[4 * i + 3];
	for (i = 16; i < 80; i++)
		w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
	a = h[0];
	b = h[1];
	c = h[2];
	d = h[3];
	e = h[4];
	for (i = 0; i < 80; i++) {
		if (i < 20) {
			f = (b & c) | (~b & d);
			k = 0x5a827999;
		} else if (i < 40) {
			f = b ^ c ^ d;
			k = 0x6ed9eba1;
		} else if (i < 60) {
			f = (b & c) | (b & d) | (c & d);
			k = 0x8f1bbcdc;
		} else {
			f = b ^ c ^ d;
			k = 0xca62c1d6;
		}
		t = rol(a, 5) + f + e + k + w[i];
		e = d;
		d = c;
		c = rol(b, 30);
		b = a;
		a = t;
	}
	h[0] += a;
	h[1] += b;
	h[2] += c;
	h[3] += d;
	h[4] += e;
	ss_ct_memzero(w, sizeof(w));
	a = b = c = d = e = f = t = 0;
}

void ss_sha1_init(struct ss_sha1_ctx *ctx)
{
	memcpy(ctx->h, ss_sha1_iv, sizeof(ss_sha1_iv));
	ctx->buf_len = 0;
	ctx->total = 0;
}

void ss_sha1_update(struct ss_sha1_ctx *ctx, const uint8_t *data, size_t len)
{
	size_t n;

	ctx->total += len;
	while (len) {
		n = SS_SHA1_BLOCK - ctx->buf_len;
		if (n > len)
			n = len;
		memcpy(ctx->buf + ctx->buf_len, data, n);
		ctx->buf_len += n;
		data += n;
		len -= n;
		if (ctx->buf_len == SS_SHA1_BLOCK) {
			ss_sha1_compress(ctx->h, ctx->buf);
			ctx->buf_len = 0;
		}
	}
}

static void put_words(uint8_t *out, const uint32_t *h, unsigned int words)
{
	unsigned int i;

	for (i = 0; i < words; i++) {
		out[4 * i] = (uint8_t)(h[i] >> 24);
		out[4 * i + 1] = (uint8_t)(h[i] >> 16);
		out[4 * i + 2] = (uint8_t)(h[i] >> 8);
		out[4 * i + 3] = (uint8_t)h[i];
	}
}

void ss_sha1_final(struct ss_sha1_ctx *ctx, uint8_t out[SS_SHA1_LEN])
{
	uint64_t bits = ctx->total * 8;
	unsigned int i;

	/* '80', zeros up to 56 mod 64, the length in bits (5.1.1) */
	ctx->buf[ctx->buf_len++] = 0x80;
	if (ctx->buf_len > SS_SHA1_BLOCK - 8) {
		memset(ctx->buf + ctx->buf_len, 0, SS_SHA1_BLOCK - ctx->buf_len);
		ss_sha1_compress(ctx->h, ctx->buf);
		ctx->buf_len = 0;
	}
	memset(ctx->buf + ctx->buf_len, 0, SS_SHA1_BLOCK - 8 - ctx->buf_len);
	for (i = 0; i < 8; i++)
		ctx->buf[SS_SHA1_BLOCK - 1 - i] = (uint8_t)(bits >> (8 * i));
	ss_sha1_compress(ctx->h, ctx->buf);
	put_words(out, ctx->h, 5);
	ss_ct_memzero(ctx, sizeof(*ctx));
}

void ss_sha1(uint8_t out[SS_SHA1_LEN], const uint8_t *data, size_t len)
{
	struct ss_sha1_ctx ctx;

	ss_sha1_init(&ctx);
	ss_sha1_update(&ctx, data, len);
	ss_sha1_final(&ctx, out);
}

void ss_hmac_sha1(uint8_t out[SS_SHA1_LEN], const uint8_t *key, size_t key_len, const uint8_t *data, size_t len)
{
	uint8_t k0[SS_SHA1_BLOCK], pad[SS_SHA1_BLOCK], inner[SS_SHA1_LEN];
	struct ss_sha1_ctx ctx;
	unsigned int i;

	/* a key longer than a block is hashed first */
	memset(k0, 0, sizeof(k0));
	if (key_len > SS_SHA1_BLOCK)
		ss_sha1(k0, key, key_len);
	else
		memcpy(k0, key, key_len);

	for (i = 0; i < SS_SHA1_BLOCK; i++)
		pad[i] = k0[i] ^ 0x36;
	ss_sha1_init(&ctx);
	ss_sha1_update(&ctx, pad, sizeof(pad));
	ss_sha1_update(&ctx, data, len);
	ss_sha1_final(&ctx, inner);

	for (i = 0; i < SS_SHA1_BLOCK; i++)
		pad[i] = k0[i] ^ 0x5c;
	ss_sha1_init(&ctx);
	ss_sha1_update(&ctx, pad, sizeof(pad));
	ss_sha1_update(&ctx, inner, sizeof(inner));
	ss_sha1_final(&ctx, out);
	ss_ct_memzero(k0, sizeof(k0));
	ss_ct_memzero(pad, sizeof(pad));
	ss_ct_memzero(inner, sizeof(inner));
}

/* G(t, c) of FIPS 186-2 appendix 3.3: the compression of c padded with
 * zeros to 512 bits, from t, without the message padding of SHA-1 */
static void g(uint8_t out[SS_SHA1_LEN], const uint8_t c[SS_SHA1_LEN])
{
	uint8_t block[SS_SHA1_BLOCK];
	uint32_t h[5];

	memcpy(h, ss_sha1_iv, sizeof(h));
	memset(block, 0, sizeof(block));
	memcpy(block, c, SS_SHA1_LEN);
	ss_sha1_compress(h, block);
	put_words(out, h, 5);
	ss_ct_memzero(h, sizeof(h));
	ss_ct_memzero(block, sizeof(block));
}

/* a = (a + b + carry_in) mod 2^160, big endian */
static void add160(uint8_t a[SS_SHA1_LEN], const uint8_t b[SS_SHA1_LEN], unsigned int carry)
{
	int i;

	for (i = SS_SHA1_LEN - 1; i >= 0; i--) {
		carry += (unsigned int)a[i] + b[i];
		a[i] = (uint8_t)carry;
		carry >>= 8;
	}
}

void ss_fips186_2_prf(uint8_t *out, size_t out_len, const uint8_t xkey_in[SS_SHA1_LEN])
{
	uint8_t xkey[SS_SHA1_LEN], w[SS_SHA1_LEN];
	size_t pos = 0;

	memcpy(xkey, xkey_in, sizeof(xkey));
	while (pos < out_len) {
		/* XVAL = XKEY (XSEED_j = 0); w_i = G(t, XVAL); XKEY = 1 +
		 * XKEY + w_i mod 2^160; x_j = w_0 | w_1 */
		size_t n = out_len - pos < SS_SHA1_LEN ? out_len - pos : SS_SHA1_LEN;

		g(w, xkey);
		memcpy(out + pos, w, n);
		pos += n;
		add160(xkey, w, 1);
	}
	ss_ct_memzero(xkey, sizeof(xkey));
	ss_ct_memzero(w, sizeof(w));
}
