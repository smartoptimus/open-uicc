/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Message digests behind one interface (see ss_hash.h): the compression
 * functions of SHA-512 (FIPS 180-4 6.4) and RIPEMD-160 (ISO/IEC 10118-3
 * clause 7, the description of Dobbertin, Bosselaers and Preneel), the
 * sponge of FIPS 202 on Keccak-f[1600], SM3 (GB/T 32905-2016), and those
 * of MD5, SHA-1 and SHA-256 from their own files.
 */

#include <string.h>
#include "ss_aes.h"
#include "ss_hash.h"
#include "ss_keccak.h"
#include "ss_md5.h"
#include "ss_sha1.h"
#include "ss_sha256.h"

/* First 64 bits of the fractional parts of the cube roots of the first 80
 * primes (FIPS 180-4 4.2.3) */
static const uint64_t k512[80] = {
	0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
	0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
	0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
	0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
	0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
	0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
	0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
	0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
	0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
	0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
	0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
	0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
	0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
	0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
	0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
	0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
	0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
	0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
	0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
	0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

static uint64_t ror64(uint64_t x, unsigned int n)
{
	return x >> n | x << (64 - n);
}

static void sha512_compress(uint64_t h[8], const uint8_t *block)
{
	uint64_t w[80], s[8], t1, t2;
	unsigned int i, j;

	for (i = 0; i < 16; i++) {
		w[i] = 0;
		for (j = 0; j < 8; j++)
			w[i] = w[i] << 8 | block[8 * i + j];
	}
	for (i = 16; i < 80; i++)
		w[i] = (ror64(w[i - 2], 19) ^ ror64(w[i - 2], 61) ^ (w[i - 2] >> 6)) + w[i - 7] +
		       (ror64(w[i - 15], 1) ^ ror64(w[i - 15], 8) ^ (w[i - 15] >> 7)) + w[i - 16];
	memcpy(s, h, sizeof(s));
	for (i = 0; i < 80; i++) {
		t1 = s[7] + (ror64(s[4], 14) ^ ror64(s[4], 18) ^ ror64(s[4], 41)) + ((s[4] & s[5]) ^ (~s[4] & s[6])) +
		     k512[i] + w[i];
		t2 = (ror64(s[0], 28) ^ ror64(s[0], 34) ^ ror64(s[0], 39)) +
		     ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
		memmove(s + 1, s, 7 * sizeof(s[0]));
		s[4] += t1;
		s[0] = t1 + t2;
	}
	for (i = 0; i < 8; i++)
		h[i] += s[i];
	ss_ct_memzero(w, sizeof(w));
	ss_ct_memzero(s, sizeof(s));
}

static uint32_t rol(uint32_t x, unsigned int n)
{
	return x << n | x >> (32 - n);
}

/* RIPEMD-160: word order and rotations of the left and right lines */
static const uint8_t rmd_r[80] = { 0,  1, 2,  3, 4,  5,	 6, 7,	8, 9,  10, 11, 12, 13, 14, 15, 7,  4,  13, 1,
				   10, 6, 15, 3, 12, 0,	 9, 5,	2, 14, 11, 8,  3,  10, 14, 4,  9,  15, 8,  1,
				   2,  7, 0,  6, 13, 11, 5, 12, 1, 9,  11, 10, 0,  8,  12, 4,  13, 3,  7,  15,
				   14, 5, 6,  2, 4,  0,	 5, 9,	7, 12, 2,  10, 14, 1,  3,  8,  11, 6,  15, 13 };
static const uint8_t rmd_rp[80] = { 5,	14, 7,	0,  9,	2,  11, 4,  13, 6, 15, 8, 1,  10, 3,  12, 6, 11, 3, 7,
				    0,	13, 5,	10, 14, 15, 8,	12, 4,	9, 1,  2, 15, 5,  1,  3,  7, 14, 6, 9,
				    11, 8,  12, 2,  10, 0,  4,	13, 8,	6, 4,  1, 3,  11, 15, 0,  5, 12, 2, 13,
				    9,	7,  10, 14, 12, 15, 10, 4,  1,	5, 8,  7, 6,  2,  13, 14, 0, 3,	 9, 11 };
static const uint8_t rmd_s[80] = { 11, 14, 15, 12, 5, 8,  7,  9,  11, 13, 14, 15, 6,  7,  9,  8,  7,  6,  8,  13,
				   11, 9,  7,  15, 7, 12, 15, 9,  11, 7,  13, 12, 11, 13, 6,  7,  14, 9,  13, 15,
				   14, 8,  13, 6,  5, 12, 7,  5,  11, 12, 14, 15, 14, 15, 9,  8,  9,  14, 5,  6,
				   8,  6,  5,  12, 9, 15, 5,  11, 6,  8,  13, 12, 5,  12, 13, 14, 11, 8,  5,  6 };
static const uint8_t rmd_sp[80] = { 8,	9,  9,	11, 13, 15, 15, 5, 7,  7,  8,  11, 14, 14, 12, 6,  9,  13, 15, 7,
				    12, 8,  9,	11, 7,	7,  12, 7, 6,  15, 13, 11, 9,  7,  15, 11, 8,  6,  6,  14,
				    12, 13, 5,	14, 13, 13, 7,	5, 15, 5,  8,  11, 14, 14, 6,  14, 6,  9,  12, 9,
				    12, 5,  15, 8,  8,	5,  12, 9, 12, 5,  14, 6,  8,  13, 6,  5,  15, 13, 11, 11 };

static uint32_t rmd_f(unsigned int j, uint32_t x, uint32_t y, uint32_t z)
{
	switch (j / 16) {
	case 0:
		return x ^ y ^ z;
	case 1:
		return (x & y) | (~x & z);
	case 2:
		return (x | ~y) ^ z;
	case 3:
		return (x & z) | (y & ~z);
	default:
		return x ^ (y | ~z);
	}
}

static void rmd160_compress(uint32_t h[5], const uint8_t *block)
{
	static const uint32_t kl[5] = { 0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e };
	static const uint32_t kr[5] = { 0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000 };
	uint32_t x[16], a, b, c, d, e, ap, bp, cp, dp, ep, t;
	unsigned int j;

	for (j = 0; j < 16; j++)
		x[j] = (uint32_t)block[4 * j] | (uint32_t)block[4 * j + 1] << 8 | (uint32_t)block[4 * j + 2] << 16 |
		       (uint32_t)block[4 * j + 3] << 24;
	a = ap = h[0];
	b = bp = h[1];
	c = cp = h[2];
	d = dp = h[3];
	e = ep = h[4];
	for (j = 0; j < 80; j++) {
		t = rol(a + rmd_f(j, b, c, d) + x[rmd_r[j]] + kl[j / 16], rmd_s[j]) + e;
		a = e;
		e = d;
		d = rol(c, 10);
		c = b;
		b = t;
		t = rol(ap + rmd_f(79 - j, bp, cp, dp) + x[rmd_rp[j]] + kr[j / 16], rmd_sp[j]) + ep;
		ap = ep;
		ep = dp;
		dp = rol(cp, 10);
		cp = bp;
		bp = t;
	}
	t = h[1] + c + dp;
	h[1] = h[2] + d + ep;
	h[2] = h[3] + e + ap;
	h[3] = h[4] + a + bp;
	h[4] = h[0] + b + cp;
	h[0] = t;
	ss_ct_memzero(x, sizeof(x));
}

size_t ss_hash_len(enum ss_hash_alg alg)
{
	static const uint8_t len[] = { 16, 20, 20, 28, 32, 48, 64, 28, 32, 48, 64, 0, 32 };

	return len[alg];
}

size_t ss_hash_block(enum ss_hash_alg alg)
{
	switch (alg) {
	case SS_HASH_SHA384:
	case SS_HASH_SHA512:
		return 128;
	case SS_HASH_SHA3_224:
		return 144;
	case SS_HASH_SHA3_256:
	case SS_HASH_SHAKE256:
		return 136;
	case SS_HASH_SHA3_384:
		return 104;
	case SS_HASH_SHA3_512:
		return 72;
	default:
		return 64;
	}
}

/* SM3 (GB/T 32905-2016 5.3): the message expansion and the compression
 * function CF */
static uint32_t rol32(uint32_t x, unsigned int n)
{
	n &= 31;
	return n ? x << n | x >> (32 - n) : x;
}

static uint32_t sm3_p0(uint32_t x)
{
	return x ^ rol32(x, 9) ^ rol32(x, 17);
}

static uint32_t sm3_p1(uint32_t x)
{
	return x ^ rol32(x, 15) ^ rol32(x, 23);
}

static void sm3_compress(uint32_t v[8], const uint8_t *block)
{
	uint32_t w[68], a, b, c, d, e, f, g, h, ss1, ss2, tt1, tt2, ff, gg;
	unsigned int j;

	for (j = 0; j < 16; j++)
		w[j] = (uint32_t)block[4 * j] << 24 | (uint32_t)block[4 * j + 1] << 16 |
		       (uint32_t)block[4 * j + 2] << 8 | block[4 * j + 3];
	for (j = 16; j < 68; j++)
		w[j] = sm3_p1(w[j - 16] ^ w[j - 9] ^ rol32(w[j - 3], 15)) ^ rol32(w[j - 13], 7) ^ w[j - 6];
	a = v[0];
	b = v[1];
	c = v[2];
	d = v[3];
	e = v[4];
	f = v[5];
	g = v[6];
	h = v[7];
	for (j = 0; j < 64; j++) {
		ss1 = rol32(rol32(a, 12) + e + rol32(j < 16 ? 0x79cc4519 : 0x7a879d8a, j), 7);
		ss2 = ss1 ^ rol32(a, 12);
		if (j < 16) {
			ff = a ^ b ^ c;
			gg = e ^ f ^ g;
		} else {
			ff = (a & b) | (a & c) | (b & c);
			gg = (e & f) | (~e & g);
		}
		/* W'j = Wj ^ Wj+4 */
		tt1 = ff + d + ss2 + (w[j] ^ w[j + 4]);
		tt2 = gg + h + ss1 + w[j];
		d = c;
		c = rol32(b, 9);
		b = a;
		a = tt1;
		h = g;
		g = rol32(f, 19);
		f = e;
		e = sm3_p0(tt2);
	}
	v[0] ^= a;
	v[1] ^= b;
	v[2] ^= c;
	v[3] ^= d;
	v[4] ^= e;
	v[5] ^= f;
	v[6] ^= g;
	v[7] ^= h;
}

static bool sponge(enum ss_hash_alg alg)
{
	return alg >= SS_HASH_SHA3_224 && alg <= SS_HASH_SHAKE256;
}

static bool wide(enum ss_hash_alg alg)
{
	return alg == SS_HASH_SHA384 || alg == SS_HASH_SHA512;
}

/* chaining value words: 32-bit words for the narrow digests */
static size_t state_words(enum ss_hash_alg alg)
{
	switch (alg) {
	case SS_HASH_MD5:
		return 4;
	case SS_HASH_SHA1:
	case SS_HASH_RIPEMD160:
		return 5;
	default:
		return 8;
	}
}

void ss_hash_init(struct ss_hash *ctx, enum ss_hash_alg alg)
{
	static const uint32_t iv_md5[4] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
	static const uint32_t iv_sha1[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
	static const uint32_t iv_224[8] = { 0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
					    0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4 };
	static const uint32_t iv_256[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
					    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
	/* GB/T 32905-2016 4.1 */
	static const uint32_t iv_sm3[8] = { 0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
					    0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e };
	static const uint64_t iv_384[8] = { 0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL,
					    0x152fecd8f70e5939ULL, 0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
					    0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL };
	static const uint64_t iv_512[8] = { 0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
					    0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
					    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL };

	memset(ctx, 0, sizeof(*ctx));
	ctx->alg = alg;
	switch (alg) {
	case SS_HASH_MD5:
		memcpy(ctx->s.h32, iv_md5, sizeof(iv_md5));
		break;
	case SS_HASH_SHA1:
	case SS_HASH_RIPEMD160:
		memcpy(ctx->s.h32, iv_sha1, sizeof(iv_sha1));
		break;
	case SS_HASH_SHA224:
		memcpy(ctx->s.h32, iv_224, sizeof(iv_224));
		break;
	case SS_HASH_SHA256:
		memcpy(ctx->s.h32, iv_256, sizeof(iv_256));
		break;
	case SS_HASH_SM3:
		memcpy(ctx->s.h32, iv_sm3, sizeof(iv_sm3));
		break;
	case SS_HASH_SHA384:
		memcpy(ctx->s.h64, iv_384, sizeof(iv_384));
		break;
	case SS_HASH_SHA512:
		memcpy(ctx->s.h64, iv_512, sizeof(iv_512));
		break;
	default:
		break;
	}
}

static void compress(struct ss_hash *ctx, const uint8_t *block)
{
	size_t i;

	switch (ctx->alg) {
	case SS_HASH_MD5:
		ss_md5_compress(ctx->s.h32, block);
		break;
	case SS_HASH_SHA1:
		ss_sha1_compress(ctx->s.h32, block);
		break;
	case SS_HASH_RIPEMD160:
		rmd160_compress(ctx->s.h32, block);
		break;
	case SS_HASH_SHA224:
	case SS_HASH_SHA256:
		ss_sha256_compress(ctx->s.h32, block);
		break;
	case SS_HASH_SHA384:
	case SS_HASH_SHA512:
		sha512_compress(ctx->s.h64, block);
		break;
	case SS_HASH_SM3:
		sm3_compress(ctx->s.h32, block);
		break;
	default:
		for (i = 0; i < ss_hash_block(ctx->alg); i++)
			ctx->s.keccak[i] ^= block[i];
		ss_keccak_f1600(ctx->s.keccak);
		break;
	}
}

void ss_hash_update(struct ss_hash *ctx, const uint8_t *data, size_t len)
{
	size_t bl = ss_hash_block(ctx->alg);

	ctx->total += len;
	while (len > 0) {
		size_t n = bl - ctx->buf_len;

		if (n > len)
			n = len;
		memcpy(ctx->buf + ctx->buf_len, data, n);
		ctx->buf_len += n;
		data += n;
		len -= n;
		if (ctx->buf_len == bl) {
			compress(ctx, ctx->buf);
			ctx->buf_len = 0;
		}
	}
}

/* the chaining value as bytes, words of the digest's byte order */
static void put_state(const struct ss_hash *ctx, uint8_t *out, size_t words)
{
	bool le = ctx->alg == SS_HASH_MD5 || ctx->alg == SS_HASH_RIPEMD160;
	size_t i, j;

	for (i = 0; i < words; i++) {
		if (wide(ctx->alg)) {
			for (j = 0; j < 8; j++)
				out[8 * i + j] = (uint8_t)(ctx->s.h64[i] >> (56 - 8 * j));
		} else {
			for (j = 0; j < 4; j++)
				out[4 * i + j] = (uint8_t)(ctx->s.h32[i] >> (le ? 8 * j : 24 - 8 * j));
		}
	}
}

static void sponge_pad(struct ss_hash *ctx)
{
	size_t bl = ss_hash_block(ctx->alg);

	memset(ctx->buf + ctx->buf_len, 0, bl - ctx->buf_len);
	ctx->buf[ctx->buf_len] = ctx->alg == SS_HASH_SHAKE256 ? 0x1f : 0x06;
	ctx->buf[bl - 1] |= 0x80;
	compress(ctx, ctx->buf);
	ctx->buf_len = 0;
}

void ss_hash_final(struct ss_hash *ctx, uint8_t *out)
{
	size_t bl = ss_hash_block(ctx->alg), lenb = wide(ctx->alg) ? 16 : 8, i;
	uint8_t full[SS_HASH_MAX_LEN];
	uint64_t bits = ctx->total * 8;
	bool le = ctx->alg == SS_HASH_MD5 || ctx->alg == SS_HASH_RIPEMD160;

	if (sponge(ctx->alg)) {
		sponge_pad(ctx);
		memcpy(out, ctx->s.keccak, ss_hash_len(ctx->alg));
		ss_ct_memzero(ctx, sizeof(*ctx));
		return;
	}
	ctx->buf[ctx->buf_len++] = 0x80;
	if (ctx->buf_len > bl - lenb) {
		memset(ctx->buf + ctx->buf_len, 0, bl - ctx->buf_len);
		compress(ctx, ctx->buf);
		ctx->buf_len = 0;
	}
	memset(ctx->buf + ctx->buf_len, 0, bl - ctx->buf_len);
	for (i = 0; i < 8; i++)
		ctx->buf[le ? bl - 8 + i : bl - 1 - i] = (uint8_t)(bits >> (8 * i));
	compress(ctx, ctx->buf);
	put_state(ctx, full, wide(ctx->alg) ? 8 : state_words(ctx->alg));
	memcpy(out, full, ss_hash_len(ctx->alg));
	ss_ct_memzero(full, sizeof(full));
	ss_ct_memzero(ctx, sizeof(*ctx));
}

void ss_hash_xof(struct ss_hash *ctx, uint8_t *out, size_t len)
{
	size_t rate = ss_hash_block(ctx->alg);

	if (ctx->buf_len != SIZE_MAX) {
		sponge_pad(ctx);
		ctx->buf_len = SIZE_MAX;
		ctx->total = 0; /* bytes of the current block squeezed */
	}
	while (len > 0) {
		size_t n;

		if (ctx->total == rate) {
			ss_keccak_f1600(ctx->s.keccak);
			ctx->total = 0;
		}
		n = rate - (size_t)ctx->total;
		if (n > len)
			n = len;
		memcpy(out, ctx->s.keccak + ctx->total, n);
		ctx->total += n;
		out += n;
		len -= n;
	}
}

void ss_hash(enum ss_hash_alg alg, uint8_t *out, const uint8_t *data, size_t len)
{
	struct ss_hash ctx;

	ss_hash_init(&ctx, alg);
	ss_hash_update(&ctx, data, len);
	ss_hash_final(&ctx, out);
}

bool ss_hash_has_state(enum ss_hash_alg alg)
{
	return !sponge(alg);
}

int ss_hash_get_state(const struct ss_hash *ctx, uint8_t *state, size_t *state_len, uint64_t *total)
{
	size_t words = wide(ctx->alg) ? 8 : state_words(ctx->alg);

	if (sponge(ctx->alg) || ctx->buf_len != 0)
		return -1;
	put_state(ctx, state, words);
	*state_len = words * (wide(ctx->alg) ? 8 : 4);
	*total = ctx->total;
	return 0;
}

int ss_hash_set_state(struct ss_hash *ctx, enum ss_hash_alg alg, const uint8_t *state, size_t state_len, uint64_t total)
{
	size_t words = wide(alg) ? 8 : state_words(alg), i, j;
	bool le = alg == SS_HASH_MD5 || alg == SS_HASH_RIPEMD160;

	if (sponge(alg) || state_len != words * (wide(alg) ? 8 : 4) || total % ss_hash_block(alg))
		return -1;
	ss_hash_init(ctx, alg);
	for (i = 0; i < words; i++) {
		if (wide(alg)) {
			ctx->s.h64[i] = 0;
			for (j = 0; j < 8; j++)
				ctx->s.h64[i] = ctx->s.h64[i] << 8 | state[8 * i + j];
		} else {
			ctx->s.h32[i] = 0;
			for (j = 0; j < 4; j++)
				ctx->s.h32[i] |= (uint32_t)state[4 * i + j] << (le ? 8 * j : 24 - 8 * j);
		}
	}
	ctx->total = total;
	return 0;
}

void ss_hmac_init(struct ss_hmac *ctx, enum ss_hash_alg alg, const uint8_t *key, size_t key_len)
{
	size_t bl = ss_hash_block(alg), i;
	uint8_t k[SS_HASH_MAX_BLOCK], pad[SS_HASH_MAX_BLOCK];

	memset(k, 0, sizeof(k));
	if (key_len > bl)
		ss_hash(alg, k, key, key_len);
	else if (key_len)
		memcpy(k, key, key_len);
	for (i = 0; i < bl; i++)
		pad[i] = k[i] ^ 0x36;
	ss_hash_init(&ctx->inner, alg);
	ss_hash_update(&ctx->inner, pad, bl);
	for (i = 0; i < bl; i++)
		pad[i] = k[i] ^ 0x5c;
	ss_hash_init(&ctx->outer, alg);
	ss_hash_update(&ctx->outer, pad, bl);
	ss_ct_memzero(k, sizeof(k));
	ss_ct_memzero(pad, sizeof(pad));
}

void ss_hmac_update(struct ss_hmac *ctx, const uint8_t *data, size_t len)
{
	ss_hash_update(&ctx->inner, data, len);
}

void ss_hmac_final(struct ss_hmac *ctx, uint8_t *out)
{
	uint8_t ih[SS_HASH_MAX_LEN];
	size_t len = ss_hash_len(ctx->inner.alg);

	ss_hash_final(&ctx->inner, ih);
	ss_hash_update(&ctx->outer, ih, len);
	ss_hash_final(&ctx->outer, out);
	ss_ct_memzero(ih, sizeof(ih));
}
