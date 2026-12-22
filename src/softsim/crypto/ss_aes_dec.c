/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * AES decryption (NIST FIPS 197 5.3) and CBC decryption, in constant time;
 * a file of its own so that builds without decryption do not link it.
 */

#include "ss_aes_i.h"

static void inv_sub_bytes(planes_t s)
{
	planes_t b;
	unsigned int i;

	/* inverse affine: b_i = s_(i+2) + s_(i+5) + s_(i+7) + d_i, d = {05} */
	for (i = 0; i < 8; i++) {
		b[i] = s[(i + 2) & 7] ^ s[(i + 5) & 7] ^ s[(i + 7) & 7];
		if ((0x05 >> i) & 1)
			b[i] ^= LANES;
	}
	gf_inv(s, b);
}

static void inv_shift_rows(planes_t s)
{
	unsigned int k;

	for (k = 0; k < 8; k++)
		s[k] = (s[k] & 0x1111) | (ror16(s[k], 12) & 0x2222) | (ror16(s[k], 8) & 0x4444) |
		       (ror16(s[k], 4) & 0x8888);
}

static void inv_mix_columns(planes_t s)
{
	planes_t t, u;
	unsigned int k;

	/* a_r += {04}(a_r + a_(r+2)) */
	for (k = 0; k < 8; k++)
		t[k] = s[k] ^ rot_rows(s[k], 2);
	xtime(u, t);
	xtime(t, u);
	for (k = 0; k < 8; k++)
		s[k] ^= t[k];
	mix_columns(s);
}

void ss_aes_decrypt_block(const struct ss_aes_ctx *ctx, const uint8_t in[SS_AES_BLOCK], uint8_t out[SS_AES_BLOCK])
{
	planes_t s;
	unsigned int r;

	pack(s, in);
	add_round_key(s, ctx->rk[ctx->rounds]);
	for (r = ctx->rounds - 1; r >= 1; r--) {
		inv_shift_rows(s);
		inv_sub_bytes(s);
		add_round_key(s, ctx->rk[r]);
		inv_mix_columns(s);
	}
	inv_shift_rows(s);
	inv_sub_bytes(s);
	add_round_key(s, ctx->rk[0]);
	unpack(out, s);
	ss_ct_memzero(s, sizeof(s));
}

/*! CBC decryption in place; len is a multiple of the block size */
void ss_aes_cbc_decrypt(const struct ss_aes_ctx *ctx, const uint8_t iv[SS_AES_BLOCK], uint8_t *data, size_t len)
{
	uint8_t chain[SS_AES_BLOCK], next[SS_AES_BLOCK];
	size_t pos;
	unsigned int i;

	memcpy(chain, iv, SS_AES_BLOCK);
	for (pos = 0; pos + SS_AES_BLOCK <= len; pos += SS_AES_BLOCK) {
		memcpy(next, data + pos, SS_AES_BLOCK);
		ss_aes_decrypt_block(ctx, data + pos, data + pos);
		for (i = 0; i < SS_AES_BLOCK; i++)
			data[pos + i] ^= chain[i];
		memcpy(chain, next, SS_AES_BLOCK);
	}
	ss_ct_memzero(chain, sizeof(chain));
	ss_ct_memzero(next, sizeof(next));
}
