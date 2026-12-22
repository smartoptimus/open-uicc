/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * AES block cipher (NIST FIPS 197) in constant time.
 *
 * The state is kept bit-sliced: word k of a plane set holds bit k of each of
 * the 16 state bytes, byte j of the block in bit j (bytes in the order of the
 * block, i.e. column by column: byte j is row j % 4 of column j / 4).
 *
 * - SubBytes computes all 16 S-boxes at once: the multiplicative inverse in
 *   GF(2^8) as x^254 (6 multiplications and 7 squarings on the planes) and
 *   the affine transformation (FIPS 197 5.1.1). x = 0 maps to 0 as required.
 * - ShiftRows rotates the 4 bits of each row within a plane (5.1.2).
 * - MixColumns rotates the bytes within the columns and multiplies by x
 *   across the planes (5.1.3). InvMixColumns multiplies by {04}x^2 + {05}
 *   first, after which MixColumns gives the inverse (c(x) * ({04}x^2 + {05})
 *   = {0b}x^3 + {0d}x^2 + {09}x + {0e} mod x^4 + 1).
 * - The key expansion (5.2) runs SubWord through the same S-box.
 *
 * No table is indexed and no branch is taken depending on key or data.
 */

#include <string.h>
#include "ss_aes_i.h"

static void sub_bytes(planes_t s)
{
	planes_t b;
	unsigned int i;

	gf_inv(b, s);
	/* s_i = b_i + b_(i+4) + b_(i+5) + b_(i+6) + b_(i+7) + c_i, c = {63} */
	for (i = 0; i < 8; i++) {
		s[i] = b[i] ^ b[(i + 4) & 7] ^ b[(i + 5) & 7] ^ b[(i + 6) & 7] ^ b[(i + 7) & 7];
		if ((0x63 >> i) & 1)
			s[i] ^= LANES;
	}
}

/* Row r occupies lanes r, r + 4, r + 8, r + 12. ShiftRows moves row r left by
 * r columns: lane j takes lane j + 4r. */
static void shift_rows(planes_t s)
{
	unsigned int k;

	for (k = 0; k < 8; k++)
		s[k] = (s[k] & 0x1111) | (ror16(s[k], 4) & 0x2222) | (ror16(s[k], 8) & 0x4444) |
		       (ror16(s[k], 12) & 0x8888);
}

/* SubWord of the key expansion */
static void sub_word(uint8_t w[4])
{
	uint8_t buf[16] = { 0 };
	planes_t p;

	memcpy(buf, w, 4);
	pack(p, buf);
	sub_bytes(p);
	unpack(buf, p);
	memcpy(w, buf, 4);
	ss_ct_memzero(buf, sizeof(buf));
	ss_ct_memzero(p, sizeof(p));
}

/*! Expand a key.
 *  \param[in] key_len 16, 24 or 32 bytes.
 *  \returns 0 on success, -1 for another key length. */
int ss_aes_setkey(struct ss_aes_ctx *ctx, const uint8_t *key, size_t key_len)
{
	uint8_t w[4 * 4 * (SS_AES_MAX_ROUNDS + 1)];
	uint8_t temp[4];
	unsigned int nk, nr, i, r;
	uint8_t rcon = 0x01;

	if (key_len != 16 && key_len != 24 && key_len != 32)
		return -1;
	nk = key_len / 4;
	nr = nk + 6;

	memcpy(w, key, key_len);
	for (i = nk; i < 4 * (nr + 1); i++) {
		memcpy(temp, w + 4 * (i - 1), 4);
		if (i % nk == 0) {
			/* RotWord, SubWord, Rcon */
			uint8_t t0 = temp[0];

			temp[0] = temp[1];
			temp[1] = temp[2];
			temp[2] = temp[3];
			temp[3] = t0;
			sub_word(temp);
			temp[0] ^= rcon;
			/* rcon = x * rcon in GF(2^8); public value */
			rcon = (uint8_t)((rcon << 1) ^ ((rcon >> 7) * 0x1B));
		} else if (nk > 6 && i % nk == 4) {
			sub_word(temp);
		}
		w[4 * i + 0] = w[4 * (i - nk) + 0] ^ temp[0];
		w[4 * i + 1] = w[4 * (i - nk) + 1] ^ temp[1];
		w[4 * i + 2] = w[4 * (i - nk) + 2] ^ temp[2];
		w[4 * i + 3] = w[4 * (i - nk) + 3] ^ temp[3];
	}

	for (r = 0; r <= nr; r++)
		pack(ctx->rk[r], w + 16 * r);
	ctx->rounds = nr;

	ss_ct_memzero(w, sizeof(w));
	ss_ct_memzero(temp, sizeof(temp));
	return 0;
}

void ss_aes_encrypt_block(const struct ss_aes_ctx *ctx, const uint8_t in[SS_AES_BLOCK], uint8_t out[SS_AES_BLOCK])
{
	planes_t s;
	unsigned int r;

	pack(s, in);
	add_round_key(s, ctx->rk[0]);
	for (r = 1; r < ctx->rounds; r++) {
		sub_bytes(s);
		shift_rows(s);
		mix_columns(s);
		add_round_key(s, ctx->rk[r]);
	}
	sub_bytes(s);
	shift_rows(s);
	add_round_key(s, ctx->rk[ctx->rounds]);
	unpack(out, s);
	ss_ct_memzero(s, sizeof(s));
}

/*! Wipe an expanded key */
void ss_aes_clear(struct ss_aes_ctx *ctx)
{
	ss_ct_memzero(ctx, sizeof(*ctx));
}
