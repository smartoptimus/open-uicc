/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Modes of operation on top of ss_aes.c: CBC (NIST SP 800-38A 6.2) and CMAC
 * (NIST SP 800-38B), and constant time helpers.
 */

#include <string.h>
#include "ss_aes.h"

/*! Compare two buffers in constant time.
 *  \returns 0 if they are equal, 1 otherwise. */
int ss_ct_memcmp(const void *a, const void *b, size_t len)
{
	const volatile uint8_t *x = a;
	const volatile uint8_t *y = b;
	uint32_t diff = 0;
	size_t i;

	for (i = 0; i < len; i++)
		diff |= x[i] ^ y[i];
	/* 0 stays 0, 1..255 become 1 without a branch */
	return (int)((diff + 0xFF) >> 8);
}

/*! Overwrite a buffer with zeros in a way the compiler keeps */
void ss_ct_memzero(void *ptr, size_t len)
{
	volatile uint8_t *p = ptr;
	size_t i;

	for (i = 0; i < len; i++)
		p[i] = 0;
}

/*! CBC encryption in place; len is a multiple of the block size */
void ss_aes_cbc_encrypt(const struct ss_aes_ctx *ctx, const uint8_t iv[SS_AES_BLOCK], uint8_t *data, size_t len)
{
	uint8_t chain[SS_AES_BLOCK];
	size_t pos;
	unsigned int i;

	memcpy(chain, iv, SS_AES_BLOCK);
	for (pos = 0; pos + SS_AES_BLOCK <= len; pos += SS_AES_BLOCK) {
		for (i = 0; i < SS_AES_BLOCK; i++)
			chain[i] ^= data[pos + i];
		ss_aes_encrypt_block(ctx, chain, chain);
		memcpy(data + pos, chain, SS_AES_BLOCK);
	}
	ss_ct_memzero(chain, sizeof(chain));
}

/* Doubling in GF(2^128) (SP 800-38B 6.1): shift left by one bit, XOR R_128
 * = 0x87 into the last byte if the shifted out bit was set; without a
 * branch on the secret value. */
static void dbl(uint8_t out[SS_AES_BLOCK], const uint8_t in[SS_AES_BLOCK])
{
	uint8_t carry = in[0] >> 7;
	unsigned int i;

	for (i = 0; i < SS_AES_BLOCK - 1; i++)
		out[i] = (uint8_t)((in[i] << 1) | (in[i + 1] >> 7));
	out[SS_AES_BLOCK - 1] = (uint8_t)((in[SS_AES_BLOCK - 1] << 1) ^ (0x87 & (0 - carry)));
}

/*! CMAC subkeys K1 and K2 */
void ss_aes_cmac_subkeys(const struct ss_aes_ctx *ctx, uint8_t k1[SS_AES_BLOCK], uint8_t k2[SS_AES_BLOCK])
{
	uint8_t l[SS_AES_BLOCK] = { 0 };

	ss_aes_encrypt_block(ctx, l, l);
	dbl(k1, l);
	dbl(k2, k1);
	ss_ct_memzero(l, sizeof(l));
}

/*! AES-CMAC over the concatenation of two buffers.
 *  \param[out] out full 16 byte MAC.
 *  \param[in] key AES key of 16, 24 or 32 bytes. */
void ss_aes_cmac(uint8_t out[SS_AES_BLOCK], const uint8_t *key, size_t key_len, const uint8_t *data1, size_t len1,
		 const uint8_t *data2, size_t len2)
{
	struct ss_aes_ctx ctx;
	uint8_t k1[SS_AES_BLOCK], k2[SS_AES_BLOCK];
	uint8_t x[SS_AES_BLOCK] = { 0 };
	uint8_t last[SS_AES_BLOCK] = { 0 };
	size_t total = len1 + len2;
	size_t pos = 0, fill = 0;
	unsigned int i;

	ss_aes_setkey(&ctx, key, key_len);
	ss_aes_cmac_subkeys(&ctx, k1, k2);

	/* all complete blocks but the last one */
	while (total - pos > SS_AES_BLOCK) {
		for (i = 0; i < SS_AES_BLOCK; i++, pos++)
			x[i] ^= pos < len1 ? data1[pos] : data2[pos - len1];
		ss_aes_encrypt_block(&ctx, x, x);
	}

	/* the last block: complete (K1) or padded with '80 00..' (K2) */
	while (pos < total) {
		last[fill++] = pos < len1 ? data1[pos] : data2[pos - len1];
		pos++;
	}
	if (fill == SS_AES_BLOCK) {
		for (i = 0; i < SS_AES_BLOCK; i++)
			x[i] ^= last[i] ^ k1[i];
	} else {
		last[fill] = 0x80;
		for (i = 0; i < SS_AES_BLOCK; i++)
			x[i] ^= last[i] ^ k2[i];
	}
	ss_aes_encrypt_block(&ctx, x, out);

	ss_aes_clear(&ctx);
	ss_ct_memzero(k1, sizeof(k1));
	ss_ct_memzero(k2, sizeof(k2));
	ss_ct_memzero(x, sizeof(x));
	ss_ct_memzero(last, sizeof(last));
}

/*! CTR mode in place (SP 800-38A 6.5): the counter block starts at icb and
 *  is incremented as a 128-bit big-endian integer */
void ss_aes_ctr(const struct ss_aes_ctx *ctx, const uint8_t icb[SS_AES_BLOCK], uint8_t *data, size_t len)
{
	uint8_t counter[SS_AES_BLOCK], stream[SS_AES_BLOCK];
	size_t pos, n, i;
	unsigned int carry;
	int j;

	memcpy(counter, icb, SS_AES_BLOCK);
	for (pos = 0; pos < len; pos += n) {
		ss_aes_encrypt_block(ctx, counter, stream);
		n = len - pos < SS_AES_BLOCK ? len - pos : SS_AES_BLOCK;
		for (i = 0; i < n; i++)
			data[pos + i] ^= stream[i];
		carry = 1;
		for (j = SS_AES_BLOCK - 1; j >= 0; j--) {
			carry += counter[j];
			counter[j] = (uint8_t)carry;
			carry >>= 8;
		}
	}
	ss_ct_memzero(counter, sizeof(counter));
	ss_ct_memzero(stream, sizeof(stream));
}
