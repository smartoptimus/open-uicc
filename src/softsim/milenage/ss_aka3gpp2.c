/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SHA-1 based AKA functions of 3GPP2 S.S0055-A v4.0 (see ss_aka3gpp2.h).
 * Each function is one SHA-1 compression from the IV with K XORed into its
 * first 128 bits, of a block of 0x5C bytes with the inputs XORed in at
 * fixed places, whitened as (A X + B) mod G over GF(2) with G = T^160 + T^5 +
 * T^3 + T^2 + 1 (2.2.2.1; the places as the reference code of exhibit 3-9
 * has them).
 */

#include <string.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_sha1.h"
#include "ss_aka3gpp2.h"

/* Family key and type identifiers (2.2.2.1) */
static const uint8_t fmk_aka[4] = { 0x41, 0x48, 0x41, 0x47 };
#define FI_F0 0x41
#define FI_F1 0x42
#define FI_F1S 0x43
#define FI_F2 0x44
#define FI_F3 0x45
#define FI_F4 0x46
#define FI_F5 0x47
#define FI_F5S 0x48
#define FI_F11 0x50

/* A and B of 2.2.2.1, most significant byte first */
static const uint8_t coef_a[20] = { 0x9D, 0xE9, 0xC9, 0xC8, 0xEF, 0xD5, 0x78, 0x11, 0x48, 0x23,
				    0x14, 0x01, 0x90, 0x1F, 0x2D, 0x49, 0x3F, 0x4C, 0x63, 0x65 };
static const uint8_t coef_b[20] = { 0x75, 0xEF, 0xD1, 0x5C, 0x4B, 0x8F, 0x8F, 0x51, 0x4E, 0xF3,
				    0xBC, 0xC3, 0x79, 0x4A, 0x76, 0x5E, 0x7E, 0xEC, 0x45, 0xE0 };

/* x = (A x + B) mod G; numbers of 160 bits, most significant byte first */
static void whiten(uint8_t x[20])
{
	/* the product, up to 319 bits, in 40 bytes */
	uint8_t z[40] = { 0 };
	unsigned int i, j, bit, k;

	/* z = A x: A shifted by each set bit of x */
	for (bit = 0; bit < 160; bit++) {
		unsigned int shift = 159 - bit;

		if (!((x[bit / 8] >> (7 - bit % 8)) & 1))
			continue;
		for (i = 0; i < 20; i++) {
			/* coef_a[i] is at bits 159 - 8 i .. 152 - 8 i; it moves
			 * up by shift bits */
			for (j = 0; j < 8; j++) {
				if (!((coef_a[i] >> j) & 1))
					continue;
				k = 8 * (19 - i) + j + shift;
				z[39 - k / 8] ^= (uint8_t)(1u << (k % 8));
			}
		}
	}
	/* reduce the bits 319..160 with G: T^n = T^(n-160) (T^5 + T^3 + T^2 +
	 * 1) */
	for (k = 319; k >= 160; k--) {
		if (!((z[39 - k / 8] >> (k % 8)) & 1))
			continue;
		z[39 - k / 8] ^= (uint8_t)(1u << (k % 8));
		for (j = 0; j < 4; j++) {
			static const unsigned int g[4] = { 5, 3, 2, 0 };
			unsigned int t = k - 160 + g[j];

			z[39 - t / 8] ^= (uint8_t)(1u << (t % 8));
		}
	}
	for (i = 0; i < 20; i++)
		x[i] = z[20 + i] ^ coef_b[i];
	ss_ct_memzero(z, sizeof(z));
}

/* One application: the compression of the 0x5C block with the inputs from
 * the IV XOR K, whitened */
static void apply(const uint8_t k[16], uint8_t block[64], uint8_t out[20])
{
	uint32_t h[5];
	int i;

	memcpy(h, ss_sha1_iv, sizeof(h));
	for (i = 0; i < 4; i++)
		h[i] ^= (uint32_t)k[4 * i] << 24 | (uint32_t)k[4 * i + 1] << 16 | (uint32_t)k[4 * i + 2] << 8 |
			k[4 * i + 3];
	ss_sha1_compress(h, block);
	for (i = 0; i < 5; i++) {
		out[4 * i] = (uint8_t)(h[i] >> 24);
		out[4 * i + 1] = (uint8_t)(h[i] >> 16);
		out[4 * i + 2] = (uint8_t)(h[i] >> 8);
		out[4 * i + 3] = (uint8_t)h[i];
	}
	whiten(out);
	ss_ct_memzero(h, sizeof(h));
	ss_ct_memzero(block, 64);
}

static void put(uint8_t *block, size_t off, const uint8_t *v, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		block[off + i] ^= v[i];
}

/* f1, f1*, f5, f5*: RAND at bytes 16..31; f1 and f1* also SQN at 34..39 and
 * AMF at 42..43 */
static void single(const uint8_t k[16], uint8_t fi, const uint8_t rand[16], const uint8_t *sqn, const uint8_t *amf,
		   uint8_t out[20])
{
	uint8_t block[64];

	memset(block, 0x5C, sizeof(block));
	put(block, 12, fmk_aka, 4);
	put(block, 16, rand, 16);
	if (sqn) {
		put(block, 34, sqn, 6);
		put(block, 42, amf, 2);
	}
	block[11] ^= fi;
	apply(k, block, out);
}

/* f2, f3, f4, f11: two applications with the counter 0 and 1 at bytes 3,
 * 19, 35, 51 and RAND at 24..39; the first 64 bits of each */
static void twice(const uint8_t k[16], uint8_t fi, const uint8_t fmk[4], const uint8_t rand[16], uint8_t out[16])
{
	uint8_t block[64], x[20];
	uint8_t j;

	for (j = 0; j < 2; j++) {
		memset(block, 0x5C, sizeof(block));
		put(block, 12, fmk, 4);
		put(block, 24, rand, 16);
		block[3] ^= j;
		block[11] ^= fi;
		block[19] ^= j;
		block[35] ^= j;
		block[51] ^= j;
		apply(k, block, x);
		memcpy(out + 8 * j, x, 8);
	}
	ss_ct_memzero(x, sizeof(x));
}

void ss_aka3gpp2_f1(const uint8_t k[16], const uint8_t rand[16], const uint8_t sqn[6], const uint8_t amf[2],
		    uint8_t mac_a[8], uint8_t mac_s[8])
{
	uint8_t x[20];

	if (mac_a) {
		single(k, FI_F1, rand, sqn, amf, x);
		memcpy(mac_a, x, 8);
	}
	if (mac_s) {
		single(k, FI_F1S, rand, sqn, amf, x);
		memcpy(mac_s, x, 8);
	}
	ss_ct_memzero(x, sizeof(x));
}

void ss_aka3gpp2_f2345(const uint8_t k[16], const uint8_t rand[16], uint8_t *res, size_t res_len, uint8_t ck[16],
		       uint8_t ik[16], uint8_t ak[6], uint8_t ak_s[6])
{
	uint8_t x[20];

	if (res && res_len) {
		twice(k, FI_F2, fmk_aka, rand, x);
		memcpy(res, x, res_len > 16 ? 16 : res_len);
	}
	if (ck)
		twice(k, FI_F3, fmk_aka, rand, ck);
	if (ik)
		twice(k, FI_F4, fmk_aka, rand, ik);
	if (ak) {
		single(k, FI_F5, rand, NULL, NULL, x);
		memcpy(ak, x, 6);
	}
	if (ak_s) {
		single(k, FI_F5S, rand, NULL, NULL, x);
		memcpy(ak_s, x, 6);
	}
	ss_ct_memzero(x, sizeof(x));
}

void ss_aka3gpp2_f11(const uint8_t k[16], const uint8_t rand[16], uint8_t uak[16])
{
	twice(k, FI_F11, fmk_aka, rand, uak);
}

void ss_aka3gpp2_f3_fmk(const uint8_t k[16], const uint8_t rand[16], const uint8_t fmk[4], uint8_t out[16])
{
	twice(k, FI_F3, fmk, rand, out);
}

void ss_aka3gpp2_f4_fmk(const uint8_t k[16], const uint8_t rand[16], const uint8_t fmk[4], uint8_t out[16])
{
	twice(k, FI_F4, fmk, rand, out);
}

void ss_aka3gpp2_f0(const uint8_t seed[16], const uint8_t fmk[4], uint8_t *out, size_t n)
{
	uint8_t block[64], x[20];
	uint64_t counter;
	int i;

	/* the 64-bit counter from zero (2.2.2.2), most significant byte first
	 * at bytes 0..7, 16..23, 32..39, 48..55 */
	for (counter = 0; counter < n; counter++) {
		memset(block, 0x5C, sizeof(block));
		for (i = 0; i < 8; i++) {
			uint8_t c = (uint8_t)(counter >> (8 * (7 - i)));

			block[i] ^= c;
			block[16 + i] ^= c;
			block[32 + i] ^= c;
			block[48 + i] ^= c;
		}
		block[11] ^= FI_F0;
		put(block, 12, fmk, 4);
		apply(seed, block, x);
		memcpy(out + 8 * counter, x, 8);
	}
	ss_ct_memzero(x, sizeof(x));
}

void ss_aka3gpp2_umac(const uint8_t uak[16], const uint8_t *mac, size_t mac_len, uint8_t *umac)
{
	uint8_t block[64] = { 0 }, out[20];
	uint32_t h[5];
	int i;

	if (mac_len < 1 || mac_len > 55)
		return;
	/* the MAC, a '1' bit, zeros to bit 511, the indicator bit '0' */
	memcpy(block, mac, mac_len);
	block[mac_len] = 0x80;
	memcpy(h, ss_sha1_iv, sizeof(h));
	for (i = 0; i < 4; i++)
		h[i] ^= (uint32_t)uak[4 * i] << 24 | (uint32_t)uak[4 * i + 1] << 16 | (uint32_t)uak[4 * i + 2] << 8 |
			uak[4 * i + 3];
	ss_sha1_compress(h, block);
	for (i = 0; i < 5; i++) {
		out[4 * i] = (uint8_t)(h[i] >> 24);
		out[4 * i + 1] = (uint8_t)(h[i] >> 16);
		out[4 * i + 2] = (uint8_t)(h[i] >> 8);
		out[4 * i + 3] = (uint8_t)h[i];
	}
	memcpy(umac, out, mac_len < 20 ? mac_len : 20);
	ss_ct_memzero(h, sizeof(h));
	ss_ct_memzero(out, sizeof(out));
}

/* ------------------------------------------------------------------------
 * EHMAC-SHA-1 (S.S0078-A 3.3)
 * ---------------------------------------------------------------------- */

static unsigned int bit_of(const uint8_t *msg, size_t i)
{
	return (msg[i / 8] >> (7 - i % 8)) & 1u;
}

static void set_bit(uint8_t *buf, size_t i)
{
	buf[i / 8] |= (uint8_t)(0x80u >> (i % 8));
}

static void state_out(const uint32_t h[5], uint8_t out[20])
{
	int i;

	for (i = 0; i < 5; i++) {
		out[4 * i] = (uint8_t)(h[i] >> 24);
		out[4 * i + 1] = (uint8_t)(h[i] >> 16);
		out[4 * i + 2] = (uint8_t)(h[i] >> 8);
		out[4 * i + 3] = (uint8_t)h[i];
	}
}

/* The state after the block of the key XOR pad: SHA-1 of the key first for
 * a key longer than a block */
static void key_block(uint32_t h[5], const uint8_t *key, size_t key_len, uint8_t pad)
{
	uint8_t block[64], k[20];
	const uint8_t *kp = key;
	size_t i;

	if (key_len > 64) {
		ss_sha1(k, key, key_len);
		kp = k;
		key_len = 20;
	}
	for (i = 0; i < 64; i++)
		block[i] = (uint8_t)(pad ^ (i < key_len ? kp[i] : 0));
	memcpy(h, ss_sha1_iv, 5 * sizeof(uint32_t));
	ss_sha1_compress(h, block);
	ss_ct_memzero(block, sizeof(block));
	ss_ct_memzero(k, sizeof(k));
}

void ss_aka3gpp2_ehmac(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t offset, size_t len, uint8_t *out,
		       size_t out_len)
{
	uint8_t block[64], digest[20];
	uint32_t h[5];
	size_t i, plen, nb, b;

	if (len <= 510) {
		/* one block: the outer key block, then the message, a '1' and
		 * zeros to 512 bits (the last bit '0', a single block) */
		key_block(h, key, key_len, 0x5C);
		memset(block, 0, sizeof(block));
		for (i = 0; i < len; i++)
			if (bit_of(msg, offset + i))
				set_bit(block, i);
		set_bit(block, len);
		ss_sha1_compress(h, block);
	} else {
		/* the inner hash of all but the last 351 bits, SHA-1 padded
		 * after the inner key block */
		plen = len - 351;
		key_block(h, key, key_len, 0x36);
		nb = (plen + 1 + 64 + 511) / 512;
		for (b = 0; b < nb; b++) {
			memset(block, 0, sizeof(block));
			for (i = 0; i < 512; i++) {
				const size_t pos = 512 * b + i;

				if (pos < plen ? bit_of(msg, offset + pos) : pos == plen)
					set_bit(block, i);
			}
			if (b == nb - 1) {
				const uint64_t total = 512 + (uint64_t)plen;

				for (i = 0; i < 8; i++)
					block[56 + i] = (uint8_t)(total >> (8 * (7 - i)));
			}
			ss_sha1_compress(h, block);
		}
		state_out(h, digest);
		/* the outer block: the inner digest, the last 351 bits, the
		 * '1' of several blocks */
		key_block(h, key, key_len, 0x5C);
		memset(block, 0, sizeof(block));
		memcpy(block, digest, 20);
		for (i = 0; i < 351; i++)
			if (bit_of(msg, offset + plen + i))
				set_bit(block, 160 + i);
		set_bit(block, 511);
		ss_sha1_compress(h, block);
	}
	state_out(h, digest);
	memcpy(out, digest, out_len < 20 ? out_len : 20);
	ss_ct_memzero(block, sizeof(block));
	ss_ct_memzero(digest, sizeof(digest));
	ss_ct_memzero(h, sizeof(h));
}
