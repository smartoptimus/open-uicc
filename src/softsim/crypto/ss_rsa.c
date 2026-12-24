/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * RSA primitives, key generation and the PKCS #1 encodings (see ss_rsa.h).
 */

#include <string.h>
#include "ss_aes.h"
#include "ss_rsa.h"

int ss_rsa_exp(uint8_t *out, const uint8_t *in, size_t k, const struct ss_mpi *e, const struct ss_mpi *n)
{
	struct ss_mpi x, y;

	if (ss_mpi_from_bytes(&x, in, k) < 0 || ss_mpi_cmp(&x, n) >= 0)
		return -1;
	if (ss_mpi_mod_exp(&y, &x, e, n) < 0)
		return -1;
	ss_mpi_to_bytes(&y, out, k);
	ss_ct_memzero(&x, sizeof(x));
	ss_ct_memzero(&y, sizeof(y));
	return 0;
}

int ss_rsa_crt(uint8_t *out, const uint8_t *in, size_t k, const struct ss_rsa_crt *key)
{
	struct ss_mpi x, m1, m2, h, n;
	int rc = -1;

	if (ss_mpi_mul(&n, &key->p, &key->q) < 0 || ss_mpi_from_bytes(&x, in, k) < 0 || ss_mpi_cmp(&x, &n) >= 0)
		return -1;
	/* m1 = x^dp mod p, m2 = x^dq mod q, h = qinv (m1 - m2) mod p,
	 * m = m2 + h q */
	if (ss_mpi_mod_exp(&m1, &x, &key->dp, &key->p) < 0 || ss_mpi_mod_exp(&m2, &x, &key->dq, &key->q) < 0)
		goto out;
	ss_mpi_mod(&h, &m2, &key->p);
	ss_mpi_mod_sub(&h, &m1, &h, &key->p);
	if (ss_mpi_mod_mul(&h, &h, &key->qinv, &key->p) < 0 || ss_mpi_mul(&h, &h, &key->q) < 0)
		goto out;
	ss_mpi_add(&h, &h, &m2);
	rc = ss_mpi_to_bytes(&h, out, k);
out:
	ss_ct_memzero(&x, sizeof(x));
	ss_ct_memzero(&m1, sizeof(m1));
	ss_ct_memzero(&m2, sizeof(m2));
	ss_ct_memzero(&h, sizeof(h));
	return rc;
}

int ss_rsa_generate(size_t bits, const struct ss_mpi *e, struct ss_mpi *n, struct ss_mpi *d, struct ss_rsa_crt *crt,
		    ss_mpi_rng rng, void *arg)
{
	struct ss_mpi p1, q1, g, l, t;
	int tries;

	if (bits < 32 || bits % 2 || bits > SS_RSA_MAX_BYTES * 8 || !ss_mpi_is_odd(e) || ss_mpi_cmp_u32(e, 3) < 0)
		return -1;
	for (tries = 0; tries < 100; tries++) {
		if (ss_mpi_gen_prime(&crt->p, bits / 2, e, rng, arg) < 0 ||
		    ss_mpi_gen_prime(&crt->q, bits / 2, e, rng, arg) < 0)
			return -1;
		if (ss_mpi_cmp(&crt->p, &crt->q) == 0)
			continue;
		/* p > q, as PKCS #1 does not require but most keys have */
		if (ss_mpi_cmp(&crt->p, &crt->q) < 0) {
			t = crt->p;
			crt->p = crt->q;
			crt->q = t;
		}
		ss_mpi_mul(n, &crt->p, &crt->q);
		if (ss_mpi_bits(n) != bits)
			continue;
		ss_mpi_sub_u32(&p1, &crt->p, 1);
		ss_mpi_sub_u32(&q1, &crt->q, 1);
		ss_mpi_gcd(&g, &p1, &q1);
		ss_mpi_mul(&l, &p1, &q1);
		ss_mpi_div(&l, NULL, &l, &g);
		if (ss_mpi_inv(d, e, &l) < 0)
			continue;
		ss_mpi_mod(&crt->dp, d, &p1);
		ss_mpi_mod(&crt->dq, d, &q1);
		if (ss_mpi_inv(&crt->qinv, &crt->q, &crt->p) < 0)
			continue;
		return 0;
	}
	return -1;
}

static const uint8_t *digest_info(enum ss_hash_alg alg, size_t *len)
{
	static const uint8_t md5[] = { 0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48,
				       0x86, 0xf7, 0x0d, 0x02, 0x05, 0x05, 0x00, 0x04, 0x10 };
	static const uint8_t sha1[] = { 0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e,
					0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14 };
	static const uint8_t rmd160[] = { 0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x24,
					  0x03, 0x02, 0x01, 0x05, 0x00, 0x04, 0x14 };
	/* 2.16.840.1.101.3.4.2.x; the byte before the last 05 00 04 is x */
	static uint8_t sha2[] = { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
				  0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 };
	static uint8_t buf[sizeof(sha2)];
	static const uint8_t ids[] = {
		[SS_HASH_SHA224] = 4,	[SS_HASH_SHA256] = 1,	[SS_HASH_SHA384] = 2,	[SS_HASH_SHA512] = 3,
		[SS_HASH_SHA3_224] = 7, [SS_HASH_SHA3_256] = 8, [SS_HASH_SHA3_384] = 9, [SS_HASH_SHA3_512] = 10
	};
	size_t hl = ss_hash_len(alg);

	switch (alg) {
	case SS_HASH_MD5:
		*len = sizeof(md5);
		return md5;
	case SS_HASH_SHA1:
		*len = sizeof(sha1);
		return sha1;
	case SS_HASH_RIPEMD160:
		*len = sizeof(rmd160);
		return rmd160;
	case SS_HASH_SHAKE256:
		return NULL;
	default:
		memcpy(buf, sha2, sizeof(buf));
		buf[1] = (uint8_t)(0x11 + hl);
		buf[14] = ids[alg];
		buf[18] = (uint8_t)hl;
		*len = sizeof(buf);
		return buf;
	}
}

int ss_rsa_pkcs1_sig_encode(uint8_t *em, size_t k, enum ss_hash_alg alg, const uint8_t *digest)
{
	size_t dl, hl = ss_hash_len(alg), t;
	const uint8_t *di = digest_info(alg, &dl);

	if (!di)
		return -1;
	t = dl + hl;
	if (k < t + 11)
		return -1;
	/* 00 01 FF..FF 00 DigestInfo */
	em[0] = 0x00;
	em[1] = 0x01;
	memset(em + 2, 0xff, k - t - 3);
	em[k - t - 1] = 0x00;
	memcpy(em + k - t, di, dl);
	memcpy(em + k - hl, digest, hl);
	return 0;
}

int ss_rsa_pkcs1_enc_encode(uint8_t *em, size_t k, const uint8_t *msg, size_t len, ss_mpi_rng rng, void *arg)
{
	size_t ps = k - len - 3, i;

	if (len + 11 > k)
		return -1;
	em[0] = 0x00;
	em[1] = 0x02;
	if (rng(arg, em + 2, ps) < 0)
		return -1;
	for (i = 0; i < ps; i++) {
		while (em[2 + i] == 0) {
			if (rng(arg, em + 2 + i, 1) < 0)
				return -1;
		}
	}
	em[2 + ps] = 0x00;
	memcpy(em + 3 + ps, msg, len);
	return 0;
}

int ss_rsa_pkcs1_enc_decode(uint8_t *msg, size_t max, const uint8_t *em, size_t k)
{
	size_t i, sep = 0, len;
	uint32_t bad = 0, found = 0;

	if (k < 11)
		return -1;
	bad |= em[0];
	bad |= em[1] ^ 0x02u;
	/* the first zero after the padding, read through to the end */
	for (i = 2; i < k; i++) {
		uint32_t z = em[i] == 0 && !found;

		if (z)
			sep = i;
		found |= z;
	}
	bad |= !found;
	bad |= sep < 10;
	if (bad)
		return -1;
	len = k - sep - 1;
	if (len > max)
		return -1;
	memcpy(msg, em + sep + 1, len);
	return (int)len;
}

void ss_rsa_mgf1_xor(uint8_t *out, size_t len, enum ss_hash_alg alg, const uint8_t *seed, size_t seed_len)
{
	uint8_t h[SS_HASH_MAX_LEN], c[4];
	size_t hl = ss_hash_len(alg), done = 0, i;
	uint32_t counter = 0;

	while (done < len) {
		struct ss_hash ctx;

		c[0] = (uint8_t)(counter >> 24);
		c[1] = (uint8_t)(counter >> 16);
		c[2] = (uint8_t)(counter >> 8);
		c[3] = (uint8_t)counter;
		ss_hash_init(&ctx, alg);
		ss_hash_update(&ctx, seed, seed_len);
		ss_hash_update(&ctx, c, 4);
		ss_hash_final(&ctx, h);
		for (i = 0; i < hl && done < len; i++)
			out[done++] ^= h[i];
		counter++;
	}
	ss_ct_memzero(h, sizeof(h));
}

/* H(00 00 00 00 00 00 00 00 || mHash || salt) */
static void pss_h(uint8_t *h, enum ss_hash_alg alg, const uint8_t *digest, const uint8_t *salt, size_t slen)
{
	static const uint8_t zeros[8];
	struct ss_hash ctx;

	ss_hash_init(&ctx, alg);
	ss_hash_update(&ctx, zeros, 8);
	ss_hash_update(&ctx, digest, ss_hash_len(alg));
	ss_hash_update(&ctx, salt, slen);
	ss_hash_final(&ctx, h);
}

int ss_rsa_pss_encode(uint8_t *em, size_t modbits, enum ss_hash_alg alg, const uint8_t *digest, size_t slen,
		      ss_mpi_rng rng, void *arg)
{
	size_t embits = modbits - 1, emlen = (embits + 7) / 8, hl = ss_hash_len(alg), dblen;
	uint8_t *salt;

	if (emlen < hl + slen + 2)
		return -1;
	dblen = emlen - hl - 1;
	/* DB = PS || 01 || salt; the salt is placed directly */
	memset(em, 0, dblen);
	em[dblen - slen - 1] = 0x01;
	salt = em + dblen - slen;
	if (slen && rng(arg, salt, slen) < 0)
		return -1;
	pss_h(em + dblen, alg, digest, salt, slen);
	ss_rsa_mgf1_xor(em, dblen, alg, em + dblen, hl);
	em[0] &= (uint8_t)(0xff >> (8 * emlen - embits));
	em[emlen - 1] = 0xbc;
	return 0;
}

bool ss_rsa_pss_verify(const uint8_t *em_in, size_t modbits, enum ss_hash_alg alg, const uint8_t *digest, size_t slen)
{
	size_t embits = modbits - 1, emlen = (embits + 7) / 8, hl = ss_hash_len(alg), dblen, i;
	uint8_t em[SS_RSA_MAX_BYTES], h[SS_HASH_MAX_LEN];

	if (emlen < hl + slen + 2 || emlen > sizeof(em) || em_in[emlen - 1] != 0xbc)
		return false;
	dblen = emlen - hl - 1;
	if (em_in[0] & (uint8_t) ~(0xff >> (8 * emlen - embits)))
		return false;
	memcpy(em, em_in, emlen);
	ss_rsa_mgf1_xor(em, dblen, alg, em + dblen, hl);
	em[0] &= (uint8_t)(0xff >> (8 * emlen - embits));
	for (i = 0; i < dblen - slen - 1; i++) {
		if (em[i])
			return false;
	}
	if (em[dblen - slen - 1] != 0x01)
		return false;
	pss_h(h, alg, digest, em + dblen - slen, slen);
	return ss_ct_memcmp(h, em + dblen, hl) == 0;
}

int ss_rsa_oaep_encode(uint8_t *em, size_t k, enum ss_hash_alg alg, const uint8_t *msg, size_t len, ss_mpi_rng rng,
		       void *arg)
{
	size_t hl = ss_hash_len(alg), dblen = k - hl - 1;
	uint8_t *seed = em + 1, *db = em + 1 + hl;

	if (k < 2 * hl + 2 || len > k - 2 * hl - 2)
		return -1;
	/* DB = lHash || PS || 01 || M */
	em[0] = 0x00;
	ss_hash(alg, db, NULL, 0);
	memset(db + hl, 0, dblen - hl - len - 1);
	db[dblen - len - 1] = 0x01;
	memcpy(db + dblen - len, msg, len);
	if (rng(arg, seed, hl) < 0)
		return -1;
	ss_rsa_mgf1_xor(db, dblen, alg, seed, hl);
	ss_rsa_mgf1_xor(seed, hl, alg, db, dblen);
	return 0;
}

int ss_rsa_oaep_decode(uint8_t *msg, size_t max, const uint8_t *em_in, size_t k, enum ss_hash_alg alg)
{
	size_t hl = ss_hash_len(alg), dblen = k - hl - 1, i, sep = 0, len;
	uint8_t em[SS_RSA_MAX_BYTES], lhash[SS_HASH_MAX_LEN];
	uint32_t bad = 0, found = 0;

	if (k < 2 * hl + 2 || k > sizeof(em))
		return -1;
	memcpy(em, em_in, k);
	ss_rsa_mgf1_xor(em + 1, hl, alg, em + 1 + hl, dblen);
	ss_rsa_mgf1_xor(em + 1 + hl, dblen, alg, em + 1, hl);
	ss_hash(alg, lhash, NULL, 0);
	bad |= em[0];
	bad |= (uint32_t)ss_ct_memcmp(lhash, em + 1 + hl, hl) != 0;
	for (i = 1 + 2 * hl; i < k; i++) {
		uint32_t one = em[i] == 0x01 && !found, other = em[i] != 0x00 && em[i] != 0x01 && !found;

		if (one)
			sep = i;
		found |= one;
		bad |= other;
	}
	bad |= !found;
	if (bad) {
		ss_ct_memzero(em, sizeof(em));
		return -1;
	}
	len = k - sep - 1;
	if (len > max)
		return -1;
	memcpy(msg, em + sep + 1, len);
	ss_ct_memzero(em, sizeof(em));
	return (int)len;
}
