/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The public key algorithms and message digests of the crypto library
 * against the vectors of gen_vectors.py (other implementations: Python's
 * integers, hashlib, cryptography, pycryptodome, ecdsa, OpenSSL's binary
 * curves): multiple precision multiplication, division, modular
 * exponentiation, inverses (odd and even moduli) and gcd; MD5, SHA-1,
 * RIPEMD-160, SHA-2, SHA-3 and SHAKE256 (fed in two parts) and HMAC with
 * each; SEED (RFC 4269 B.1, B.2 and random); point multiplication, addition,
 * decoding of compressed points and encoding on ten prime curves and nine
 * binary curves of SEC 2; Ed25519 and Ed448 keys and signatures (and a
 * changed signature failing); X448; RSA signatures of PKCS #1 v1.5 for all
 * the digests, PSS verified, OAEP and PKCS #1 v1.5 decryption with the CRT
 * key; SM3, SM4, SM2 signatures of gmssl verified (and a changed one
 * failing) and its ciphertexts (C1 || C2 || C3) decrypted.
 *
 * Then what has no fixed answer: primality of known primes and composites,
 * prime and RSA key generation (n = p q of the size, e d = 1 modulo
 * lcm(p - 1, q - 1), the CRT key giving the same result as d), PSS and
 * OAEP and PKCS #1 v1.5 encryption through their own decoders, the state of
 * a digest read in the middle and set into another context.
 */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto/ss_ec2m.h"
#include "crypto/ss_ecp.h"
#include "crypto/ss_ed.h"
#include "crypto/ss_hash.h"
#include "crypto/ss_mpi.h"
#include "crypto/ss_rsa.h"
#include "crypto/ss_seed.h"
#include "crypto/ss_sm2.h"
#include "crypto/ss_sm4.h"

#define MAXB 2600

/* a deterministic source for the tests */
static uint32_t rng_state = 1;
static int rng(void *arg, uint8_t *buf, size_t len)
{
	size_t i;

	(void)arg;
	for (i = 0; i < len; i++) {
		rng_state = rng_state * 1103515245u + 12345u;
		buf[i] = (uint8_t)(rng_state >> 16);
	}
	return 0;
}

static size_t hex(uint8_t *out, const char *s)
{
	size_t n, i;

	if (!strcmp(s, "-"))
		return 0;
	n = strlen(s) / 2;
	assert(n <= MAXB);
	for (i = 0; i < n; i++) {
		unsigned int v;

		assert(sscanf(s + 2 * i, "%2x", &v) == 1);
		out[i] = (uint8_t)v;
	}
	return n;
}

static void mpi(struct ss_mpi *a, const char *s)
{
	uint8_t b[MAXB];
	size_t n = hex(b, s);

	assert(ss_mpi_from_bytes(a, b, n) == 0);
}

static void expect_mpi(const struct ss_mpi *a, const char *s)
{
	struct ss_mpi b;

	mpi(&b, s);
	assert(ss_mpi_cmp(a, &b) == 0);
}

static void expect(const uint8_t *got, size_t len, const char *s)
{
	uint8_t b[MAXB];

	assert(hex(b, s) == len);
	assert(memcmp(got, b, len) == 0);
}

/* sm2p256v1 (GM/T 0003.5) */
static void sm2_curve(struct ss_ecp_curve *c)
{
	uint8_t p[32], a[32], b[32], g[65], n[32];

	hex(p, "fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff");
	hex(a, "fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffc");
	hex(b, "28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93");
	hex(g, "0432c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7"
	       "bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0");
	hex(n, "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123");
	assert(ss_ecp_curve_init(c, p, 32, a, 32, b, 32, g, 65, n, 32) == 0);
}

static struct ss_mpi rsa_n, rsa_e, rsa_d;
static struct ss_rsa_crt rsa_key;
static size_t rsa_k, rsa_bits;

static void crt_from_pq(struct ss_rsa_crt *c, const struct ss_mpi *d)
{
	struct ss_mpi t;

	ss_mpi_sub_u32(&t, &c->p, 1);
	ss_mpi_mod(&c->dp, d, &t);
	ss_mpi_sub_u32(&t, &c->q, 1);
	ss_mpi_mod(&c->dq, d, &t);
	assert(ss_mpi_inv(&c->qinv, &c->q, &c->p) == 0);
}

/* the test's alg numbers are those of enum ss_hash_alg */
static void run(char **f, int nf, int *counts)
{
	static uint8_t a[MAXB], b[MAXB], c[MAXB], o[MAXB];
	struct ss_mpi x, y, m, r, q;
	size_t la, lb;
	const char *op = f[0];

	if (!strcmp(op, "mul")) {
		mpi(&x, f[1]);
		mpi(&y, f[2]);
		assert(ss_mpi_mul(&r, &x, &y) == 0);
		expect_mpi(&r, f[3]);
		counts[0]++;
	} else if (!strcmp(op, "div")) {
		mpi(&x, f[1]);
		mpi(&y, f[2]);
		assert(ss_mpi_div(&q, &r, &x, &y) == 0);
		expect_mpi(&q, f[3]);
		expect_mpi(&r, f[4]);
		counts[1]++;
	} else if (!strcmp(op, "exp")) {
		mpi(&x, f[1]);
		mpi(&y, f[2]);
		mpi(&m, f[3]);
		assert(ss_mpi_mod_exp(&r, &x, &y, &m) == 0);
		expect_mpi(&r, f[4]);
		counts[2]++;
	} else if (!strcmp(op, "inv")) {
		mpi(&x, f[1]);
		mpi(&m, f[2]);
		if (!strcmp(f[3], "none")) {
			assert(ss_mpi_inv(&r, &x, &m) < 0);
		} else {
			assert(ss_mpi_inv(&r, &x, &m) == 0);
			expect_mpi(&r, f[3]);
		}
		counts[3]++;
	} else if (!strcmp(op, "gcd")) {
		mpi(&x, f[1]);
		mpi(&y, f[2]);
		ss_mpi_gcd(&r, &x, &y);
		expect_mpi(&r, f[3]);
		counts[4]++;
	} else if (!strcmp(op, "hash")) {
		enum ss_hash_alg alg = (enum ss_hash_alg)atoi(f[1]);
		struct ss_hash h;

		la = hex(a, f[2]);
		ss_hash_init(&h, alg);
		ss_hash_update(&h, a, la / 3);
		ss_hash_update(&h, a + la / 3, la - la / 3);
		if (alg == SS_HASH_SHAKE256) {
			ss_hash_xof(&h, o, 57);
			ss_hash_xof(&h, o + 57, 143);
			expect(o, 200, f[3]);
		} else {
			ss_hash_final(&h, o);
			expect(o, ss_hash_len(alg), f[3]);
		}
		counts[5]++;
	} else if (!strcmp(op, "hmac")) {
		enum ss_hash_alg alg = (enum ss_hash_alg)atoi(f[1]);
		struct ss_hmac h;

		la = hex(a, f[2]);
		lb = hex(b, f[3]);
		ss_hmac_init(&h, alg, a, la);
		ss_hmac_update(&h, b, lb);
		ss_hmac_final(&h, o);
		expect(o, ss_hash_len(alg), f[4]);
		counts[6]++;
	} else if (!strcmp(op, "seed")) {
		struct ss_seed_ctx s;

		hex(a, f[1]);
		hex(b, f[2]);
		ss_seed_setkey(&s, a);
		ss_seed_encrypt(&s, b, o);
		expect(o, 16, f[3]);
		ss_seed_decrypt(&s, o, c);
		assert(memcmp(c, b, 16) == 0);
		counts[7]++;
	} else if (!strcmp(op, "ecp")) {
		uint8_t p[80], ca[80], cb[80], g[160], n[80], qb[160], d[80];
		size_t lp = hex(p, f[1]), lca = hex(ca, f[2]), lcb = hex(cb, f[3]), lg = hex(g, f[4]),
		       ln = hex(n, f[5]), lq = hex(qb, f[7]), ld = hex(d, f[8]);
		struct ss_ecp_curve cv;
		struct ss_ecp_point pr, pq, ps, pd;
		int l;

		assert(ss_ecp_curve_init(&cv, p, lp, ca, lca, cb, lcb, g, lg, n, ln) == 0);
		mpi(&x, f[6]);
		ss_ecp_mul(&cv, &pr, &x, NULL);
		l = ss_ecp_encode(&cv, &pr, false, o);
		expect(o, (size_t)l, f[9]);
		assert(ss_ecp_decode(&cv, &pq, qb, lq) == 0);
		ss_ecp_mul(&cv, &ps, &x, &pq);
		l = ss_ecp_encode(&cv, &ps, false, o);
		expect(o, (size_t)l, f[10]);
		ss_ecp_add(&cv, &ps, &pr, &pq);
		l = ss_ecp_encode(&cv, &ps, false, o);
		expect(o, (size_t)l, f[11]);
		assert(ss_ecp_decode(&cv, &pd, d, ld) == 0);
		l = ss_ecp_encode(&cv, &pd, false, o);
		expect(o, (size_t)l, f[12]);
		ss_ecp_add(&cv, &ps, &pq, &pq);
		l = ss_ecp_encode(&cv, &ps, true, o);
		expect(o, (size_t)l, f[13]);
		/* the result in place of the point */
		pd = pq;
		ss_ecp_mul(&cv, &pd, &x, &pd);
		l = ss_ecp_encode(&cv, &pd, false, o);
		expect(o, (size_t)l, f[10]);
		/* a point off the curve */
		qb[lq - 1] ^= 1;
		assert(ss_ecp_decode(&cv, &pq, qb, lq) < 0);
		counts[8]++;
	} else if (!strcmp(op, "ec2m")) {
		uint8_t ca[80], cb[80], g[160], n[80], qb[160], d[80];
		size_t lca = hex(ca, f[5]), lcb = hex(cb, f[6]), lg = hex(g, f[7]), ln = hex(n, f[8]),
		       lq = hex(qb, f[10]), ld = hex(d, f[11]);
		struct ss_ec2m_curve cv;
		struct ss_ec2m_point pr, pq, ps, pd;
		int l;

		assert(ss_ec2m_curve_init(&cv, (size_t)atoi(f[1]), (size_t)atoi(f[2]), (size_t)atoi(f[3]),
					  (size_t)atoi(f[4]), ca, lca, cb, lcb, g, lg, n, ln) == 0);
		mpi(&x, f[9]);
		ss_ec2m_mul(&cv, &pr, &x, NULL);
		l = ss_ec2m_encode(&cv, &pr, false, o);
		expect(o, (size_t)l, f[12]);
		assert(ss_ec2m_decode(&cv, &pq, qb, lq) == 0);
		ss_ec2m_mul(&cv, &ps, &x, &pq);
		l = ss_ec2m_encode(&cv, &ps, false, o);
		expect(o, (size_t)l, f[13]);
		/* the result in place of the point */
		pd = pq;
		ss_ec2m_mul(&cv, &pd, &x, &pd);
		l = ss_ec2m_encode(&cv, &pd, false, o);
		expect(o, (size_t)l, f[13]);
		ss_ec2m_add(&cv, &ps, &pr, &pq);
		l = ss_ec2m_encode(&cv, &ps, false, o);
		expect(o, (size_t)l, f[14]);
		assert(ss_ec2m_decode(&cv, &pd, d, ld) == 0);
		l = ss_ec2m_encode(&cv, &pd, false, o);
		expect(o, (size_t)l, f[15]);
		ss_ec2m_add(&cv, &ps, &pq, &pq);
		l = ss_ec2m_encode(&cv, &ps, true, o);
		expect(o, (size_t)l, f[16]);
		/* n G is the point at infinity */
		ss_ec2m_mul(&cv, &ps, &cv.n, NULL);
		assert(ps.inf);
		counts[9]++;
	} else if (!strcmp(op, "ed")) {
		enum ss_ed_curve cv = atoi(f[1]) ? SS_ED448 : SS_ED25519;
		size_t len = ss_ed_len(cv);

		hex(a, f[2]);
		lb = hex(b, f[3]);
		ss_ed_public(cv, o, a);
		expect(o, len, f[4]);
		ss_ed_sign(cv, c, a, b, lb);
		expect(c, 2 * len, f[5]);
		assert(ss_ed_verify(cv, o, c, b, lb));
		c[3] ^= 1;
		assert(!ss_ed_verify(cv, o, c, b, lb));
		counts[10]++;
	} else if (!strcmp(op, "x448")) {
		hex(a, f[1]);
		lb = hex(b, f[2]);
		assert(ss_x448(o, a, lb ? b : NULL));
		expect(o, SS_X448_LEN, f[3]);
		counts[11]++;
	} else if (!strcmp(op, "rsakey")) {
		mpi(&rsa_n, f[1]);
		mpi(&rsa_e, f[2]);
		mpi(&rsa_d, f[3]);
		mpi(&rsa_key.p, f[4]);
		mpi(&rsa_key.q, f[5]);
		crt_from_pq(&rsa_key, &rsa_d);
		rsa_bits = ss_mpi_bits(&rsa_n);
		rsa_k = (rsa_bits + 7) / 8;
		counts[12]++;
	} else if (!strcmp(op, "rsa_pkcs1")) {
		enum ss_hash_alg alg = (enum ss_hash_alg)atoi(f[1]);

		hex(a, f[2]);
		assert(ss_rsa_pkcs1_sig_encode(b, rsa_k, alg, a) == 0);
		assert(ss_rsa_crt(o, b, rsa_k, &rsa_key) == 0);
		expect(o, rsa_k, f[3]);
		assert(ss_rsa_exp(c, b, rsa_k, &rsa_d, &rsa_n) == 0);
		assert(memcmp(c, o, rsa_k) == 0);
		counts[13]++;
	} else if (!strcmp(op, "rsa_pss")) {
		enum ss_hash_alg alg = (enum ss_hash_alg)atoi(f[1]);
		size_t hl = ss_hash_len(alg), el = (rsa_bits - 1 + 7) / 8;

		hex(a, f[2]);
		hex(b, f[3]);
		assert(ss_rsa_exp(o, b, rsa_k, &rsa_e, &rsa_n) == 0);
		assert(ss_rsa_pss_verify(o + rsa_k - el, rsa_bits, alg, a, hl));
		a[0] ^= 1;
		assert(!ss_rsa_pss_verify(o + rsa_k - el, rsa_bits, alg, a, hl));
		a[0] ^= 1;
		/* our own signature through the verifier */
		memset(c, 0, rsa_k);
		assert(ss_rsa_pss_encode(c + rsa_k - el, rsa_bits, alg, a, hl, rng, NULL) == 0);
		assert(ss_rsa_crt(o, c, rsa_k, &rsa_key) == 0);
		assert(ss_rsa_exp(c, o, rsa_k, &rsa_e, &rsa_n) == 0);
		assert(ss_rsa_pss_verify(c + rsa_k - el, rsa_bits, alg, a, hl));
		counts[14]++;
	} else if (!strcmp(op, "rsa_oaep")) {
		enum ss_hash_alg alg = (enum ss_hash_alg)atoi(f[1]);
		int l;

		hex(a, f[2]);
		lb = hex(b, f[3]);
		assert(ss_rsa_crt(o, a, rsa_k, &rsa_key) == 0);
		l = ss_rsa_oaep_decode(c, MAXB, o, rsa_k, alg);
		assert(l == (int)lb && memcmp(c, b, lb) == 0);
		o[rsa_k - 1] ^= 1;
		assert(ss_rsa_oaep_decode(c, MAXB, o, rsa_k, alg) < 0);
		/* our own encoding through the decoder */
		assert(ss_rsa_oaep_encode(o, rsa_k, alg, b, lb, rng, NULL) == 0);
		assert(ss_rsa_exp(c, o, rsa_k, &rsa_e, &rsa_n) == 0);
		assert(ss_rsa_crt(o, c, rsa_k, &rsa_key) == 0);
		l = ss_rsa_oaep_decode(c, MAXB, o, rsa_k, alg);
		assert(l == (int)lb && memcmp(c, b, lb) == 0);
		counts[15]++;
	} else if (!strcmp(op, "rsa_p1")) {
		int l;

		hex(a, f[1]);
		lb = hex(b, f[2]);
		assert(ss_rsa_crt(o, a, rsa_k, &rsa_key) == 0);
		l = ss_rsa_pkcs1_enc_decode(c, MAXB, o, rsa_k);
		assert(l == (int)lb && memcmp(c, b, lb) == 0);
		assert(ss_rsa_pkcs1_enc_encode(o, rsa_k, b, lb, rng, NULL) == 0);
		assert(o[0] == 0 && o[1] == 2 && memchr(o + 2, 0, rsa_k - lb - 3) == NULL);
		l = ss_rsa_pkcs1_enc_decode(c, MAXB, o, rsa_k);
		assert(l == (int)lb && memcmp(c, b, lb) == 0);
		counts[16]++;
	} else if (!strcmp(op, "sm3")) {
		size_t l = !strcmp(f[1], "-") ? 0 : hex(b, f[1]);

		ss_hash(SS_HASH_SM3, o, b, l);
		expect(o, 32, f[2]);
		counts[17]++;
	} else if (!strcmp(op, "sm4")) {
		struct ss_sm4_ctx s;

		hex(a, f[1]);
		hex(b, f[2]);
		ss_sm4_setkey(&s, a);
		ss_sm4_encrypt(&s, b, o);
		expect(o, 16, f[3]);
		ss_sm4_decrypt(&s, o, c);
		assert(memcmp(c, b, 16) == 0);
		counts[18]++;
	} else if (!strcmp(op, "sm2sig") || !strcmp(op, "sm2enc")) {
		struct ss_ecp_curve cv;
		struct ss_ecp_point pub;
		struct ss_mpi d, r, s;
		uint8_t z[32], e[32], pb[80];
		size_t lm;
		struct ss_hash h;
		int l;

		sm2_curve(&cv);
		mpi(&d, f[1]);
		ss_ecp_mul(&cv, &pub, &d, NULL);
		if (!strcmp(op, "sm2sig")) {
			assert(ss_ecp_decode(&cv, &pub, pb, hex(pb, f[2])) == 0);
			lm = hex(b, f[3]);
			/* e = SM3(Z || M), Z of the default identity */
			assert(ss_sm2_z(&cv, ss_sm2_default_id, sizeof(ss_sm2_default_id), &pub, z) == 0);
			ss_hash_init(&h, SS_HASH_SM3);
			ss_hash_update(&h, z, 32);
			ss_hash_update(&h, b, lm);
			ss_hash_final(&h, e);
			mpi(&r, f[4]);
			mpi(&s, f[5]);
			assert(ss_sm2_verify(&cv, &pub, e, 32, &r, &s));
			e[5] ^= 1;
			assert(!ss_sm2_verify(&cv, &pub, e, 32, &r, &s));
			e[5] ^= 1;
			/* an own signature */
			assert(ss_sm2_sign(&cv, &d, e, 32, &r, &s, rng, NULL) == 0);
			assert(ss_sm2_verify(&cv, &pub, e, 32, &r, &s));
			counts[19]++;
		} else {
			size_t lc = hex(a, f[2]);

			lm = hex(b, f[3]);
			l = ss_sm2_decrypt(&cv, &d, a, lc, c);
			assert(l == (int)lm && memcmp(c, b, lm) == 0);
			a[lc - 1] ^= 1;
			assert(ss_sm2_decrypt(&cv, &d, a, lc, c) < 0);
			/* an own ciphertext */
			l = ss_sm2_encrypt(&cv, &pub, b, lm, a, rng, NULL);
			assert(l == (int)(lm + 97));
			assert(ss_sm2_decrypt(&cv, &d, a, (size_t)l, c) == (int)lm && memcmp(c, b, lm) == 0);
			counts[20]++;
		}
	} else {
		fprintf(stderr, "unknown vector %s (%d fields)\n", op, nf);
		assert(0);
	}
}

static void test_vectors(void)
{
	static const char *names[] = { "mul",	  "div",      "exp",	"inv", "gcd",  "hash",	 "hmac",
				       "seed",	  "ecp",      "ec2m",	"ed",  "x448", "rsakey", "rsa_pkcs1",
				       "rsa_pss", "rsa_oaep", "rsa_p1", "sm3", "sm4",  "sm2sig", "sm2enc" };
	static char line[MAXB * 8];
	int counts[21] = { 0 };
	FILE *fp = fopen(PKCRYPTO_TEST_DIR "/vectors.txt", "r");
	size_t i;

	assert(fp);
	while (fgets(line, sizeof(line), fp)) {
		char *f[20], *save = NULL, *tok;
		int nf = 0;

		for (tok = strtok_r(line, " \n", &save); tok && nf < 20; tok = strtok_r(NULL, " \n", &save))
			f[nf++] = tok;
		if (nf)
			run(f, nf, counts);
	}
	fclose(fp);
	for (i = 0; i < 21; i++)
		printf("%s: %d\n", names[i], counts[i]);
}

static void test_primes(void)
{
	static const char *primes[] = {
		/* 2^255 - 19, the prime of P-256 */
		"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
		"ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
		/* 2^521 - 1 */
		"01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
		"ffffffffffffffffffffffffffffff",
	};
	static const char *composites[] = {
		/* 561 = 3 11 17 (Carmichael), 2047 = 23 89 (a strong pseudoprime to
		 * base 2), 3215031751 (one to the bases 2, 3, 5 and 7), 2^256 - 157 */
		"0231",
		"07ff",
		"bfa0dd47",
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff63",
	};
	struct ss_mpi p, e, t;
	size_t i;

	for (i = 0; i < sizeof(primes) / sizeof(primes[0]); i++) {
		mpi(&p, primes[i]);
		assert(ss_mpi_is_prime(&p, 20, rng, NULL));
	}
	for (i = 0; i < sizeof(composites) / sizeof(composites[0]); i++) {
		mpi(&p, composites[i]);
		assert(!ss_mpi_is_prime(&p, 20, rng, NULL));
	}
	ss_mpi_set_u32(&e, 65537);
	assert(ss_mpi_gen_prime(&p, 256, &e, rng, NULL) == 0);
	assert(ss_mpi_bits(&p) == 256 && ss_mpi_bit(&p, 254));
	ss_mpi_sub_u32(&t, &p, 1);
	assert(ss_mpi_mod_u32(&t, 65537) != 0);
	assert(ss_mpi_gen_prime(&p, 8, &e, rng, NULL) < 0);
	printf("primes: ok\n");
}

static void test_rsa_generate(void)
{
	static const size_t sizes[] = { 512, 1024, 2048 };
	struct ss_mpi n, d, e, t, l, p1, q1, g;
	struct ss_rsa_crt crt;
	uint8_t msg[256], s1[256], s2[256];
	size_t i, k;

	ss_mpi_set_u32(&e, 65537);
	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		k = sizes[i] / 8;
		assert(ss_rsa_generate(sizes[i], &e, &n, &d, &crt, rng, NULL) == 0);
		assert(ss_mpi_bits(&n) == sizes[i]);
		assert(ss_mpi_mul(&t, &crt.p, &crt.q) == 0 && ss_mpi_cmp(&t, &n) == 0);
		ss_mpi_sub_u32(&p1, &crt.p, 1);
		ss_mpi_sub_u32(&q1, &crt.q, 1);
		ss_mpi_gcd(&g, &p1, &q1);
		ss_mpi_mul(&l, &p1, &q1);
		ss_mpi_div(&l, NULL, &l, &g);
		ss_mpi_mul(&t, &e, &d);
		ss_mpi_mod(&t, &t, &l);
		assert(ss_mpi_cmp_u32(&t, 1) == 0);
		rng(NULL, msg, k);
		msg[0] = 0;
		assert(ss_rsa_exp(s1, msg, k, &d, &n) == 0);
		assert(ss_rsa_crt(s2, msg, k, &crt) == 0);
		assert(memcmp(s1, s2, k) == 0);
		assert(ss_rsa_exp(s2, s1, k, &e, &n) == 0);
		assert(memcmp(s2, msg, k) == 0);
	}
	/* an even exponent */
	ss_mpi_set_u32(&e, 4);
	assert(ss_rsa_generate(512, &e, &n, &d, &crt, rng, NULL) < 0);
	printf("rsa generate: ok\n");
}

static void test_hash_state(void)
{
	static const enum ss_hash_alg algs[] = { SS_HASH_MD5,	 SS_HASH_SHA1,	 SS_HASH_RIPEMD160, SS_HASH_SHA224,
						 SS_HASH_SHA256, SS_HASH_SHA384, SS_HASH_SHA512 };
	uint8_t msg[300], st[64], d1[64], d2[64];
	size_t i, sl;
	uint64_t total;

	rng(NULL, msg, sizeof(msg));
	for (i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
		size_t bl = ss_hash_block(algs[i]);
		struct ss_hash h1, h2;

		ss_hash(algs[i], d1, msg, sizeof(msg));
		ss_hash_init(&h1, algs[i]);
		ss_hash_update(&h1, msg, 2 * bl);
		assert(ss_hash_get_state(&h1, st, &sl, &total) == 0 && total == 2 * bl);
		assert(ss_hash_set_state(&h2, algs[i], st, sl, total) == 0);
		ss_hash_update(&h2, msg + 2 * bl, sizeof(msg) - 2 * bl);
		ss_hash_final(&h2, d2);
		assert(memcmp(d1, d2, ss_hash_len(algs[i])) == 0);
		/* not on a block boundary */
		ss_hash_update(&h1, msg, 1);
		assert(ss_hash_get_state(&h1, st, &sl, &total) < 0);
		assert(ss_hash_set_state(&h2, algs[i], st, sl, 1) < 0);
	}
	assert(!ss_hash_has_state(SS_HASH_SHA3_256));
	printf("hash state: ok\n");
}

int main(void)
{
	test_vectors();
	test_primes();
	test_rsa_generate();
	test_hash_state();
	return 0;
}
