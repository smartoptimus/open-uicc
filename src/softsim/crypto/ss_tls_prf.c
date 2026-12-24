/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The pseudo-random function of TLS 1.0 (RFC 2246 5).
 */

#include <stdbool.h>
#include <string.h>
#include "ss_aes.h"
#include "ss_md5.h"
#include "ss_sha1.h"
#include "ss_tls_prf.h"

/* The largest seed: a label and two randoms of 32 bytes, or a label and a
 * verify digest of 36 bytes */
#define SEED_MAX 128

/* P_hash(secret, seed) = HMAC(secret, A(1) + seed) + HMAC(secret, A(2) +
 * seed) + ..., A(0) = seed, A(i) = HMAC(secret, A(i-1)); XORed into out */
static void p_hash(bool sha1, uint8_t *out, size_t out_len, const uint8_t *secret, size_t secret_len,
		   const uint8_t *seed, size_t seed_len)
{
	const size_t hl = sha1 ? SS_SHA1_LEN : SS_MD5_LEN;
	uint8_t a[SS_SHA1_LEN], buf[SS_SHA1_LEN + SEED_MAX], h[SS_SHA1_LEN];
	size_t done = 0, i, n;

	if (sha1)
		ss_hmac_sha1(a, secret, secret_len, seed, seed_len);
	else
		ss_hmac_md5(a, secret, secret_len, seed, seed_len);
	while (done < out_len) {
		memcpy(buf, a, hl);
		memcpy(buf + hl, seed, seed_len);
		if (sha1)
			ss_hmac_sha1(h, secret, secret_len, buf, hl + seed_len);
		else
			ss_hmac_md5(h, secret, secret_len, buf, hl + seed_len);
		n = out_len - done < hl ? out_len - done : hl;
		for (i = 0; i < n; i++)
			out[done + i] ^= h[i];
		done += n;
		if (sha1)
			ss_hmac_sha1(a, secret, secret_len, a, hl);
		else
			ss_hmac_md5(a, secret, secret_len, a, hl);
	}
	ss_ct_memzero(a, sizeof(a));
	ss_ct_memzero(buf, sizeof(buf));
	ss_ct_memzero(h, sizeof(h));
}

void ss_tls10_prf(uint8_t *out, size_t out_len, const uint8_t *secret, size_t secret_len, const char *label,
		  const uint8_t *seed1, size_t seed1_len, const uint8_t *seed2, size_t seed2_len)
{
	const size_t ll = strlen(label), half = (secret_len + 1) / 2;
	uint8_t seed[SEED_MAX];

	memset(out, 0, out_len);
	if (ll + seed1_len + seed2_len > sizeof(seed))
		return;
	memcpy(seed, label, ll);
	if (seed1_len)
		memcpy(seed + ll, seed1, seed1_len);
	if (seed2_len)
		memcpy(seed + ll + seed1_len, seed2, seed2_len);
	/* S1 the first half, S2 the last half; they share a byte for an odd
	 * length */
	p_hash(false, out, out_len, secret, half, seed, ll + seed1_len + seed2_len);
	p_hash(true, out, out_len, secret + secret_len - half, half, seed, ll + seed1_len + seed2_len);
	ss_ct_memzero(seed, sizeof(seed));
}
