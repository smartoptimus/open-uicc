/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * ECDSA over a prime curve (see ss_ecdsa.h): ANSI X9.62 7.3 and 7.4, SEC 1
 * 4.1.3 and 4.1.4; key pairs and the key agreement ECKA of BSI TR-03111
 * 4.3.1 on the same curves. The digest becomes an integer of its leftmost bits, as
 * many as the order has (SEC 1 4.1.3 step 5).
 */

#include <string.h>
#include "ss_ecdsa.h"
#include "ss_ecp.h"
#include "ss_aes.h"

static int curve_init(struct ss_ecp_curve *ec, const struct ss_curve *c)
{
	if (!c || c->f2m)
		return -1;
	return ss_ecp_curve_init(ec, c->p, c->p_len, c->a, c->p_len, c->b, c->p_len, c->g, c->g_len, c->n, c->n_len);
}

size_t ss_ecdsa_order_len(const struct ss_curve *c)
{
	return c && !c->f2m ? c->n_len : 0;
}

/* e: the leftmost bits of the digest, as many as n has */
static void digest_int(struct ss_mpi *e, const uint8_t *h, size_t h_len, const struct ss_mpi *n)
{
	size_t bits = ss_mpi_bits(n);

	ss_mpi_from_bytes(e, h, h_len);
	if (8 * h_len > bits)
		ss_mpi_shr(e, e, 8 * h_len - bits);
}

bool ss_ecdsa_curve_valid(const struct ss_curve *c, size_t min_bits, ss_mpi_rng rng, void *arg)
{
	static struct ss_ecp_curve ec;
	static struct ss_ecp_point pt;
	static struct ss_mpi p, a, b, t, u, h;
	bool ok = false;

	if (!c || c->f2m || curve_init(&ec, c) < 0 || ss_mpi_from_bytes(&p, c->p, c->p_len) < 0 ||
	    ss_mpi_from_bytes(&a, c->a, c->p_len) < 0 || ss_mpi_from_bytes(&b, c->b, c->p_len) < 0)
		return false;
	if (ss_mpi_bits(&ec.n) < min_bits || !ss_mpi_is_odd(&p) || !ss_mpi_is_prime(&p, 40, rng, arg) ||
	    !ss_mpi_is_prime(&ec.n, 40, rng, arg))
		goto out;
	/* 4a^3 + 27b^2 mod p */
	ss_mpi_mod_mul(&t, &a, &a, &p);
	ss_mpi_mod_mul(&t, &t, &a, &p);
	ss_mpi_set_u32(&u, 4);
	ss_mpi_mod_mul(&t, &t, &u, &p);
	ss_mpi_mod_mul(&u, &b, &b, &p);
	ss_mpi_set_u32(&h, 27);
	ss_mpi_mod_mul(&u, &u, &h, &p);
	ss_mpi_mod_add(&t, &t, &u, &p);
	if (ss_mpi_is_zero(&t))
		goto out;
	/* nG = O */
	ss_ecp_mul(&ec, &pt, &ec.n, NULL);
	if (!pt.inf)
		goto out;
	/* (hn - (p + 1))^2 <= 4p */
	ss_mpi_set_u32(&h, c->h ? c->h : 1);
	if (ss_mpi_mul(&t, &h, &ec.n) < 0)
		goto out;
	ss_mpi_add_u32(&u, &p, 1);
	if (ss_mpi_cmp(&t, &u) >= 0)
		ss_mpi_sub(&t, &t, &u);
	else
		ss_mpi_sub(&t, &u, &t);
	if (ss_mpi_mul(&t, &t, &t) < 0)
		goto out;
	ss_mpi_shl(&u, &p, 2);
	ok = ss_mpi_cmp(&t, &u) <= 0;
out:
	return ok;
}

bool ss_ecdsa_public_valid(const struct ss_curve *c, const uint8_t *q, size_t q_len)
{
	static struct ss_ecp_curve ec;
	static struct ss_ecp_point p;

	return ss_ecdsa_order_len(c) && curve_init(&ec, c) == 0 && ss_ecp_decode(&ec, &p, q, q_len) == 0 && !p.inf;
}

bool ss_ecdsa_private_valid(const struct ss_curve *c, const uint8_t *d, size_t d_len)
{
	static struct ss_ecp_curve ec;
	static struct ss_mpi k;
	bool ok;

	if (!ss_ecdsa_order_len(c) || curve_init(&ec, c) < 0 || ss_mpi_from_bytes(&k, d, d_len) < 0)
		return false;
	ok = !ss_mpi_is_zero(&k) && ss_mpi_cmp(&k, &ec.n) < 0;
	ss_ct_memzero(&k, sizeof(k));
	return ok;
}

bool ss_ecdsa_verify(const struct ss_curve *c, const uint8_t *q, size_t q_len, const uint8_t *h, size_t h_len,
		     const uint8_t *sig, size_t sig_len)
{
	static struct ss_ecp_curve ec;
	static struct ss_ecp_point pq, p1, p2;
	static struct ss_mpi e, r, s, w, u1, u2, x;
	size_t nl = ss_ecdsa_order_len(c);

	if (!nl || sig_len != 2 * nl || curve_init(&ec, c) < 0 || ss_ecp_decode(&ec, &pq, q, q_len) < 0)
		return false;
	ss_mpi_from_bytes(&r, sig, nl);
	ss_mpi_from_bytes(&s, sig + nl, nl);
	if (ss_mpi_is_zero(&r) || ss_mpi_is_zero(&s) || ss_mpi_cmp(&r, &ec.n) >= 0 || ss_mpi_cmp(&s, &ec.n) >= 0)
		return false;
	digest_int(&e, h, h_len, &ec.n);
	ss_mpi_mod(&e, &e, &ec.n);
	if (ss_mpi_inv(&w, &s, &ec.n) < 0)
		return false;
	ss_mpi_mod_mul(&u1, &e, &w, &ec.n);
	ss_mpi_mod_mul(&u2, &r, &w, &ec.n);
	/* R = u1 G + u2 Q; v = x_R mod n */
	ss_ecp_mul(&ec, &p1, &u1, NULL);
	ss_ecp_mul(&ec, &p2, &u2, &pq);
	ss_ecp_add(&ec, &p1, &p1, &p2);
	if (p1.inf)
		return false;
	ss_mpi_mod(&x, &p1.x, &ec.n);
	return ss_mpi_cmp(&x, &r) == 0;
}

int ss_ecdsa_sign(const struct ss_curve *c, const uint8_t *d, size_t d_len, const uint8_t *h, size_t h_len,
		  uint8_t *sig, ss_mpi_rng rng, void *arg)
{
	static struct ss_ecp_curve ec;
	static struct ss_ecp_point pk;
	static struct ss_mpi e, k, r, s, w, dd;
	size_t nl = ss_ecdsa_order_len(c);
	int tries, rc = -1;

	if (!nl || curve_init(&ec, c) < 0)
		return -1;
	ss_mpi_from_bytes(&dd, d, d_len);
	if (ss_mpi_is_zero(&dd) || ss_mpi_cmp(&dd, &ec.n) >= 0)
		goto out;
	digest_int(&e, h, h_len, &ec.n);
	ss_mpi_mod(&e, &e, &ec.n);
	for (tries = 0; tries < 100; tries++) {
		if (ss_mpi_random_below(&k, &ec.n, rng, arg) < 0)
			goto out;
		if (ss_mpi_is_zero(&k))
			continue;
		ss_ecp_mul(&ec, &pk, &k, NULL);
		ss_mpi_mod(&r, &pk.x, &ec.n);
		if (ss_mpi_is_zero(&r))
			continue;
		/* s = k^-1 (e + r d) mod n */
		ss_mpi_mod_mul(&s, &r, &dd, &ec.n);
		ss_mpi_mod_add(&s, &s, &e, &ec.n);
		if (ss_mpi_inv(&w, &k, &ec.n) < 0)
			continue;
		ss_mpi_mod_mul(&s, &s, &w, &ec.n);
		if (ss_mpi_is_zero(&s))
			continue;
		ss_mpi_to_bytes(&r, sig, nl);
		ss_mpi_to_bytes(&s, sig + nl, nl);
		rc = (int)(2 * nl);
		break;
	}
out:
	ss_ct_memzero(&dd, sizeof(dd));
	ss_ct_memzero(&k, sizeof(k));
	ss_ct_memzero(&pk, sizeof(pk));
	return rc;
}

int ss_ec_public(const struct ss_curve *c, const uint8_t *d, size_t d_len, uint8_t *q)
{
	static struct ss_ecp_curve ec;
	static struct ss_ecp_point pt;
	static struct ss_mpi k;
	int rc = -1;

	if (!ss_ecdsa_private_valid(c, d, d_len) || curve_init(&ec, c) < 0 || ss_mpi_from_bytes(&k, d, d_len) < 0)
		goto out;
	ss_ecp_mul(&ec, &pt, &k, NULL);
	if (!pt.inf)
		rc = ss_ecp_encode(&ec, &pt, false, q);
out:
	ss_ct_memzero(&k, sizeof(k));
	return rc;
}

int ss_ec_keygen(const struct ss_curve *c, uint8_t *d, uint8_t *q, ss_mpi_rng rng, void *arg)
{
	static struct ss_ecp_curve ec;
	static struct ss_mpi k;
	int rc = -1;

	if (!ss_ecdsa_order_len(c) || curve_init(&ec, c) < 0 || ss_mpi_random_below(&k, &ec.n, rng, arg) < 0 ||
	    ss_mpi_to_bytes(&k, d, c->n_len) < 0)
		goto out;
	rc = ss_ec_public(c, d, c->n_len, q);
out:
	ss_ct_memzero(&k, sizeof(k));
	return rc;
}

int ss_ecka(const struct ss_curve *c, const uint8_t *d, size_t d_len, const uint8_t *q, size_t q_len, uint8_t *z)
{
	static struct ss_ecp_curve ec;
	static struct ss_ecp_point pq, hq, s;
	static struct ss_mpi k, h, l;
	int rc = -1;

	if (!ss_ecdsa_private_valid(c, d, d_len) || curve_init(&ec, c) < 0 || ss_ecp_decode(&ec, &pq, q, q_len) < 0 ||
	    pq.inf || ss_mpi_from_bytes(&k, d, d_len) < 0)
		goto out;
	/* l = h^-1 mod n, Q = [h]P, S = [d l mod n]Q */
	ss_mpi_set_u32(&h, c->h ? c->h : 1);
	if (ss_mpi_inv(&l, &h, &ec.n) < 0 || ss_mpi_mod_mul(&k, &k, &l, &ec.n) < 0)
		goto out;
	ss_ecp_mul(&ec, &hq, &h, &pq);
	ss_ecp_mul(&ec, &s, &k, &hq);
	if (s.inf || hq.inf)
		goto out;
	if (ss_mpi_to_bytes(&s.x, z, ec.len) == 0)
		rc = (int)ec.len;
out:
	ss_ct_memzero(&k, sizeof(k));
	ss_ct_memzero(&s, sizeof(s));
	return rc;
}
