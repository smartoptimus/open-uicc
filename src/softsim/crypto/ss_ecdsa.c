/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * ECDSA over a prime curve (see ss_ecdsa.h): ANSI X9.62 7.3 and 7.4, SEC 1
 * 4.1.3 and 4.1.4. The digest becomes an integer of its leftmost bits, as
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
