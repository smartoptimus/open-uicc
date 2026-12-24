/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SM2 (GM/T 0003-2012): see ss_sm2.h. The steps follow the numbering of
 * the parts of the standard.
 */

#include <string.h>
#include "ss_hash.h"
#include "ss_sm2.h"
#include "ss_aes.h"

const uint8_t ss_sm2_default_id[16] = { '1', '2', '3', '4', '5', '6', '7', '8', '1', '2', '3', '4', '5', '6', '7', '8' };

static void put_mpi(struct ss_hash *h, const struct ss_mpi *v, size_t len)
{
	uint8_t b[SS_ECP_MAX_BYTES];

	ss_mpi_to_bytes(v, b, len);
	ss_hash_update(h, b, len);
}

int ss_sm2_z(const struct ss_ecp_curve *c, const uint8_t *id, size_t id_len, const struct ss_ecp_point *pub,
	     uint8_t z[SS_SM2_HASH])
{
	struct ss_hash h;
	struct ss_mpi a, b;
	uint8_t entl[2];

	if (id_len > 8191)
		return -1;
	entl[0] = (uint8_t)(id_len * 8 >> 8);
	entl[1] = (uint8_t)(id_len * 8);
	ss_mpi_mont_from(&c->p, &a, &c->a);
	ss_mpi_mont_from(&c->p, &b, &c->b);
	ss_hash_init(&h, SS_HASH_SM3);
	ss_hash_update(&h, entl, 2);
	ss_hash_update(&h, id, id_len);
	put_mpi(&h, &a, c->len);
	put_mpi(&h, &b, c->len);
	put_mpi(&h, &c->gx, c->len);
	put_mpi(&h, &c->gy, c->len);
	put_mpi(&h, &pub->x, c->len);
	put_mpi(&h, &pub->y, c->len);
	ss_hash_final(&h, z);
	return 0;
}

void ss_sm2_kdf(const uint8_t *z, size_t z_len, uint8_t *out, size_t len)
{
	uint8_t d[SS_SM2_HASH], ct[4];
	uint32_t i = 1;
	struct ss_hash h;

	while (len > 0) {
		size_t n = len < SS_SM2_HASH ? len : SS_SM2_HASH;

		ct[0] = (uint8_t)(i >> 24);
		ct[1] = (uint8_t)(i >> 16);
		ct[2] = (uint8_t)(i >> 8);
		ct[3] = (uint8_t)i;
		ss_hash_init(&h, SS_HASH_SM3);
		ss_hash_update(&h, z, z_len);
		ss_hash_update(&h, ct, 4);
		ss_hash_final(&h, d);
		memcpy(out, d, n);
		out += n;
		len -= n;
		i++;
	}
	ss_ct_memzero(d, sizeof(d));
}

/* the hash as an integer (its bits as they are, part 2 6.1 A5) */
static void hash_int(struct ss_mpi *e, const uint8_t *h, size_t len, const struct ss_mpi *n)
{
	ss_mpi_from_bytes(e, h, len);
	ss_mpi_mod(e, e, n);
}

int ss_sm2_sign(const struct ss_ecp_curve *c, const struct ss_mpi *d, const uint8_t *e, size_t e_len, struct ss_mpi *r,
		struct ss_mpi *s, ss_mpi_rng rng, void *arg)
{
	struct ss_mpi ee, k, t, inv, n1;
	struct ss_ecp_point p;
	int tries;

	/* d in [1, n - 2]: 1 + d invertible */
	ss_mpi_sub_u32(&n1, &c->n, 1);
	if (ss_mpi_is_zero(d) || ss_mpi_cmp(d, &n1) >= 0)
		return -1;
	hash_int(&ee, e, e_len, &c->n);
	ss_mpi_add_u32(&t, d, 1);
	if (ss_mpi_inv(&inv, &t, &c->n) < 0)
		return -1;
	for (tries = 0; tries < 100; tries++) {
		/* A3, A4: k in [1, n - 1], (x1, y1) = k G */
		if (ss_mpi_random_below(&k, &c->n, rng, arg) < 0)
			return -1;
		if (ss_mpi_is_zero(&k))
			continue;
		ss_ecp_mul(c, &p, &k, NULL);
		/* A5: r = (e + x1) mod n, again for r = 0 or r + k = n */
		ss_mpi_mod(&t, &p.x, &c->n);
		ss_mpi_mod_add(r, &ee, &t, &c->n);
		if (ss_mpi_is_zero(r))
			continue;
		ss_mpi_mod_add(&t, r, &k, &c->n);
		if (ss_mpi_is_zero(&t))
			continue;
		/* A6: s = (1 + d)^-1 (k - r d) mod n */
		ss_mpi_mod_mul(&t, r, d, &c->n);
		ss_mpi_mod_sub(&t, &k, &t, &c->n);
		ss_mpi_mod_mul(s, &inv, &t, &c->n);
		if (!ss_mpi_is_zero(s))
			break;
	}
	ss_ct_memzero(&k, sizeof(k));
	ss_ct_memzero(&inv, sizeof(inv));
	return tries < 100 ? 0 : -1;
}

bool ss_sm2_verify(const struct ss_ecp_curve *c, const struct ss_ecp_point *pub, const uint8_t *e, size_t e_len,
		   const struct ss_mpi *r, const struct ss_mpi *s)
{
	struct ss_mpi ee, t, v;
	struct ss_ecp_point p1, p2;

	/* B1, B2: r and s in [1, n - 1] */
	if (ss_mpi_is_zero(r) || ss_mpi_is_zero(s) || ss_mpi_cmp(r, &c->n) >= 0 || ss_mpi_cmp(s, &c->n) >= 0)
		return false;
	hash_int(&ee, e, e_len, &c->n);
	/* B5: t = (r + s) mod n, not 0 */
	ss_mpi_mod_add(&t, r, s, &c->n);
	if (ss_mpi_is_zero(&t))
		return false;
	/* B6: (x1, y1) = s G + t P */
	ss_ecp_mul(c, &p1, s, NULL);
	ss_ecp_mul(c, &p2, &t, pub);
	ss_ecp_add(c, &p1, &p1, &p2);
	if (p1.inf)
		return false;
	/* B7: R = (e + x1) mod n */
	ss_mpi_mod(&v, &p1.x, &c->n);
	ss_mpi_mod_add(&v, &ee, &v, &c->n);
	return ss_mpi_cmp(&v, r) == 0;
}

static bool all_zero(const uint8_t *b, size_t len)
{
	uint8_t acc = 0;
	size_t i;

	for (i = 0; i < len; i++)
		acc |= b[i];
	return acc == 0;
}

int ss_sm2_encrypt(const struct ss_ecp_curve *c, const struct ss_ecp_point *pub, const uint8_t *m, size_t m_len,
		   uint8_t *out, ss_mpi_rng rng, void *arg)
{
	uint8_t xy[2 * SS_ECP_MAX_BYTES];
	struct ss_ecp_point p;
	struct ss_mpi k;
	struct ss_hash h;
	size_t len = c->len, i;
	int tries;

	if (pub->inf || !ss_ecp_on_curve(c, pub))
		return -1;
	for (tries = 0; tries < 100; tries++) {
		/* A1, A2: C1 = k G */
		if (ss_mpi_random_below(&k, &c->n, rng, arg) < 0)
			return -1;
		if (ss_mpi_is_zero(&k))
			continue;
		ss_ecp_mul(c, &p, &k, NULL);
		if (ss_ecp_encode(c, &p, false, out) < 0)
			continue;
		/* A4, A5: (x2, y2) = k P, t = KDF(x2 || y2, klen) */
		ss_ecp_mul(c, &p, &k, pub);
		if (p.inf)
			continue;
		ss_mpi_to_bytes(&p.x, xy, len);
		ss_mpi_to_bytes(&p.y, xy + len, len);
		ss_sm2_kdf(xy, 2 * len, out + 1 + 2 * len, m_len);
		if (m_len && all_zero(out + 1 + 2 * len, m_len))
			continue;
		break;
	}
	ss_ct_memzero(&k, sizeof(k));
	if (tries == 100)
		return -1;
	/* A6: C2 = M ^ t; A7: C3 = SM3(x2 || M || y2) */
	for (i = 0; i < m_len; i++)
		out[1 + 2 * len + i] ^= m[i];
	ss_hash_init(&h, SS_HASH_SM3);
	ss_hash_update(&h, xy, len);
	ss_hash_update(&h, m, m_len);
	ss_hash_update(&h, xy + len, len);
	ss_hash_final(&h, out + 1 + 2 * len + m_len);
	ss_ct_memzero(xy, sizeof(xy));
	return (int)(1 + 2 * len + m_len + SS_SM2_HASH);
}

int ss_sm2_decrypt(const struct ss_ecp_curve *c, const struct ss_mpi *d, const uint8_t *in, size_t in_len, uint8_t *out)
{
	uint8_t xy[2 * SS_ECP_MAX_BYTES], u[SS_SM2_HASH];
	struct ss_ecp_point p;
	struct ss_hash h;
	size_t len = c->len, m_len, i;

	if (in_len < 1 + 2 * len + SS_SM2_HASH || in[0] != 0x04)
		return -1;
	m_len = in_len - 1 - 2 * len - SS_SM2_HASH;
	/* B1: C1 on the curve; B3: (x2, y2) = d C1 */
	if (ss_ecp_decode(c, &p, in, 1 + 2 * len) < 0)
		return -1;
	ss_ecp_mul(c, &p, d, &p);
	if (p.inf)
		return -1;
	ss_mpi_to_bytes(&p.x, xy, len);
	ss_mpi_to_bytes(&p.y, xy + len, len);
	/* B4: t = KDF(x2 || y2, klen), not all zero; B5: M' = C2 ^ t */
	ss_sm2_kdf(xy, 2 * len, out, m_len);
	if (m_len && all_zero(out, m_len)) {
		ss_ct_memzero(xy, sizeof(xy));
		return -1;
	}
	for (i = 0; i < m_len; i++)
		out[i] ^= in[1 + 2 * len + i];
	/* B6: u = SM3(x2 || M' || y2) = C3 */
	ss_hash_init(&h, SS_HASH_SM3);
	ss_hash_update(&h, xy, len);
	ss_hash_update(&h, out, m_len);
	ss_hash_update(&h, xy + len, len);
	ss_hash_final(&h, u);
	ss_ct_memzero(xy, sizeof(xy));
	if (ss_ct_memcmp(u, in + 1 + 2 * len + m_len, SS_SM2_HASH) != 0) {
		ss_ct_memzero(out, m_len);
		return -1;
	}
	return (int)m_len;
}

/* x' = 2^w + (x & (2^w - 1)), w = ceil(ceil(log2 n) / 2) - 1 (part 3 6.1) */
static void x_bar(struct ss_mpi *r, const struct ss_mpi *x, const struct ss_mpi *n)
{
	size_t w = (ss_mpi_bits(n) + 1) / 2 - 1, i;

	ss_mpi_zero(r);
	for (i = 0; i < w; i++)
		if (ss_mpi_bit(x, i))
			ss_mpi_set_bit(r, i);
	ss_mpi_set_bit(r, w);
}

/* SM3(tag || y || SM3(x || ZA || ZB || x1 || y1 || x2 || y2)) */
static void confirm(uint8_t tag, const uint8_t *xu, const uint8_t *yu, size_t len, const uint8_t *za, const uint8_t *zb,
		    const uint8_t *ra, const uint8_t *rb, uint8_t out[SS_SM2_HASH])
{
	uint8_t inner[SS_SM2_HASH];
	struct ss_hash h;

	ss_hash_init(&h, SS_HASH_SM3);
	ss_hash_update(&h, xu, len);
	ss_hash_update(&h, za, SS_SM2_HASH);
	ss_hash_update(&h, zb, SS_SM2_HASH);
	ss_hash_update(&h, ra, 2 * len);
	ss_hash_update(&h, rb, 2 * len);
	ss_hash_final(&h, inner);
	ss_hash_init(&h, SS_HASH_SM3);
	ss_hash_update(&h, &tag, 1);
	ss_hash_update(&h, yu, len);
	ss_hash_update(&h, inner, SS_SM2_HASH);
	ss_hash_final(&h, out);
}

int ss_sm2_exchange(const struct ss_ecp_curve *c, bool initiator, const struct ss_sm2_party *own,
		    const struct ss_ecp_point *peer_p, const struct ss_ecp_point *peer_r, const uint8_t za[SS_SM2_HASH],
		    const uint8_t zb[SS_SM2_HASH], uint8_t *key, size_t len, uint8_t s_own[SS_SM2_HASH],
		    uint8_t s_peer[SS_SM2_HASH])
{
	uint8_t z[4 * SS_ECP_MAX_BYTES + 2 * SS_SM2_HASH], ra[2 * SS_ECP_MAX_BYTES], rb[2 * SS_ECP_MAX_BYTES];
	struct ss_mpi x1, x2, t;
	struct ss_ecp_point u, q;
	size_t l = c->len;

	if (peer_p->inf || peer_r->inf || !ss_ecp_on_curve(c, peer_p) || !ss_ecp_on_curve(c, peer_r))
		return -1;
	/* A4, A5 (B3, B4): t = (d + x1' r) mod n with this party's R */
	x_bar(&x1, &own->rp->x, &c->n);
	ss_mpi_mod_mul(&t, &x1, own->r, &c->n);
	ss_mpi_mod_add(&t, &t, own->d, &c->n);
	/* A6, A7 (B5, B6): U = [h t](P' + [x2'] R'), h = 1 */
	x_bar(&x2, &peer_r->x, &c->n);
	ss_ecp_mul(c, &q, &x2, peer_r);
	ss_ecp_add(c, &q, &q, peer_p);
	ss_ecp_mul(c, &u, &t, &q);
	ss_ct_memzero(&t, sizeof(t));
	if (u.inf)
		return -1;
	/* A8 (B7): K = KDF(xU || yU || ZA || ZB, klen) */
	ss_mpi_to_bytes(&u.x, z, l);
	ss_mpi_to_bytes(&u.y, z + l, l);
	memcpy(z + 2 * l, za, SS_SM2_HASH);
	memcpy(z + 2 * l + SS_SM2_HASH, zb, SS_SM2_HASH);
	ss_sm2_kdf(z, 2 * l + 2 * SS_SM2_HASH, key, len);
	/* (x1, y1) = RA, (x2, y2) = RB */
	ss_mpi_to_bytes(&(initiator ? own->rp : peer_r)->x, ra, l);
	ss_mpi_to_bytes(&(initiator ? own->rp : peer_r)->y, ra + l, l);
	ss_mpi_to_bytes(&(initiator ? peer_r : own->rp)->x, rb, l);
	ss_mpi_to_bytes(&(initiator ? peer_r : own->rp)->y, rb + l, l);
	/* B8 (A9): SB = S1 with tag 02; B10 (A10): SA = S2 with tag 03 */
	confirm(initiator ? 0x03 : 0x02, z, z + l, l, za, zb, ra, rb, s_own);
	confirm(initiator ? 0x02 : 0x03, z, z + l, l, za, zb, ra, rb, s_peer);
	ss_ct_memzero(z, sizeof(z));
	return 0;
}
