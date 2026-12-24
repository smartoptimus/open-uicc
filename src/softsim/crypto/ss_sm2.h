/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SM2 on a prime curve with SM3 (GM/T 0003-2012, GB/T 32918): the hash of
 * the user's identity Z, signatures (part 2), the key exchange with its
 * optional confirmation (part 3), public key encryption with the
 * ciphertext C1 || C2 || C3 of GM/T 0003.4-2012 (part 4), and the key
 * derivation function of part 4 5.4.3.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "ss_ecp.h"

#define SS_SM2_HASH 32

/* the default identity of GM/T 0009-2012 10 */
extern const uint8_t ss_sm2_default_id[16];

/* Z = SM3(ENTL || ID || a || b || xG || yG || xP || yP); -1 if the
 * identity is longer than 8191 bytes */
int ss_sm2_z(const struct ss_ecp_curve *c, const uint8_t *id, size_t id_len, const struct ss_ecp_point *pub,
	     uint8_t z[SS_SM2_HASH]);

/* KDF(Z, klen) of part 4 5.4.3 with SM3 */
void ss_sm2_kdf(const uint8_t *z, size_t z_len, uint8_t *out, size_t len);

/* the signature (r, s) of the hash e (SM3(Z || M)) with the private key
 * d; -1 if d is not in [1, n - 2] or the random source fails */
int ss_sm2_sign(const struct ss_ecp_curve *c, const struct ss_mpi *d, const uint8_t *e, size_t e_len, struct ss_mpi *r,
		struct ss_mpi *s, ss_mpi_rng rng, void *arg);
bool ss_sm2_verify(const struct ss_ecp_curve *c, const struct ss_ecp_point *pub, const uint8_t *e, size_t e_len,
		   const struct ss_mpi *r, const struct ss_mpi *s);

/* C1 (uncompressed) || C2 || C3: 1 + 2 len + m_len + 32 bytes in out;
 * the length, -1 for an invalid key or a failing random source */
int ss_sm2_encrypt(const struct ss_ecp_curve *c, const struct ss_ecp_point *pub, const uint8_t *m, size_t m_len,
		   uint8_t *out, ss_mpi_rng rng, void *arg);
/* the message (in_len - 1 - 2 len - 32 bytes); -1 if C1 is not on the
 * curve, the key stream is all zero or C3 does not match */
int ss_sm2_decrypt(const struct ss_ecp_curve *c, const struct ss_mpi *d, const uint8_t *in, size_t in_len,
		   uint8_t *out);

/* One party of the key exchange: its static and ephemeral private keys
 * and public points, the other party's, the identities' Z of the
 * initiator A and the responder B. The shared key of len bytes, and the
 * confirmation hashes: s_own the one this party sends (SB for the
 * responder, SA for the initiator), s_peer the one it expects (S1 = SB
 * for the initiator, S2 = SA for the responder). -1 if a point is
 * invalid or U (V) is the point at infinity. */
struct ss_sm2_party {
	const struct ss_mpi *d, *r; /* static and ephemeral private keys */
	const struct ss_ecp_point *p, *rp; /* their public points */
};
int ss_sm2_exchange(const struct ss_ecp_curve *c, bool initiator, const struct ss_sm2_party *own,
		    const struct ss_ecp_point *peer_p, const struct ss_ecp_point *peer_r, const uint8_t za[SS_SM2_HASH],
		    const uint8_t zb[SS_SM2_HASH], uint8_t *key, size_t len, uint8_t s_own[SS_SM2_HASH],
		    uint8_t s_peer[SS_SM2_HASH]);
