/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Secure Channel Protocol '11' (GlobalPlatform Card Specification v2.3
 * Amendment F v1.4): the ECC keys of a security domain for SCP11 (SK.SD.ECKA,
 * PK.CA-KLOC.ECDSA), its SCP11 certificate stores, CA identifiers and
 * allowlists, in the internal EF A02E; the OCE certificates of PERFORM
 * SECURITY OPERATION and the key agreement of MUTUAL AUTHENTICATE (SCP11a)
 * and INTERNAL AUTHENTICATE (SCP11b), which give the session keys of the
 * SCP03 secure messaging that follows (gp_isd.c).
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SS_GP_SCP11_FID 0xA02E

/* the owner of objects: a registry record, or the ISD */
#define SS_GP_SCP11_ISD 0xFE

/* the implementation options "i" (table 4-1): SCP11a, SCP11b, certificate
 * chains; PK.OCE.ECKA not kept, no 'BF20', S8 secure messaging, GP
 * certificates only (no second byte) */
#define SS_GP_SCP11_I 0x0B

/* the Key Identifiers (5.1) */
#define SS_GP_SCP11_KID_CA 0x10
#define SS_GP_SCP11_KID_A 0x11
#define SS_GP_SCP11_KID_B 0x13
#define SS_GP_SCP11_KID_C 0x15

#define SS_GP_SCP11_Q_MAX 133
#define SS_GP_SCP11_ID_MAX 32

/* the OCE certificates presented by PERFORM SECURITY OPERATION */
struct ss_gp_scp11_pso {
	/* a certificate chain under way: the key of the last certificate */
	bool chain;
	uint8_t vq[SS_GP_SCP11_Q_MAX], vq_len;
	uint8_t vref[2], vref_len;
	/* PK.OCE.ECKA with its Subject Identifier, for the next MUTUAL
	 * AUTHENTICATE; gen: the allowlists as they were */
	bool oce;
	uint8_t q[SS_GP_SCP11_Q_MAX], q_len;
	uint8_t ref[2], ref_len;
	uint8_t subject[SS_GP_SCP11_ID_MAX], subject_len;
	uint32_t gen;
};

/* the identities that may go into the key derivation and that tell the
 * owner of the security domain */
struct ss_gp_scp11_ids {
	const uint8_t *sin, *sdin, *owner;
	size_t sin_len, sdin_len, owner_len;
};

/* a new SCP11 session */
struct ss_gp_scp11_session {
	char variant; /* 'a' or 'b' */
	/* the Current Security Level (GP table 10-1): C-MAC '01', C-DEC '02',
	 * R-MAC '10', R-ENC '20', ANY_AUTHENTICATED '40', AUTHENTICATED '80' */
	uint8_t level;
	uint8_t key_len;
	uint8_t s_enc[32], s_mac[32], s_rmac[32], s_dek[32];
	uint8_t receipt[16];
};

/* Whether a Key Identifier is one of SCP11 ('10', '11', '13', '20' to
 * '2F') */
bool ss_gp_scp11_kid(uint8_t kid);

/* PUT KEY of an SCP11 key: components (key type, length of 2 bytes, value,
 * up to 'FF'), 'B0' for PK.CA-KLOC.ECDSA (KID '10', '20' to '2F'), 'B1' for
 * SK.SD.ECKA (KID '11', '13'), each with 'F0'; p1 '00' a new key, else the
 * KVN of the key to replace. An SW. */
uint16_t ss_gp_scp11_put_key(uint8_t owner, uint8_t p1, uint8_t kvn, uint8_t kid, const uint8_t *list, size_t max);
/* DELETE [key] of SCP11 keys of the owner (kvn or kid -1 for any), with
 * what is linked to them; the number of keys deleted, -1 on an error */
int ss_gp_scp11_delete_key(uint8_t owner, int kvn, int kid);
/* STORE DATA in the BER-TLV format with an 'A6': a certificate store (7.8),
 * an allowlist (7.9, only when authenticated), a CA identifier (7.10). An
 * SW, 0 when the data is none of these. */
uint16_t ss_gp_scp11_store_data(uint8_t owner, bool authenticated, const uint8_t *data, size_t lc);
/* GET DATA 'BF21' (7.2), '0083' (7.3), 'FF33' and 'FF34' (7.4): the data object in out,
 * its length; -1 none ('6A88'), -2 no room, -3 wrong data ('6A80') */
int ss_gp_scp11_get_data(uint8_t owner, uint16_t tag, const uint8_t *data, size_t lc, uint8_t *out, size_t max);
/* the key information data ('C0', GP 11.3.3.1) of the SCP11 keys; the
 * length written, at most max */
size_t ss_gp_scp11_key_info(uint8_t owner, uint8_t *out, size_t max);
/* the Application Provider Identifier of an instance (INSTALL [for
 * install], 'B6' '5F20'), which tells its owner; its length, -1 if none */
uint16_t ss_gp_scp11_set_owner_id(uint8_t owner, const uint8_t *id, size_t len);
int ss_gp_scp11_owner_id(uint8_t owner, uint8_t *id, size_t max);
/* an instance is gone: all its SCP11 objects */
void ss_gp_scp11_forget(uint8_t owner);

/* PERFORM SECURITY OPERATION (7.5): one whole certificate (the command
 * chaining done); p1 the KVN, p2 the KID of PK.CA-KLOC.ECDSA, b8 of p2 more
 * certificates. An SW. */
uint16_t ss_gp_scp11_pso(uint8_t owner, struct ss_gp_scp11_pso *st, uint8_t p1, uint8_t p2, const uint8_t *data,
			 size_t lc);
/* MUTUAL AUTHENTICATE (ins '82', SCP11a, 7.6) or INTERNAL AUTHENTICATE ('88',
 * SCP11b, 7.7): the session in *s, the response data in rsp. An SW. */
uint16_t ss_gp_scp11_authenticate(uint8_t owner, struct ss_gp_scp11_pso *st, uint8_t ins, uint8_t p1, uint8_t p2,
				  const uint8_t *data, size_t lc, const struct ss_gp_scp11_ids *ids,
				  struct ss_gp_scp11_session *s, uint8_t *rsp, size_t max, size_t *rsp_len);
