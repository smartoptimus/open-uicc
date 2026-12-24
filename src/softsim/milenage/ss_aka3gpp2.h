/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The SHA-1 based AKA functions of 3GPP2 S.S0055-A v4.0 2.2.2 (f1, f1*,
 * f2, f3, f4, f5, f5*, f11 with the family key 0x41484147; f0 and f3 also
 * with other family keys, as the key derivations of C.S0016 3.3.8 and
 * 3.3.10 use them) and the UIM-present MAC of S.S0078-B 2.1.2.3.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

/* MAC-A (mac_a) and MAC-S (mac_s); either may be NULL */
void ss_aka3gpp2_f1(const uint8_t k[16], const uint8_t rand[16], const uint8_t sqn[6], const uint8_t amf[2],
		    uint8_t mac_a[8], uint8_t mac_s[8]);

/* RES of res_len bytes (1 to 16), CK, IK, AK, AKS; each output may be NULL */
void ss_aka3gpp2_f2345(const uint8_t k[16], const uint8_t rand[16], uint8_t *res, size_t res_len, uint8_t ck[16],
		       uint8_t ik[16], uint8_t ak[6], uint8_t ak_s[6]);

/* UAK */
void ss_aka3gpp2_f11(const uint8_t k[16], const uint8_t rand[16], uint8_t uak[16]);

/* f3 with the family key fmk (the CK of 2.2.2.6 for 0x41484147) */
void ss_aka3gpp2_f3_fmk(const uint8_t k[16], const uint8_t rand[16], const uint8_t fmk[4], uint8_t out[16]);

/* f4 with the family key fmk (the IK of 2.2.2.7 for 0x41484147) */
void ss_aka3gpp2_f4_fmk(const uint8_t k[16], const uint8_t rand[16], const uint8_t fmk[4], uint8_t out[16]);

/* n 64-bit outputs of f0 (2.2.2.2) for the seed and the family key, the
 * counter from 0 to n - 1, into out (8 n bytes) */
void ss_aka3gpp2_f0(const uint8_t seed[16], const uint8_t fmk[4], uint8_t *out, size_t n);

/* UMAC of a MAC of mac_len bytes (1 to 55) with UAK */
void ss_aka3gpp2_umac(const uint8_t uak[16], const uint8_t *mac, size_t mac_len, uint8_t *umac);

/* EHMAC-SHA-1 of S.S0078-A 3.3: the message of len bits from bit offset of
 * msg (most significant bit first), with the key of key_len bytes; the first
 * out_len bytes (up to 20) into out */
void ss_aka3gpp2_ehmac(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t offset, size_t len, uint8_t *out,
		       size_t out_len);
