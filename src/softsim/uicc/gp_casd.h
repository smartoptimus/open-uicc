/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The Controlling Authority Security Domain (GlobalPlatform Card
 * Specification v2.3 Amendment A v1.2, 3.1 and 3.3): its RSA private key
 * SK.CASD.CT, its certificate store and its Security Domain Management
 * Data, in the internal EF A02A, for Scenario #2.B (TS 102 226 10.3).
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SS_GP_CASD_FID 0xA02A

/* the AIDs of the CASD (Amendment A 3.1) */
extern const uint8_t ss_gp_casd_elf_aid[11];
extern const uint8_t ss_gp_casd_aid[12];

/* the parts of SK.CASD.CT in the CRT format (GP 11.11.4.2.1.3): the key
 * types of DGI '00B9' */
#define SS_GP_CASD_KEY_P 0xA4
#define SS_GP_CASD_KEY_Q 0xA5
#define SS_GP_CASD_KEY_QINV 0xA6
#define SS_GP_CASD_KEY_DP 0xA7
#define SS_GP_CASD_KEY_DQ 0xA8
/* the length of p and q: RSA keys of 1024 to 2048 bits */
#define SS_GP_CASD_HALF_MIN 64
#define SS_GP_CASD_HALF_MAX 128

/* a new key: its parts come with ss_gp_casd_key_part(); half is the length
 * of p and q in bytes. 0 or an SW. */
uint16_t ss_gp_casd_key_begin(size_t half);
/* a part of the key (type SS_GP_CASD_KEY_*, at most half bytes) */
uint16_t ss_gp_casd_key_part(uint8_t type, const uint8_t *v, size_t len);
/* the length of the modulus of a complete key, 0 without one */
size_t ss_gp_casd_key_len(void);
/* SK.CASD.CT on a cryptogram of ss_gp_casd_key_len() bytes: RSAES-PKCS1-v1_5
 * for a key of 1024 bits, RSAES-OAEP with SHA-256 above (GP B.3); the
 * length of the message, -1 if the cryptogram is not valid */
int ss_gp_casd_decrypt(const uint8_t *in, size_t len, uint8_t *msg, size_t max);

/* the certificate store (DGI '7F21'): one or more certificates '7F21' */
uint16_t ss_gp_casd_store_certs(const uint8_t *v, size_t len);
/* the BER-TLV data objects of DGI '0070' */
uint16_t ss_gp_casd_store_data(const uint8_t *v, size_t len);
/* GET DATA of the CASD: '66' (as stored, else from the key: CASD Capability
 * Information of Scenario #2.B), '7F21', or an object of DGI '0070'; the
 * whole data object in out, its length, -1 if there is none, -2 if it does
 * not fit */
int ss_gp_casd_get(uint16_t tag, uint8_t *out, size_t max);
/* the CASD is gone (or comes anew): its data with it */
void ss_gp_casd_clear(void);
