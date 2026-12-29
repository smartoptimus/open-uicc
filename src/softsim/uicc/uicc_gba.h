/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * GBA_U of the USIM and the ISIM (3GPP TS 31.102 7.1.1.4, 7.1.1.5, TS
 * 31.103 7.1.1.2, 7.1.1.3, TS 33.220).
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

struct ss_apdu;
struct ss_lchan;

/* One input parameter Pi of the KDF (its length Li follows it) */
struct ss_uicc_gba_param {
	const uint8_t *data;
	size_t len;
};

/* The key derivation function of TS 33.220 B.2: HMAC-SHA-256 of FC, then
 * each parameter and its length on two bytes */
void ss_uicc_gba_kdf(const uint8_t *key, size_t key_len, uint8_t fc, const struct ss_uicc_gba_param *p, size_t n,
		     uint8_t out[32]);

/* AUTHENTICATE in the GBA security context of the application app
 * (SS_AUTH_APP_USIM or _ISIM, active on the channel, its service of GBA
 * available): Bootstrapping Mode (tag 'DD') or NAF Derivation Mode ('DE').
 * 0 with the response or apdu->sw set, -1 or -errno on an error. */
int ss_uicc_gba_authenticate(struct ss_apdu *apdu, int app);

/* The Ks_int_NAF of a NAF_ID (for MBMS and Local Key Establishment), now
 * the one used last, and the B-TID of its record of EF.GBANL (btid may be
 * NULL); 0, -1 for none */
int ss_uicc_gba_ks_int_naf(int app, const uint8_t *naf, size_t naf_len, uint8_t key[32], uint8_t *btid,
			   size_t *btid_len, const struct ss_lchan *lchan);

/* MBMS (TS 33.246 6.1): the MUK of a BM-SC, the Ks_int_NAF of the record of
 * EF.GBANL whose NAF_ID is fqdn and a Ua security protocol identifier: 0
 * with key when its B-TID is btid (it becomes the one used last), 1 when
 * the record has another B-TID, -1 for none */
int ss_uicc_gba_muk(const struct ss_lchan *lchan, int app, const uint8_t *fqdn, size_t fqdn_len, const uint8_t *btid,
		    size_t btid_len, uint8_t key[32]);
/* MUK Deletion Mode (TS 31.102 7.1.1.10): the Ks_int_NAF of the BM-SC and
 * its record of EF.GBANL go, the Ks of the B-TID and EF.GBABP too */
void ss_uicc_gba_delete_muk(const struct ss_lchan *lchan, int app, const uint8_t *fqdn, size_t fqdn_len,
			    const uint8_t *btid, size_t btid_len);
