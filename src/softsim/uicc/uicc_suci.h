/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SUCI calculation by the USIM (3GPP TS 31.102 7.5, service n°125) with
 * the protection schemes of 3GPP TS 33.501 Annex C: null scheme, ECIES
 * profile A (X25519) and profile B (secp256r1).
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

struct ss_apdu;

/* Protection scheme identifiers (TS 33.501 C.1) */
#define SS_SUCI_SCHEME_NULL 0
#define SS_SUCI_SCHEME_PROFILE_A 1
#define SS_SUCI_SCHEME_PROFILE_B 2

/* Largest scheme output: ephemeral key (uncompressed P-256 is not used,
 * compressed is 33), MSIN (at most 10 digits, 5 octets), MAC tag */
#define SS_SUCI_OUTPUT_MAX (33 + 8 + 8)

/* Scheme output for scheme input in (TS 33.501 C.3): for profiles A and B
 * the ephemeral public key, the ciphertext and the MAC tag. hn_key is the
 * home network public key (32 bytes for A; 33 or 65 for B). eph_priv is the
 * ephemeral private key, or NULL to draw one with ss_utils_random().
 * Returns the length written to out, or a negative errno. */
int ss_suci_scheme_output(uint8_t scheme, const uint8_t *hn_key, size_t hn_key_len, const uint8_t *eph_priv,
			  const uint8_t *in, size_t in_len, uint8_t *out, size_t out_size);

/* The SUCI calculator of an application (3GPP TS 31.130 9): GET IDENTITY
 * in SUCI context of the USIM aid (the AID of its ADF) asks for the SUCI
 * data object ('A1', length, value) into out (max bytes). Returns its
 * length, -ENOENT when no calculator is registered for the USIM (the USIM
 * calculates the SUCI itself), another error when the calculator failed. */
typedef int (*ss_suci_calculator_fn)(const uint8_t *aid, size_t aid_len, uint8_t *out, size_t max);
void ss_suci_calculator_set(ss_suci_calculator_fn fn);
/* The AID of a USIM of EF.DIR into out (16 bytes): the first one, or the
 * one aid (NULL for the first) starts with; its length, 0 for none */
size_t ss_suci_usim_aid(const uint8_t *aid, size_t aid_len, uint8_t *out);

/* GET IDENTITY ('78'), TS 31.102 7.5 */
int ss_uicc_suci_cmd_get_identity(struct ss_apdu *apdu);
