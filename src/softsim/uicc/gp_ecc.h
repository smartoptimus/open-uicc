/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * ECC curve parameters of GlobalPlatform keys (Card Specification v2.3.1
 * 11.8.2.3.5, B.4): a key names its curve by a key parameter reference
 * ('F0'), one of table B-2 ('00' to '08') or a set of parameters loaded
 * with PUT KEY (table 11-72), or carries its own parameters ('B2' to 'B7',
 * table 11-74). The loaded sets are in the internal EF A02D.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "crypto/ss_curves.h"
#include "crypto/ss_hash.h"

#define SS_GP_EC_FID 0xA02D

/* key types of table 11-16 */
#define SS_GP_KT_EC_PUB 0xB0
#define SS_GP_KT_EC_PRIV 0xB1
#define SS_GP_KT_EC_P 0xB2
#define SS_GP_KT_EC_A 0xB3
#define SS_GP_KT_EC_B 0xB4
#define SS_GP_KT_EC_G 0xB5
#define SS_GP_KT_EC_N 0xB6
#define SS_GP_KT_EC_K 0xB7
#define SS_GP_KT_EC_REF 0xF0

/* the size of a set of loaded parameters: up to 521 bits */
#define SS_GP_EC_SET 512

/* The component of key type t in a list of components (each its key type, a
 * length of 2 bytes and the value, up to 'FF' or max bytes); NULL if none */
const uint8_t *ss_gp_comp(const uint8_t *list, size_t max, uint8_t t, size_t *len);

/* The kinds of key parameter references (table B-2) */
enum ss_gp_ec_ref {
	SS_GP_EC_REF_INVALID,
	SS_GP_EC_REF_PRELOADED, /* '00' to '08' */
	SS_GP_EC_REF_RFU, /* '09' to '3F', '80 00' to 'BF FF' */
	SS_GP_EC_REF_GLOBAL, /* '40' to '5F', 'C0 00' to 'DF FF' */
	SS_GP_EC_REF_LOCAL, /* '60' to '7F', 'E0 00' to 'FF FF' */
};
enum ss_gp_ec_ref ss_gp_ec_ref_kind(const uint8_t *ref, size_t len);

/* The curve of the components of an ECC key: c points into list (own
 * parameters) or into set (a loaded set), which the caller keeps. own tells
 * which. false without a curve, with both 'F0' and 'B2' to 'B7', or with a
 * reference that names no curve. */
bool ss_gp_ec_curve(const uint8_t *list, size_t max, struct ss_curve *c, uint8_t set[SS_GP_EC_SET], bool *own);

/* Whether own or loaded parameters make a curve to use (ss_ecdsa_curve_valid()
 * with an order of at least 256 bits, table C-1) */
bool ss_gp_ec_params_valid(const struct ss_curve *c);

/* The digest of ECDSA for the length of the order (table B-3) */
enum ss_hash_alg ss_gp_ec_hash(const struct ss_curve *c);

/* Load curve parameters (table 11-72): a list of components with 'F0' (a
 * global or local reference) and 'B2' to 'B6' ('B7' optional); replace
 * tells whether the reference is to exist already. An SW. */
uint16_t ss_gp_ec_store(const uint8_t *list, size_t max, bool replace);
