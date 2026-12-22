/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Tuak (3GPP TS 35.231): the second example algorithm set for f1, f1*,
 * f2, f3, f4, f5 and f5*, built on Keccak-f[1600].
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

/* Lengths in bytes and the number of applications of the permutation */
struct ss_tuak_params {
	/* K: 16 or 32 */
	uint8_t key_len;
	/* MAC-A, MAC-S: 8, 16 or 32 */
	uint8_t mac_len;
	/* RES: 4, 8, 16 or 32 */
	uint8_t res_len;
	/* CK, IK: 16 or 32 */
	uint8_t ck_len;
	uint8_t ik_len;
	/* 1 or more */
	uint8_t iterations;
};

/* Whether the lengths are ones that TS 35.231 allows */
int ss_tuak_params_valid(const struct ss_tuak_params *p);

int ss_tuak_topc(uint8_t topc[32], const uint8_t top[32], const uint8_t *k, const struct ss_tuak_params *p);
/* Outputs may be NULL */
int ss_tuak_f1(const uint8_t topc[32], const uint8_t *k, const struct ss_tuak_params *p, const uint8_t rand[16],
	       const uint8_t sqn[6], const uint8_t amf[2], uint8_t *mac_a, uint8_t *mac_s);
int ss_tuak_f2345(const uint8_t topc[32], const uint8_t *k, const struct ss_tuak_params *p, const uint8_t rand[16],
		  uint8_t *res, uint8_t *ck, uint8_t *ik, uint8_t ak[6], uint8_t ak_s[6]);
