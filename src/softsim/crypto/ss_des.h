/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * DES and Triple DES (FIPS 46-3, NIST SP 800-67), see ss_des.c. Keys are
 * 8 bytes (DES), 16 (two-key TDEA, K3 = K1) or 24 (three keys); parity
 * bits are not checked.
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SS_DES_BLOCK 8

struct ss_des_key {
	uint64_t k[16];
};

struct ss_tdes_key {
	struct ss_des_key k[3];
	bool single;
};

void ss_des_setkey(struct ss_des_key *ks, const uint8_t key[8]);
void ss_des_block(const struct ss_des_key *ks, bool decrypt, const uint8_t in[8], uint8_t out[8]);

/*! Key schedule for DES (8 bytes) or TDEA (16 or 24). \returns 0, -1 for another length. */
int ss_tdes_setkey(struct ss_tdes_key *ks, const uint8_t *key, size_t key_len);
/*! One block: DES, or TDEA encrypt-decrypt-encrypt */
void ss_tdes_block(const struct ss_tdes_key *ks, bool decrypt, const uint8_t in[8], uint8_t out[8]);
/*! CBC over the whole blocks of buf, in place; iv is updated (the last
 *  ciphertext block), so a message can be fed in parts */
void ss_tdes_cbc(const struct ss_tdes_key *ks, bool decrypt, uint8_t iv[8], uint8_t *buf, size_t len);
/*! ECB over the whole blocks of buf, in place */
void ss_tdes_ecb(const struct ss_tdes_key *ks, bool decrypt, uint8_t *buf, size_t len);
/*! Clear a key schedule */
void ss_tdes_wipe(struct ss_tdes_key *ks);
