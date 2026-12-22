/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "../crypto/ss_aes.h"

#define AES_BLOCKSIZE 16

/*! Incremental AES-CMAC (NIST SP 800-38B) for the cryptographic checksum of
 *  OTA secured packets (ETSI TS 102 225 5.1.2) */
struct utils_aes_cc_ctx {
	struct ss_aes_ctx aes;

	uint8_t K1[AES_BLOCKSIZE];
	uint8_t K2[AES_BLOCKSIZE];

	/* Chaining value; after the last block, the MAC (the checksum is its
	 * beginning). */
	uint8_t cbc[AES_BLOCKSIZE];

	/* Pad a short last block with zeros and finish it with K1, as if its
	 * length were a multiple of the block size. */
	bool inert_padding;
};

void ss_utils_aes_cc_setup(struct utils_aes_cc_ctx *cc, const uint8_t *key, size_t key_len, bool inert_padding);
/*! Feed data; every piece but the last must be whole blocks (or empty) */
void ss_utils_aes_cc_feed(struct utils_aes_cc_ctx *cc, const uint8_t *data, size_t data_len, bool last);
void ss_utils_aes_cc_cleanup(struct utils_aes_cc_ctx *cc);
