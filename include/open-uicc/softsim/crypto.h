/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Crypto functions that a port may provide itself
 * (CONFIG_EXTERNAL_CRYPTO_IMPL, e.g. with a hardware engine), and the
 * random source.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AES_BLOCKSIZE 16

/* Algorithms of OTA secured packets (ETSI TS 102 225 5.1.2, 5.1.3). The
 * values belong to the port interface: an external implementation may
 * define the same enum. */
enum enc_algorithm {
	NONE = 0,
	AES_CBC = 2,
	AES_CMAC = 3,
};

/* AES-CBC with a zero IV, in place; buffer_len a multiple of 16. key_len
 * 16, 24 or 32 (with CONFIG_EXTERNAL_KEY_LOAD: the length of the key
 * identifier). */
void ss_utils_aes_decrypt(uint8_t *buffer, size_t buffer_len, const uint8_t *key, size_t key_len);
void ss_utils_aes_encrypt(uint8_t *buffer, size_t buffer_len, const uint8_t *key, size_t key_len);

/* Cryptographic checksum (alg AES_CMAC) over data1 || data2, its first
 * cc_len bytes into cc. data1_len must be a multiple of 16; data2 has any
 * length. 0 or -EINVAL. */
int ss_utils_ota_calc_cc(uint8_t *cc, size_t cc_len, uint8_t *key, size_t key_len, enum enc_algorithm alg,
			 uint8_t *data1, size_t data1_len, uint8_t *data2, size_t data2_len);

/* len bytes from a cryptographically secure source; 0 or negative. Used
 * for the SUSPEND UICC token and the ephemeral keys of the SUCI. Host
 * builds have one (getrandom(), src/softsim/random.c); with
 * CONFIG_NO_DEFAULT_IMPL the port provides it, e.g. from a hardware RNG;
 * without one those functions are refused. */
int ss_utils_random(uint8_t *buf, size_t len);
