/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Sizes and padding of OTA secured packets (ETSI TS 102 225 5.1). The
 * cryptographic checksum is ss_utils_ota_calc_cc() of crypto.h.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <open-uicc/softsim/crypto.h>

/* AES-128 keys KIc and KID */
#define OTA_KEY_LEN 16
/* Length of the cryptographic checksum (TS 102 225 5.1.3: 8 octets) */
#define OTA_INTEGRITY_LEN 8

/* Padding octets that bring data_len to a multiple of the block size of
 * the cipher: 16 for AES_CBC, 8 for DES_CBC and DES_ECB (0 for no cipher) */
uint8_t ss_utils_ota_calc_pcnt(enum enc_algorithm algorithm, size_t data_len);
