/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The Enhanced Privacy algorithm of 3GPP2 S.S0055-A v4.0 2.3.2.2
 * (ESP_AES): a mask of AES-128 blocks, each the encryption of fresh and a
 * counter, XORed into a buffer at a bit offset. C.S0016 3.3.8.2 encrypts
 * the parameter blocks of the OTASP secure mode with it.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

/* buf, bits bit_offset .. bit_offset + bit_count - 1 (the first bit the
 * most significant of buf[0]), XORed with the mask of key and fresh
 * (fresh_len 0 to 12 bytes); -1 for a wrong fresh_len */
int ss_esp_aes(const uint8_t key[16], const uint8_t *fresh, size_t fresh_len, uint8_t *buf, size_t bit_offset,
	       size_t bit_count);
