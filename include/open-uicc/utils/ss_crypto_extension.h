/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * External keys (CONFIG_EXTERNAL_KEY_LOAD): the key files of the profile
 * (3F00/A001, A004, A008, A00B) hold key identifiers instead of keys, and
 * the card asks the integrator for the key each time it needs one, for
 * example from a secure element or a protected key store. The key is wiped
 * after use. With a crypto engine that keeps keys inside, use
 * CONFIG_EXTERNAL_CRYPTO_IMPL instead.
 */

#pragma once

#ifdef CONFIG_EXTERNAL_KEY_LOAD

#include <stddef.h>
#include <stdint.h>

/*! Give the key with the identifier key_id (in_len bytes, as stored in the
 *  profile): at most *key_len bytes into key, *key_len set to its length.
 *  Weak: the integrator supplies it; utils/ss_crypto_extension.c has a
 *  default that takes the identifier as the key (for tests). */
void ss_load_key_external(const uint8_t *key_id, size_t in_len, uint8_t *key, size_t *key_len) __attribute__((weak));

#endif
