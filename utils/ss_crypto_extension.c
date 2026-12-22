/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Default for external keys (ss_crypto_extension.h): the identifier is the
 * key. For tests of builds with CONFIG_EXTERNAL_KEY_LOAD only; a product
 * replaces it.
 */

#include <string.h>
#include <open-uicc/utils/ss_crypto_extension.h>

void ss_load_key_external(const uint8_t *key_id, size_t in_len, uint8_t *key, size_t *key_len)
{
	size_t n = in_len < *key_len ? in_len : *key_len;

	memcpy(key, key_id, n);
	*key_len = n;
}
