/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Padding and cryptographic checksum of OTA secured packets (ETSI TS 102
 * 225 5.1.2, 5.1.3), see utils_ota.h.
 */

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/crypto.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/utils/ss_crypto_extension.h>
#include "utils.h"
#include "utils_aes.h"
#include "utils_ota.h"

uint8_t ss_utils_ota_calc_pcnt(enum enc_algorithm algorithm, size_t data_len)
{
	size_t block = algorithm == AES_CBC ? AES_BLOCKSIZE : (algorithm == DES_CBC || algorithm == DES_ECB) ? 8 : 1;

	return (uint8_t)((block - data_len % block) % block);
}

#ifndef CONFIG_EXTERNAL_CRYPTO_IMPL

/* AES-CMAC over data1 || data2. data1 must be whole blocks, so that the
 * padding decision falls in data2 (or in data1 when data2 is empty). */
int ss_utils_ota_calc_cc(uint8_t *cc, size_t cc_len, uint8_t *key, size_t key_len, enum enc_algorithm alg,
			 uint8_t *data1, size_t data1_len, uint8_t *data2, size_t data2_len)
{
	struct utils_aes_cc_ctx mac;
	int rc = -EINVAL;
#ifdef CONFIG_EXTERNAL_KEY_LOAD
	/* the key argument names a key that the integrator delivers */
	uint8_t loaded[OTA_KEY_LEN];
	size_t loaded_len = sizeof(loaded);

	ss_load_key_external(key, key_len, loaded, &loaded_len);
	key = loaded;
	key_len = loaded_len;
#endif

	if (alg == AES_CMAC && data1_len % AES_BLOCKSIZE == 0 && cc_len <= sizeof(mac.cbc)) {
		ss_utils_aes_cc_setup(&mac, key, key_len, false);
		/* with no data2 the last block of data1 is the last block of
		 * the message (RFC 4493: K1, no padding) */
		ss_utils_aes_cc_feed(&mac, data1, data1_len, data2_len == 0);
		if (data2_len)
			ss_utils_aes_cc_feed(&mac, data2, data2_len, true);
		ss_utils_aes_cc_cleanup(&mac);
		memcpy(cc, mac.cbc, cc_len);
		ss_memzero(&mac, sizeof(mac));
		rc = 0;
	} else {
		SS_LOGP(SREMOTECMD, LERROR, "no cryptographic checksum with algorithm %d\n", alg);
	}

#ifdef CONFIG_EXTERNAL_KEY_LOAD
	ss_memzero(loaded, sizeof(loaded));
#endif
	return rc;
}

#endif
