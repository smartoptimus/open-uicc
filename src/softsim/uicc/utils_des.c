/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * DES and Triple DES as OTA and SCP02 use them, see crypto.h: CBC with a
 * zero initial chaining value, ECB, and the CBC MAC of ETSI TS 102 225
 * 5.1.3.1 (the last block padded with '00', the padding not sent). The
 * functions are weak, so that an integrator can put hardware behind them.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/crypto.h>
#include <open-uicc/utils/ss_crypto_extension.h>
#include "crypto/ss_des.h"

/* the key schedule; with CONFIG_EXTERNAL_KEY_LOAD the key argument names
 * the key that the integrator delivers */
static int load_key(struct ss_tdes_key *ks, const uint8_t *key, size_t key_len)
{
#ifdef CONFIG_EXTERNAL_KEY_LOAD
	uint8_t loaded[24];
	size_t loaded_len = sizeof(loaded);
	int rc;

	ss_load_key_external(key, key_len, loaded, &loaded_len);
	rc = ss_tdes_setkey(ks, loaded, loaded_len);
	memset(loaded, 0, sizeof(loaded));
	return rc;
#else
	return ss_tdes_setkey(ks, key, key_len);
#endif
}

__attribute__((weak)) int ss_utils_des_crypt(uint8_t *buf, size_t len, const uint8_t *key, size_t key_len,
					     enum enc_algorithm mode, bool decrypt)
{
	struct ss_tdes_key ks;
	uint8_t iv[SS_DES_BLOCK] = { 0 };

	if (len % SS_DES_BLOCK != 0 || (mode != DES_CBC && mode != DES_ECB) || load_key(&ks, key, key_len) != 0)
		return -EINVAL;
	if (mode == DES_CBC)
		ss_tdes_cbc(&ks, decrypt, iv, buf, len);
	else
		ss_tdes_ecb(&ks, decrypt, buf, len);
	ss_tdes_wipe(&ks);
	return 0;
}

__attribute__((weak)) int ss_utils_des_mac(uint8_t *mac, size_t mac_len, const uint8_t *key, size_t key_len,
					   const uint8_t *data1, size_t data1_len, const uint8_t *data2,
					   size_t data2_len)
{
	struct ss_tdes_key ks;
	uint8_t iv[SS_DES_BLOCK] = { 0 }, block[SS_DES_BLOCK];
	size_t fill = 0;

	if (mac_len > SS_DES_BLOCK || load_key(&ks, key, key_len) != 0)
		return -EINVAL;
	/* data1 || data2 block by block; the last one is padded with '00' */
	for (int part = 0; part < 2; part++) {
		const uint8_t *d = part ? data2 : data1;
		size_t n = part ? data2_len : data1_len;

		while (n--) {
			block[fill++] = *d++;
			if (fill == SS_DES_BLOCK) {
				ss_tdes_cbc(&ks, false, iv, block, SS_DES_BLOCK);
				fill = 0;
			}
		}
	}
	if (fill || data1_len + data2_len == 0) {
		memset(block + fill, 0, SS_DES_BLOCK - fill);
		ss_tdes_cbc(&ks, false, iv, block, SS_DES_BLOCK);
	}
	memcpy(mac, iv, mac_len);
	memset(block, 0, sizeof(block));
	memset(iv, 0, sizeof(iv));
	ss_tdes_wipe(&ks);
	return 0;
}

/* CRC of ISO/IEC 13239 as TS 102 225 5.1.3.2 uses it: the bits of each
 * byte from the least significant, the register starts at all ones and is
 * inverted at the end; poly is the reflected generator */
static uint32_t crc(uint32_t poly, uint32_t reg, const uint8_t *d1, size_t l1, const uint8_t *d2, size_t l2)
{
	for (int part = 0; part < 2; part++) {
		const uint8_t *d = part ? d2 : d1;
		size_t n = part ? l2 : l1;

		while (n--) {
			reg ^= *d++;
			for (int i = 0; i < 8; i++)
				reg = (reg >> 1) ^ (poly & (0u - (reg & 1)));
		}
	}
	return ~reg;
}

void ss_utils_crc16(uint8_t out[2], const uint8_t *data1, size_t data1_len, const uint8_t *data2, size_t data2_len)
{
	uint32_t c = crc(0x8408, 0xffff, data1, data1_len, data2, data2_len) & 0xffff;

	out[0] = (uint8_t)(c >> 8);
	out[1] = (uint8_t)c;
}

void ss_utils_crc32(uint8_t out[4], const uint8_t *data1, size_t data1_len, const uint8_t *data2, size_t data2_len)
{
	uint32_t c = crc(0xEDB88320u, 0xffffffffu, data1, data1_len, data2, data2_len);

	out[0] = (uint8_t)(c >> 24);
	out[1] = (uint8_t)(c >> 16);
	out[2] = (uint8_t)(c >> 8);
	out[3] = (uint8_t)c;
}
