/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * AES for OTA secured packets (ETSI TS 102 225 5.1.1, 5.1.2): CBC with a zero
 * IV, and the AES-CMAC cryptographic checksum. Also the AES block of MILENAGE
 * (a CBC encryption of one block). Built on ss_aes.c (constant time).
 *
 * With CONFIG_EXTERNAL_CRYPTO_IMPL the integrator provides
 * ss_utils_aes_encrypt()/ss_utils_aes_decrypt() (crypto.h). With
 * CONFIG_EXTERNAL_KEY_LOAD the key argument identifies the key, and
 * ss_load_key_external() delivers the key itself.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <open-uicc/utils/ss_crypto_extension.h>
#include <open-uicc/softsim/crypto.h>
#include "utils.h"
#include "utils_aes.h"

#ifndef CONFIG_EXTERNAL_CRYPTO_IMPL

static const uint8_t zero_iv[AES_BLOCKSIZE];

/* Expand the key, after loading it if it is held outside */
static int load_key(struct ss_aes_ctx *ctx, const uint8_t *key, size_t key_len)
{
#ifdef CONFIG_EXTERNAL_KEY_LOAD
	uint8_t loaded[AES_BLOCKSIZE];
	size_t loaded_len = sizeof(loaded);
	int rc;

	ss_load_key_external(key, key_len, loaded, &loaded_len);
	rc = ss_aes_setkey(ctx, loaded, loaded_len);
	ss_memzero(loaded, sizeof(loaded));
	return rc;
#else
	return ss_aes_setkey(ctx, key, key_len);
#endif
}

/* Decryption serves OTA only */
#ifndef CONFIG_DISABLE_SMS
/*! Perform an in-place AES decryption with the common settings of OTA
 *  (CBC mode, zero IV).
 *  \param[inout] buffer user provided memory with ciphertext to decrypt.
 *  \param[in] buffer_len length of the data (multiple of 16).
 *  \param[in] key AES key.
 *  \param[in] key_len length of the AES key. */
void ss_utils_aes_decrypt(uint8_t *buffer, size_t buffer_len, const uint8_t *key, size_t key_len)
{
	struct ss_aes_ctx ctx;

	if (load_key(&ctx, key, key_len) == 0)
		ss_aes_cbc_decrypt(&ctx, zero_iv, buffer, buffer_len);
	ss_aes_clear(&ctx);
}
#endif // CONFIG_DISABLE_SMS

/*! Perform an in-place AES encryption with the common settings of OTA
 *  (CBC mode, zero IV).
 *  \param[inout] buffer user provided memory with plaintext to encrypt.
 *  \param[in] buffer_len length of the data (multiple of 16).
 *  \param[in] key AES key.
 *  \param[in] key_len length of the AES key. */
void ss_utils_aes_encrypt(uint8_t *buffer, size_t buffer_len, const uint8_t *key, size_t key_len)
{
	struct ss_aes_ctx ctx;

	if (load_key(&ctx, key, key_len) == 0)
		ss_aes_cbc_encrypt(&ctx, zero_iv, buffer, buffer_len);
	ss_aes_clear(&ctx);
}
#endif // CONFIG_EXTERNAL_CRYPTO_IMPL

#ifndef CONFIG_DISABLE_SMS
/*! Set up a cryptographic checksum calculation.
 *  \param[in] inert_padding see struct utils_aes_cc_ctx. */
void ss_utils_aes_cc_setup(struct utils_aes_cc_ctx *cc, const uint8_t *key, size_t key_len, bool inert_padding)
{
	memset(cc, 0, sizeof(*cc));
	cc->inert_padding = inert_padding;
	ss_aes_setkey(&cc->aes, key, key_len);
	ss_aes_cmac_subkeys(&cc->aes, cc->K1, cc->K2);
}

/*! Feed data into a cryptographic checksum calculation.
 *  \param[in] data_len length of the data; a multiple of 16 unless last.
 *  \param[in] last the data ends the message. */
void ss_utils_aes_cc_feed(struct utils_aes_cc_ctx *cc, const uint8_t *data, size_t data_len, bool last)
{
	uint8_t block[AES_BLOCKSIZE];
	const uint8_t *subkey;
	size_t n;
	unsigned int i;

	/* nothing before the last piece: no block to process */
	if (!last && data_len == 0)
		return;
	do {
		n = data_len < AES_BLOCKSIZE ? data_len : AES_BLOCKSIZE;
		memset(block, 0, sizeof(block));
		if (n)
			memcpy(block, data, n);
		/* a short block is padded with '80 00..' (zeros for inert
		 * padding) */
		if (n < AES_BLOCKSIZE && !cc->inert_padding)
			block[n] = 0x80;
		for (i = 0; i < AES_BLOCKSIZE; i++)
			cc->cbc[i] ^= block[i];
		/* the last block of the message: K1 if complete, else K2 */
		if (last && data_len <= AES_BLOCKSIZE) {
			subkey = (n < AES_BLOCKSIZE && !cc->inert_padding) ? cc->K2 : cc->K1;
			for (i = 0; i < AES_BLOCKSIZE; i++)
				cc->cbc[i] ^= subkey[i];
		}
		ss_aes_encrypt_block(&cc->aes, cc->cbc, cc->cbc);
		if (data_len <= AES_BLOCKSIZE)
			break;
		data += AES_BLOCKSIZE;
		data_len -= AES_BLOCKSIZE;
	} while (1);
	ss_memzero(block, sizeof(block));
}

/*! End a cryptographic checksum calculation; the result stays in cc->cbc */
void ss_utils_aes_cc_cleanup(struct utils_aes_cc_ctx *cc)
{
	ss_aes_clear(&cc->aes);
	ss_memzero(cc->K1, sizeof(cc->K1));
	ss_memzero(cc->K2, sizeof(cc->K2));
}
#endif // CONFIG_DISABLE_SMS
