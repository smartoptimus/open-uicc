/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Card side of Secure Channel Protocol '03' (GlobalPlatform Card
 * Specification v2.3 Amendment D), S8 mode:
 *
 * - session keys and cryptograms with the NIST SP 800-108 counter mode KDF,
 *   AES-CMAC as PRF (4.1.5, 6.2.1, 6.2.2),
 * - pseudo-random card challenge from the key set's sequence counter and
 *   the AID of the security domain (6.2.2.1),
 * - C-MAC with the MAC chaining value (6.2.4), C-DECRYPTION with an ICV
 *   derived from the encryption counter (6.2.6), R-MAC and R-ENCRYPTION
 *   (6.2.5, 6.2.7).
 *
 * The AES block cipher and AES-CMAC are those of the crypto library
 * (ss_aes.c, constant time), also with CONFIG_EXTERNAL_CRYPTO_IMPL /
 * CONFIG_EXTERNAL_KEY_LOAD, which concern the OTA and MILENAGE keys.
 */

#include <string.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_aes.h"
#include "scp03.h"
#include "utils.h"

bool ss_scp03_key_len_valid(size_t key_len)
{
	return key_len == 16 || key_len == 24 || key_len == 32;
}

/*! AES-CMAC (NIST SP 800-38B) over the concatenation of two buffers.
 *  \param[out] out full 16 byte MAC.
 *  \param[in] key AES key (16, 24 or 32 bytes). */
void ss_scp03_cmac(uint8_t out[SCP03_BLOCK], const uint8_t *key, size_t key_len, const uint8_t *data1, size_t len1,
		   const uint8_t *data2, size_t len2)
{
	ss_aes_cmac(out, key, key_len, data1, len1, data2, len2);
}

/*! SCP03 key derivation function (Amendment D 4.1.5): NIST SP 800-108 KDF
 *  in counter mode with AES-CMAC. The input of each PRF call is a 12 byte
 *  label (11 bytes '00' and the derivation constant), a separation byte
 *  '00', L (2 bytes, output length in bits), the counter i (1 byte) and the
 *  context.
 *  \param[out] out derived data of out_len bytes. */
void ss_scp03_kdf(uint8_t *out, size_t out_len, const uint8_t *key, size_t key_len, uint8_t constant,
		  const uint8_t *context, size_t context_len)
{
	uint8_t fixed[SCP03_BLOCK] = { 0 };
	uint8_t block[SCP03_BLOCK];
	uint16_t l_bits = out_len * 8;
	size_t done = 0;
	uint8_t i = 1;

	fixed[11] = constant;
	fixed[12] = 0x00;
	fixed[13] = l_bits >> 8;
	fixed[14] = l_bits & 0xff;
	while (done < out_len) {
		size_t n = out_len - done < SCP03_BLOCK ? out_len - done : SCP03_BLOCK;

		fixed[15] = i++;
		ss_scp03_cmac(block, key, key_len, fixed, sizeof(fixed), context, context_len);
		memcpy(out + done, block, n);
		done += n;
	}
	ss_memzero(block, sizeof(block));
}

/*! Pseudo-random card challenge (Amendment D 6.2.2.1): KDF with the static
 *  Key-ENC, constant '02', the 3 byte sequence counter followed by the AID
 *  of the security domain as context. */
void ss_scp03_card_challenge(uint8_t out[SCP03_S8], const struct ss_scp03_keys *keys, const uint8_t seq[3],
			     const uint8_t *aid, size_t aid_len)
{
	uint8_t context[3 + 16];

	if (aid_len > 16)
		aid_len = 16;
	memcpy(context, seq, 3);
	memcpy(context + 3, aid, aid_len);
	ss_scp03_kdf(out, SCP03_S8, keys->enc, keys->key_len, SCP03_DC_CARD_CHALLENGE, context, 3 + aid_len);
}

/*! Start a session after INITIALIZE UPDATE: derive S-ENC, S-MAC and S-RMAC
 *  from the challenges (6.2.1) and reset the MAC chaining value. */
void ss_scp03_session_init(struct ss_scp03_session *s, const struct ss_scp03_keys *keys,
			   const uint8_t host_challenge[SCP03_S8], const uint8_t card_challenge[SCP03_S8])
{
	uint8_t context[2 * SCP03_S8];

	ss_scp03_session_clear(s);
	memcpy(s->host_challenge, host_challenge, SCP03_S8);
	memcpy(s->card_challenge, card_challenge, SCP03_S8);
	memcpy(context, host_challenge, SCP03_S8);
	memcpy(context + SCP03_S8, card_challenge, SCP03_S8);
	s->key_len = keys->key_len;
	ss_scp03_kdf(s->s_enc, keys->key_len, keys->enc, keys->key_len, SCP03_DC_S_ENC, context, sizeof(context));
	ss_scp03_kdf(s->s_mac, keys->key_len, keys->mac, keys->key_len, SCP03_DC_S_MAC, context, sizeof(context));
	ss_scp03_kdf(s->s_rmac, keys->key_len, keys->mac, keys->key_len, SCP03_DC_S_RMAC, context, sizeof(context));
	s->state = SS_SCP03_INITIATED;
}

/*! Card or host authentication cryptogram (6.2.2.2, 6.2.2.3) */
void ss_scp03_cryptogram(uint8_t out[SCP03_S8], const struct ss_scp03_session *s, uint8_t constant)
{
	uint8_t context[2 * SCP03_S8];

	memcpy(context, s->host_challenge, SCP03_S8);
	memcpy(context + SCP03_S8, s->card_challenge, SCP03_S8);
	ss_scp03_kdf(out, SCP03_S8, s->s_mac, s->key_len, constant, context, sizeof(context));
}

/* C-MAC of a command (6.2.4): the CLA is reduced to '84' style (channel
 * number 0, b4 = 0, b3 = 1), Lc counts the C-MAC. Updates the MAC chaining
 * value and returns whether the received C-MAC matches. */
static bool cmac_check(struct ss_scp03_session *s, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
		       const uint8_t *data, size_t data_len, const uint8_t *mac)
{
	uint8_t hdr[SCP03_BLOCK + 5];
	uint8_t calc[SCP03_BLOCK];
	bool ok;

	if (data_len > 255 - SCP03_S8)
		return false;

	/* first interindustry form without channel, with the GP SM bit */
	cla = ((cla & 0x40) ? ((cla & 0x80) | (cla & 0x10)) : (cla & 0xF0)) | 0x04;

	memcpy(hdr, s->mcv, SCP03_BLOCK);
	hdr[SCP03_BLOCK + 0] = cla;
	hdr[SCP03_BLOCK + 1] = ins;
	hdr[SCP03_BLOCK + 2] = p1;
	hdr[SCP03_BLOCK + 3] = p2;
	hdr[SCP03_BLOCK + 4] = data_len + SCP03_S8;
	/* The CMAC input is MCV || header || data: hand over MCV as the first
	 * buffer and the header followed by the data as the second. */
	{
		uint8_t buf[5 + 255];

		memcpy(buf, hdr + SCP03_BLOCK, 5);
		memcpy(buf + 5, data, data_len);
		ss_scp03_cmac(calc, s->s_mac, s->key_len, hdr, SCP03_BLOCK, buf, 5 + data_len);
		ss_memzero(buf, sizeof(buf));
	}

	ok = ss_ct_memcmp(calc, mac, SCP03_S8) == 0;
	if (ok)
		memcpy(s->mcv, calc, SCP03_BLOCK);
	ss_memzero(calc, sizeof(calc));
	return ok;
}

/*! EXTERNAL AUTHENTICATE (7.1.2): checks the C-MAC and the host cryptogram
 *  and starts the session at the given security level.
 *  \param[in] data host cryptogram (8 bytes) followed by the C-MAC (8 bytes).
 *  \returns 0 on success, -1 if the host could not be authenticated. */
int ss_scp03_external_authenticate(struct ss_scp03_session *s, uint8_t cla, uint8_t security_level, const uint8_t *data,
				   size_t len)
{
	uint8_t host_cryptogram[SCP03_S8];
	bool ok;

	if (s->state != SS_SCP03_INITIATED || len != 2 * SCP03_S8)
		return -1;

	memset(s->mcv, 0, sizeof(s->mcv));
	ok = cmac_check(s, cla, 0x82, security_level, 0x00, data, SCP03_S8, data + SCP03_S8);
	ss_scp03_cryptogram(host_cryptogram, s, SCP03_DC_HOST_CRYPTOGRAM);
	ok = ss_ct_memcmp(host_cryptogram, data, SCP03_S8) == 0 && ok;
	ss_memzero(host_cryptogram, sizeof(host_cryptogram));
	if (!ok)
		return -1;

	s->security_level = security_level;
	s->enc_counter = 0;
	s->state = SS_SCP03_AUTHENTICATED;
	return 0;
}

/* ICV for C-DECRYPTION (6.2.6) or R-ENCRYPTION (6.2.7): the encryption
 * counter as a block, its first byte set to '80' for responses, encrypted
 * with S-ENC */
static void make_icv(uint8_t icv[SCP03_BLOCK], const struct ss_scp03_session *s, bool response)
{
	uint8_t block[SCP03_BLOCK] = { 0 };
	struct ss_aes_ctx ctx;

	block[12] = s->enc_counter >> 24;
	block[13] = s->enc_counter >> 16;
	block[14] = s->enc_counter >> 8;
	block[15] = s->enc_counter;
	if (response)
		block[0] = 0x80;
	ss_aes_setkey(&ctx, s->s_enc, s->key_len);
	ss_aes_encrypt_block(&ctx, block, icv);
	ss_aes_clear(&ctx);
}

/* AES-CBC with the given ICV, in place */
static void cbc_encrypt(const uint8_t *key, size_t key_len, const uint8_t icv[SCP03_BLOCK], uint8_t *data, size_t len)
{
	struct ss_aes_ctx ctx;

	ss_aes_setkey(&ctx, key, key_len);
	ss_aes_cbc_encrypt(&ctx, icv, data, len);
	ss_aes_clear(&ctx);
}

static void cbc_decrypt(const uint8_t *key, size_t key_len, const uint8_t icv[SCP03_BLOCK], uint8_t *data, size_t len)
{
	struct ss_aes_ctx ctx;

	ss_aes_setkey(&ctx, key, key_len);
	ss_aes_cbc_decrypt(&ctx, icv, data, len);
	ss_aes_clear(&ctx);
}

/*! Verify and decrypt a command of an authenticated session, in place.
 *  \param[in] cla CLA as received (with the SM indication).
 *  \param[inout] data command data field; on success the plain data.
 *  \param[inout] len length of the data field; on success of the plain data.
 *  \returns 0 on success, -1 on a security error (the caller aborts the
 *  session). */
int ss_scp03_unwrap(struct ss_scp03_session *s, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, uint8_t *data,
		    size_t *len)
{
	uint8_t icv[SCP03_BLOCK];
	size_t n;

	if (s->state != SS_SCP03_AUTHENTICATED)
		return -1;

	if (s->security_level & SCP03_SL_CMAC) {
		if (*len < SCP03_S8)
			return -1;
		n = *len - SCP03_S8;
		if (!cmac_check(s, cla, ins, p1, p2, data, n, data + n))
			return -1;
		*len = n;
	}

	if (s->security_level & SCP03_SL_CDEC) {
		/* The counter also counts commands without a data field */
		s->enc_counter++;
		if (*len) {
			if (*len % SCP03_BLOCK)
				return -1;
			make_icv(icv, s, false);
			cbc_decrypt(s->s_enc, s->key_len, icv, data, *len);
			ss_memzero(icv, sizeof(icv));
			/* remove the '80 00..' padding */
			n = *len;
			while (n && data[n - 1] == 0x00)
				n--;
			if (!n || data[n - 1] != 0x80 || *len - n >= SCP03_BLOCK)
				return -1;
			*len = n - 1;
		}
	}

	return 0;
}

/*! Protect a response of an authenticated session (6.2.5, 6.2.7). Only
 *  responses with '9000' or a warning ('62xx', '63xx') are protected.
 *  \param[inout] rsp response data; encrypted (R-ENC) and followed by the
 *  R-MAC (R-MAC) on return.
 *  \returns the new response length, or 0 if the response does not fit. */
size_t ss_scp03_wrap_response(struct ss_scp03_session *s, uint8_t *rsp, size_t rsp_len, size_t rsp_max, uint16_t sw)
{
	uint8_t icv[SCP03_BLOCK];
	uint8_t tail[2];
	uint8_t mac[SCP03_BLOCK];

	if (s->state != SS_SCP03_AUTHENTICATED)
		return rsp_len;
	if (sw != 0x9000 && (sw >> 8) != 0x62 && (sw >> 8) != 0x63)
		return rsp_len;

	if ((s->security_level & SCP03_SL_RENC) && rsp_len) {
		size_t padded = (rsp_len / SCP03_BLOCK + 1) * SCP03_BLOCK;

		if (padded > rsp_max)
			return 0;
		rsp[rsp_len] = 0x80;
		memset(rsp + rsp_len + 1, 0, padded - rsp_len - 1);
		make_icv(icv, s, true);
		cbc_encrypt(s->s_enc, s->key_len, icv, rsp, padded);
		ss_memzero(icv, sizeof(icv));
		rsp_len = padded;
	}

	if (s->security_level & SCP03_SL_RMAC) {
		/* over the whole response data, also of more than 256 bytes
		 * (GP 11.1.5.2): the status word in the room of the R-MAC */
		if (rsp_len + SCP03_S8 > rsp_max)
			return 0;
		tail[0] = sw >> 8;
		tail[1] = sw & 0xff;
		memcpy(rsp + rsp_len, tail, 2);
		ss_scp03_cmac(mac, s->s_rmac, s->key_len, s->mcv, SCP03_BLOCK, rsp, rsp_len + 2);
		memcpy(rsp + rsp_len, mac, SCP03_S8);
		rsp_len += SCP03_S8;
		ss_memzero(mac, sizeof(mac));
	}

	return rsp_len;
}

/*! Decrypt key data with the static DEK (AES-CBC, zero ICV; GP Card
 *  Specification v2.3.1 11.8.2.3, Amendment D 6.2.8), in place.
 *  \returns 0 on success, -1 if the length is not a multiple of the block. */
int ss_scp03_dek_decrypt(const struct ss_scp03_keys *keys, uint8_t *data, size_t len)
{
	static const uint8_t zero[SCP03_BLOCK] = { 0 };

	if (len % SCP03_BLOCK)
		return -1;
	cbc_decrypt(keys->dek, keys->key_len, zero, data, len);
	return 0;
}

int ss_scp03_dek_encrypt(const struct ss_scp03_keys *keys, uint8_t *data, size_t len)
{
	static const uint8_t zero[SCP03_BLOCK] = { 0 };

	if (len % SCP03_BLOCK)
		return -1;
	cbc_encrypt(keys->dek, keys->key_len, zero, data, len);
	return 0;
}

/*! Key check value of an AES key: the first 3 bytes of a block of '01'
 *  bytes encrypted with the key (GP Card Specification v2.3.1 B.6) */
void ss_scp03_kcv(uint8_t out[3], const uint8_t *key, size_t key_len)
{
	uint8_t block[SCP03_BLOCK];
	struct ss_aes_ctx ctx;

	memset(block, 0x01, sizeof(block));
	ss_aes_setkey(&ctx, key, key_len);
	ss_aes_encrypt_block(&ctx, block, block);
	ss_aes_clear(&ctx);
	memcpy(out, block, 3);
}

/*! End a session and wipe its keys */
void ss_scp03_session_clear(struct ss_scp03_session *s)
{
	ss_memzero(s, sizeof(*s));
	s->state = SS_SCP03_NONE;
}
