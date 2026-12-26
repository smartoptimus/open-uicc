/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Card side of Secure Channel Protocol '02' (GlobalPlatform Card
 * Specification v2.3.1 annex E), option "i" = '35', see scp02.h:
 *
 * - session keys: Triple DES CBC of the derivation data (constant,
 *   sequence counter, 12 bytes '00') with the static key (E.4.1);
 * - cryptograms: full Triple DES MAC (B.1.2.1) with S-ENC over the
 *   challenges and the sequence counter, padded (E.4.2);
 * - C-MAC: single DES plus final Triple DES MAC (B.1.2.2, ISO/IEC 9797-1
 *   MAC algorithm 3) with the C-MAC session key over the modified header
 *   (CLA with the SM bit and no channel, Lc including the C-MAC) and the
 *   data, padded with '80' and '00' (B.1.3). The ICV is zero for EXTERNAL
 *   AUTHENTICATE, afterwards the last C-MAC encrypted with single DES under
 *   the first half of the C-MAC key (E.3.2, E.3.4);
 * - C-DECRYPTION: Triple DES CBC with S-ENC and a zero ICV of the padded
 *   data field (E.4.6);
 * - sensitive data: Triple DES ECB with the DEK session key (E.4.7);
 * - R-MAC: single DES plus final Triple DES MAC with the R-MAC session key
 *   (constant '0102') over the stripped command and the response, from the
 *   last R-MAC (E.3.2, E.4.5).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_des.h"
#include "scp02.h"
#include "utils.h"

/* Derivation constants (E.4.1) */
static const uint8_t DC_C_MAC[2] = { 0x01, 0x01 };
static const uint8_t DC_S_ENC[2] = { 0x01, 0x82 };
static const uint8_t DC_DEK[2] = { 0x01, 0x81 };
static const uint8_t DC_R_MAC[2] = { 0x01, 0x02 };

static void derive(uint8_t out[SCP02_KEY_LEN], const uint8_t key[SCP02_KEY_LEN], const uint8_t constant[2],
		   const uint8_t seq[2])
{
	struct ss_tdes_key ks;
	uint8_t iv[SCP02_BLOCK] = { 0 };

	memset(out, 0, SCP02_KEY_LEN);
	memcpy(out, constant, 2);
	memcpy(out + 2, seq, 2);
	ss_tdes_setkey(&ks, key, SCP02_KEY_LEN);
	ss_tdes_cbc(&ks, false, iv, out, SCP02_KEY_LEN);
	ss_tdes_wipe(&ks);
}

/* Full Triple DES MAC (B.1.2.1) over whole blocks, zero ICV */
static void full_mac(uint8_t out[SCP02_BLOCK], const uint8_t key[SCP02_KEY_LEN], const uint8_t *data, size_t len)
{
	struct ss_tdes_key ks;
	uint8_t iv[SCP02_BLOCK] = { 0 }, block[SCP02_BLOCK];

	ss_tdes_setkey(&ks, key, SCP02_KEY_LEN);
	for (size_t pos = 0; pos < len; pos += SCP02_BLOCK) {
		memcpy(block, data + pos, SCP02_BLOCK);
		ss_tdes_cbc(&ks, false, iv, block, SCP02_BLOCK);
	}
	memcpy(out, iv, SCP02_BLOCK);
	ss_tdes_wipe(&ks);
	ss_memzero(block, sizeof(block));
}

/* Single DES plus final Triple DES MAC (B.1.2.2) of msg padded with '80'
 * and '00' (B.1.3), from icv */
static void retail_mac(uint8_t out[SCP02_BLOCK], const uint8_t key[SCP02_KEY_LEN], const uint8_t icv[SCP02_BLOCK],
		       const uint8_t *msg, size_t len)
{
	struct ss_des_key k1;
	struct ss_tdes_key k12;
	uint8_t chain[SCP02_BLOCK], block[SCP02_BLOCK];
	size_t pos = 0, fill;
	bool last = false;

	ss_des_setkey(&k1, key);
	ss_tdes_setkey(&k12, key, SCP02_KEY_LEN);
	memcpy(chain, icv, SCP02_BLOCK);
	while (!last) {
		fill = len - pos < SCP02_BLOCK ? len - pos : SCP02_BLOCK;
		memset(block, 0, sizeof(block));
		memcpy(block, msg + pos, fill);
		pos += fill;
		if (fill < SCP02_BLOCK) {
			/* the padding ends the message: '80' in this block */
			block[fill] = 0x80;
			last = true;
		}
		for (int i = 0; i < SCP02_BLOCK; i++)
			chain[i] ^= block[i];
		if (last)
			ss_tdes_block(&k12, false, chain, chain);
		else
			ss_des_block(&k1, false, chain, chain);
	}
	memcpy(out, chain, SCP02_BLOCK);
	ss_memzero(&k1, sizeof(k1));
	ss_tdes_wipe(&k12);
	ss_memzero(chain, sizeof(chain));
	ss_memzero(block, sizeof(block));
}

void ss_scp02_session_init(struct ss_scp02_session *s, const struct ss_scp02_keys *keys, const uint8_t seq[2],
			   const uint8_t host_challenge[SCP02_BLOCK], const uint8_t card_challenge[SCP02_CHALLENGE])
{
	ss_scp02_session_clear(s);
	derive(s->s_enc, keys->enc, DC_S_ENC, seq);
	derive(s->c_mac, keys->mac, DC_C_MAC, seq);
	derive(s->s_dek, keys->dek, DC_DEK, seq);
	derive(s->r_mac, keys->mac, DC_R_MAC, seq);
	memcpy(s->seq, seq, 2);
	memcpy(s->host_challenge, host_challenge, SCP02_BLOCK);
	memcpy(s->card_challenge, card_challenge, SCP02_CHALLENGE);
	s->state = SS_SCP02_INITIATED;
}

static void cryptogram(uint8_t out[SCP02_BLOCK], const struct ss_scp02_session *s, bool host)
{
	uint8_t block[3 * SCP02_BLOCK] = { 0 };

	if (host) {
		memcpy(block, s->seq, 2);
		memcpy(block + 2, s->card_challenge, SCP02_CHALLENGE);
		memcpy(block + 8, s->host_challenge, SCP02_BLOCK);
	} else {
		memcpy(block, s->host_challenge, SCP02_BLOCK);
		memcpy(block + 8, s->seq, 2);
		memcpy(block + 10, s->card_challenge, SCP02_CHALLENGE);
	}
	block[16] = 0x80;
	full_mac(out, s->s_enc, block, sizeof(block));
}

void ss_scp02_card_cryptogram(uint8_t out[SCP02_BLOCK], const struct ss_scp02_session *s)
{
	cryptogram(out, s, false);
}

/* The C-MAC of a command (modified header, clear data) from the ICV of the
 * session; on success it becomes the next ICV */
static bool cmac_check(struct ss_scp02_session *s, bool first, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
		       const uint8_t *data, size_t data_len, const uint8_t *mac)
{
	uint8_t msg[5 + 255], icv[SCP02_BLOCK], calc[SCP02_BLOCK];
	bool ok;

	if (data_len > 255 - SCP02_BLOCK)
		return false;
	/* interindustry form without the channel, with the GP SM bit */
	msg[0] = (uint8_t)(((cla & 0x40) ? ((cla & 0x80) | (cla & 0x10)) : (cla & 0xF0)) | 0x04);
	msg[1] = ins;
	msg[2] = p1;
	msg[3] = p2;
	msg[4] = (uint8_t)(data_len + SCP02_BLOCK);
	memcpy(msg + 5, data, data_len);
	memcpy(icv, s->icv, SCP02_BLOCK);
	if (!first) {
		struct ss_des_key k1;

		ss_des_setkey(&k1, s->c_mac);
		ss_des_block(&k1, false, icv, icv);
		ss_memzero(&k1, sizeof(k1));
	}
	retail_mac(calc, s->c_mac, icv, msg, 5 + data_len);
	ok = ss_ct_memcmp(calc, mac, SCP02_BLOCK) == 0;
	if (ok)
		memcpy(s->icv, calc, SCP02_BLOCK);
	ss_memzero(msg, sizeof(msg));
	ss_memzero(calc, sizeof(calc));
	return ok;
}

int ss_scp02_external_authenticate(struct ss_scp02_session *s, uint8_t cla, uint8_t security_level, const uint8_t *data,
				   size_t len)
{
	uint8_t host[SCP02_BLOCK];
	bool ok;

	if (s->state != SS_SCP02_INITIATED || len != 2 * SCP02_BLOCK || !(cla & 0x04))
		return -1;
	memset(s->icv, 0, sizeof(s->icv));
	ok = cmac_check(s, true, cla, 0x82, security_level, 0x00, data, SCP02_BLOCK, data + SCP02_BLOCK);
	cryptogram(host, s, true);
	ok = ss_ct_memcmp(host, data, SCP02_BLOCK) == 0 && ok;
	ss_memzero(host, sizeof(host));
	if (!ok)
		return -1;
	s->security_level = security_level;
	s->state = SS_SCP02_AUTHENTICATED;
	/* the R-MAC chain starts with this C-MAC; EXTERNAL AUTHENTICATE is not
	 * in it */
	memcpy(s->r_icv, s->icv, SCP02_BLOCK);
	s->rmac = s->rmac_each = (security_level & SCP02_SL_RMAC) != 0;
	s->rcmd_len = 0;
	return 0;
}

void ss_scp02_rmac_begin(struct ss_scp02_session *s, bool each)
{
	s->rmac = true;
	s->rmac_each = each;
}

void ss_scp02_rmac_end(struct ss_scp02_session *s)
{
	s->rmac = false;
	s->rmac_each = false;
	s->rcmd_len = 0;
}

void ss_scp02_rmac_command(struct ss_scp02_session *s, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
			   const uint8_t *data, size_t lc)
{
	if (!s->rmac || lc > 255)
		return;
	/* the logical channel and secure messaging taken out */
	s->rcmd[0] = (uint8_t)(cla & 0x80);
	s->rcmd[1] = ins;
	s->rcmd[2] = p1;
	s->rcmd[3] = p2;
	s->rcmd[4] = (uint8_t)lc;
	if (lc)
		memcpy(s->rcmd + 5, data, lc);
	s->rcmd_len = (uint16_t)(5 + lc);
}

int ss_scp02_rmac_response(struct ss_scp02_session *s, const uint8_t *rsp, size_t len, uint16_t sw,
			   uint8_t mac[SCP02_BLOCK])
{
	uint8_t msg[5 + 255 + 1 + 256 + 2];
	bool data = (sw >> 8) == 0x90 || (sw >> 8) == 0x61 || (sw >> 8) == 0x62 || (sw >> 8) == 0x63;
	size_t n;

	if (!s->rmac || !s->rcmd_len || len > 256)
		return -1;
	memcpy(msg, s->rcmd, s->rcmd_len);
	n = s->rcmd_len;
	if (data) {
		msg[n++] = (uint8_t)len;
		if (len)
			memcpy(msg + n, rsp, len);
		n += len;
	} else {
		msg[n++] = 0x00;
	}
	msg[n++] = (uint8_t)(sw >> 8);
	msg[n++] = (uint8_t)sw;
	retail_mac(mac, s->r_mac, s->r_icv, msg, n);
	memcpy(s->r_icv, mac, SCP02_BLOCK);
	s->rcmd_len = 0;
	ss_memzero(msg, sizeof(msg));
	return 0;
}

int ss_scp02_unwrap(struct ss_scp02_session *s, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, uint8_t *data,
		    size_t *len)
{
	uint8_t mac[SCP02_BLOCK];
	size_t body;

	if (s->state != SS_SCP02_AUTHENTICATED || *len < SCP02_BLOCK)
		return -1;
	body = *len - SCP02_BLOCK;
	memcpy(mac, data + body, SCP02_BLOCK);
	if ((s->security_level & SCP02_SL_CDEC) && body) {
		struct ss_tdes_key ks;
		uint8_t iv[SCP02_BLOCK] = { 0 };

		if (body % SCP02_BLOCK)
			return -1;
		ss_tdes_setkey(&ks, s->s_enc, SCP02_KEY_LEN);
		ss_tdes_cbc(&ks, true, iv, data, body);
		ss_tdes_wipe(&ks);
		/* padding: '80' then up to 7 bytes '00' */
		for (int zeros = 0; body && data[body - 1] == 0x00 && zeros < SCP02_BLOCK - 1; zeros++)
			body--;
		if (!body || data[body - 1] != 0x80)
			return -1;
		body--;
	}
	if (!cmac_check(s, false, cla, ins, p1, p2, data, body, mac))
		return -1;
	*len = body;
	return 0;
}

int ss_scp02_dek_decrypt(const struct ss_scp02_session *s, uint8_t *data, size_t len)
{
	struct ss_tdes_key ks;

	if (len % SCP02_BLOCK)
		return -1;
	ss_tdes_setkey(&ks, s->s_dek, SCP02_KEY_LEN);
	ss_tdes_ecb(&ks, true, data, len);
	ss_tdes_wipe(&ks);
	return 0;
}

void ss_scp02_kcv(uint8_t out[3], const uint8_t *key, size_t key_len)
{
	struct ss_tdes_key ks;
	uint8_t block[SCP02_BLOCK] = { 0 };

	ss_tdes_setkey(&ks, key, key_len);
	ss_tdes_block(&ks, false, block, block);
	memcpy(out, block, 3);
	ss_tdes_wipe(&ks);
}

void ss_scp02_session_clear(struct ss_scp02_session *s)
{
	ss_memzero(s, sizeof(*s));
}
