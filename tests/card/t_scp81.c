/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SCP81 key and parameter management of the ISD (GlobalPlatform Card
 * Specification Amendment B), in an SCP03 session: PUT KEY of a PSK TLS key
 * set (3.8.1: key type '85', the PSK encrypted with the DEK, the first 3
 * bytes of its SHA-1 digest as key check value, then an AES DEK), a wrong
 * key check value refused, the key set in the key information template
 * (GET DATA 'E0') with its key types; STORE DATA of the PSK (3.8.2: DGI
 * '00B9' and '8113'), a wrong key check value refused; the administration
 * session parameters of the ISD (3.7.1): STORE DATA of the TLV '85', also
 * in two commands, GET DATA '0085' of all and of one tag, one of them
 * removed, all removed. The key set KVN 4F stays on the card (a later run
 * replaces it).
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_sha1.h"
#include "gp.h"
#include "test.h"

static size_t put(uint8_t *p, const uint8_t *v, size_t n)
{
	memcpy(p, v, n);
	return n;
}

/* the key data of a PSK TLS key set: PSK from base, DEK from base + 0x10;
 * a wrong PSK key check value if bad */
static size_t psk_key_data(uint8_t *d, uint8_t kvn, uint8_t base, bool bad, uint8_t kcv_psk[3], uint8_t kcv_dek[3])
{
	uint8_t psk[16], dek[16], digest[SS_SHA1_LEN], iv[16] = { 0 }, ones[16];
	struct ss_aes_ctx aes;
	size_t n = 0;
	unsigned int i;

	for (i = 0; i < 16; i++) {
		psk[i] = (uint8_t)(base + i);
		dek[i] = (uint8_t)(base + 0x10 + i);
	}
	ss_sha1(digest, psk, sizeof(psk));
	memcpy(kcv_psk, digest, 3);
	memset(ones, 0x01, sizeof(ones));
	ss_aes_setkey(&aes, dek, 16);
	ss_aes_encrypt_block(&aes, ones, ones);
	memcpy(kcv_dek, ones, 3);
	ss_aes_setkey(&aes, conf.scp03_dek, 16);
	d[n++] = kvn;
	n += put(d + n, (const uint8_t[]){ 0x85, 0x11, 0x10 }, 3);
	memcpy(d + n, psk, 16);
	ss_aes_cbc_encrypt(&aes, iv, d + n, 16);
	n += 16;
	d[n++] = 0x03;
	n += put(d + n, kcv_psk, 3);
	if (bad)
		d[n - 3] ^= 0xFF;
	n += put(d + n, (const uint8_t[]){ 0x88, 0x10 }, 2);
	memset(iv, 0, sizeof(iv));
	memcpy(d + n, dek, 16);
	ss_aes_cbc_encrypt(&aes, iv, d + n, 16);
	n += 16;
	d[n++] = 0x03;
	n += put(d + n, kcv_dek, 3);
	ss_aes_clear(&aes);
	return n;
}

/* STORE DATA of the PSK of the key set kvn (16 bytes from base): DGI
 * '00B9' with its CRT, DGI '8113' with the PSK encrypted with the DEK */
static size_t psk_store_data(uint8_t *d, uint8_t kvn, uint8_t base, bool bad)
{
	uint8_t psk[16], digest[SS_SHA1_LEN], iv[16] = { 0 };
	struct ss_aes_ctx aes;
	size_t n = 0;
	unsigned int i;

	for (i = 0; i < 16; i++)
		psk[i] = (uint8_t)(base + i);
	ss_sha1(digest, psk, sizeof(psk));
	if (bad)
		digest[0] ^= 0xFF;
	n += put(d + n,
		 (const uint8_t[]){ 0x00, 0xB9, 0x16, 0xB9, 0x14, 0x95, 0x01, 0x3C, 0x80, 0x01, 0x85, 0x81, 0x01, 0x10,
				    0x82, 0x01, 0x01, 0x83, 0x01 },
		 19);
	d[n++] = kvn;
	n += put(d + n, (const uint8_t[]){ 0x84, 0x03 }, 2);
	n += put(d + n, digest, 3);
	n += put(d + n, (const uint8_t[]){ 0x81, 0x13, 0x10 }, 3);
	ss_aes_setkey(&aes, conf.scp03_dek, 16);
	memcpy(d + n, psk, 16);
	ss_aes_cbc_encrypt(&aes, iv, d + n, 16);
	ss_aes_clear(&aes);
	return n + 16;
}

static bool has(const uint8_t *v, size_t n)
{
	for (size_t i = 0; i + n <= rsp_len; i++) {
		if (!memcmp(rsp + i, v, n))
			return true;
	}
	return false;
}

void t_scp81(void)
{
	static const uint8_t params[] = { 0x85, 0x1C, 0x85, 0x09, 0x05, 'c',  'a',  'r',  'd', 's',
					  0x02, 0x4F, 0x01, 0x89, 0x0F, 0x8A, 0x09, '1',  '2', '7',
					  '.',	'0',  '.',  '0',  '.',	'1',  0x8C, 0x02, '/', 'a' };
	static const uint8_t http[] = { 0x89, 0x0F, 0x8A, 0x09, '1',  '2',  '7', '.', '0',
					'.',  '0',  '.',  '1',	0x8C, 0x02, '/', 'a' };
	const uint8_t kvn = 0x4F;
	uint8_t d[100], kcv_psk[3], kcv_dek[3];
	size_t n;
	uint16_t sw;

	if (!conf.have_scp03_dek)
		skip("no scp03_dek in the card description");
	if (!gp_open())
		skip("no SCP03 session with the ISD");

	/* PUT KEY: a wrong key check value, then a new key set or the one of
	 * an earlier run replaced */
	n = psk_key_data(d, kvn, 0x90, true, kcv_psk, kcv_dek);
	CHECK_SW(gp_cmd(0xD8, 0x00, 0x01, d, n, true), 0x9485);
	n = psk_key_data(d, kvn, 0x90, false, kcv_psk, kcv_dek);
	sw = gp_cmd(0xD8, 0x00, 0x01, d, n, true);
	if (sw == 0x6A80)
		sw = gp_cmd(0xD8, kvn, 0x01, d, n, true);
	CHECK_SW(sw, 0x9000);
	CHECK(rsp_len == 7 && rsp[0] == kvn && !memcmp(rsp + 1, kcv_psk, 3) && !memcmp(rsp + 4, kcv_dek, 3));
	CHECK_SW(gp_cmd(0xCA, 0x00, 0xE0, NULL, 0, true), 0x9000);
	CHECK(has((const uint8_t[]){ 0xC0, 0x04, 0x01, kvn, 0x85, 0x10 }, 6));
	CHECK(has((const uint8_t[]){ 0xC0, 0x04, 0x02, kvn, 0x88, 0x10 }, 6));
	/* STORE DATA of the PSK alone (the DEK stays) */
	n = psk_store_data(d, kvn, 0xA0, true);
	CHECK_SW(gp_cmd(0xE2, 0x88, 0x00, d, n, false), 0x6982);
	n = psk_store_data(d, kvn, 0xA0, false);
	CHECK_SW(gp_cmd(0xE2, 0x88, 0x00, d, n, false), 0x9000);
	CHECK_SW(gp_cmd(0xCA, 0x00, 0xE0, NULL, 0, true), 0x9000);
	CHECK(has((const uint8_t[]){ 0xC0, 0x04, 0x02, kvn, 0x88, 0x10 }, 6));
	/* no SCP03 session with a PSK TLS key set */
	CHECK(tx("8050 4F00 08 0102030405060708 00") == 0x6A88);
	REQUIRE(gp_open());

	/* the administration session parameters */
	CHECK_SW(gp_cmd(0xE2, 0x90, 0x00, params, sizeof(params), false), 0x9000);
	CHECK_SW(gp_cmd(0xCA, 0x00, 0x85, NULL, 0, true), 0x9000);
	CHECK(rsp_len == sizeof(params) && !memcmp(rsp, params, sizeof(params)));
	/* the same TLV in two STORE DATA commands (block numbers 0, 1) */
	CHECK_SW(gp_cmd(0xE2, 0x90, 0x00, (const uint8_t[]){ 0x85, 0x00 }, 2, false), 0x9000);
	CHECK_SW(gp_cmd(0xE2, 0x10, 0x00, params, 12, false), 0x9000);
	CHECK_SW(gp_cmd(0xE2, 0x90, 0x01, params + 12, sizeof(params) - 12, false), 0x9000);
	CHECK_SW(gp_cmd(0xCA, 0x00, 0x85, NULL, 0, true), 0x9000);
	CHECK(rsp_len == sizeof(params) && !memcmp(rsp, params, sizeof(params)));
	CHECK_SW(gp_cmd(0xCA, 0x00, 0x85, (const uint8_t[]){ 0x5C, 0x01, 0x89 }, 3, true), 0x9000);
	CHECK(rsp_len == sizeof(http) && !memcmp(rsp, http, sizeof(http)));
	/* the security parameters removed, the HTTP POST parameters kept */
	CHECK_SW(gp_cmd(0xE2, 0x90, 0x00, (const uint8_t[]){ 0x85, 0x02, 0x85, 0x00 }, 4, false), 0x9000);
	CHECK_SW(gp_cmd(0xCA, 0x00, 0x85, (const uint8_t[]){ 0x5C, 0x01, 0x85 }, 3, true), 0x6A88);
	CHECK_SW(gp_cmd(0xCA, 0x00, 0x85, NULL, 0, true), 0x9000);
	CHECK(rsp_len == 2 + sizeof(http) && rsp[0] == 0x85 && !memcmp(rsp + 2, http, sizeof(http)));
	/* all removed */
	CHECK_SW(gp_cmd(0xE2, 0x90, 0x00, (const uint8_t[]){ 0x85, 0x00 }, 2, false), 0x9000);
	CHECK_SW(gp_cmd(0xCA, 0x00, 0x85, NULL, 0, true), 0x6A88);
}
