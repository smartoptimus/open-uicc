/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Remote file management over SMS-PP (ETSI TS 102 225, TS 102 226, 3GPP
 * TS 31.115): a secured command packet in an ENVELOPE (SMS-PP DOWNLOAD,
 * TS 31.111 7.1.1), with AES ciphering and an AES CMAC checksum, the
 * counter from the clock so that it is higher than any earlier one; the
 * PoR comes back in the response to the ENVELOPE. Also a wrong checksum
 * and a replayed counter, and the same remote APDUs with Triple DES
 * ciphering and the Triple DES CBC MAC (feature ota3des).
 */

#include <string.h>
#include <time.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_des.h"
#include "test.h"

/* the last counter sent, so that each packet has a higher one */
static uint64_t last_cntr;

static uint64_t fresh_cntr(void)
{
	uint64_t c = (uint64_t)time(NULL);

	if (c <= last_cntr)
		c = last_cntr + 1;
	last_cntr = c;
	return c;
}

uint64_t ota_fresh_cntr(void)
{
	return fresh_cntr();
}

size_t ota_envelope_hdr(uint8_t *env, size_t env_size, const char *cmds, uint64_t cntr, uint8_t spi1, uint8_t spi2,
			uint8_t kic, uint8_t kid, bool bad_cc)
{
	static const uint8_t zero_iv[16];
	uint8_t data[160], hdr[16], sec[192], cc[16];
	size_t data_len = hex2bin(data, sizeof(data), cmds), pad, sec_len, cc_len;
	bool cipher = spi1 & 0x04;
	struct ss_aes_ctx aes;
	unsigned int i;

	/* TS 102 225 5.1.1: SPI1 b2b1 '10' cryptographic checksum (8 bytes
	 * of AES CMAC here), b3 ciphering (AES CBC, padded to 16) */
	cc_len = (spi1 & 0x03) == 0x02 ? 8 : 0;
	pad = cipher ? (16 - (6 + cc_len + data_len) % 16) % 16 : 0;
	sec_len = 6 + cc_len + data_len + pad;
	/* one SMS: the user data must fit in 140 bytes */
	if (3 + 10 + sec_len > 140 || env_size < 40 + 140)
		return 0;
	hdr[0] = 0x00;
	hdr[1] = (uint8_t)(8 + sec_len);
	hdr[2] = (uint8_t)(13 + cc_len);
	hdr[3] = spi1;
	hdr[4] = spi2;
	hdr[5] = kic;
	hdr[6] = kid;
	memcpy(hdr + 7, conf.ota_tar, 3);
	for (i = 0; i < 5; i++)
		hdr[10 + i] = (uint8_t)(cntr >> (8 * (4 - i)));
	hdr[15] = (uint8_t)pad;
	memset(sec, 0, sizeof(sec));
	memcpy(sec, hdr + 10, 6);
	memcpy(sec + 6 + cc_len, data, data_len);
	if (cc_len) {
		ss_aes_cmac(cc, conf.ota_kid, 16, hdr, 16, sec + 6 + cc_len, data_len + pad);
		if (bad_cc)
			cc[0] ^= 1;
		memcpy(sec + 6, cc, 8);
	}
	if (cipher) {
		ss_aes_setkey(&aes, conf.ota_kic, 16);
		ss_aes_cbc_encrypt(&aes, zero_iv, sec, sec_len);
		ss_aes_clear(&aes);
	}

	return ota_wrap(env, env_size, hdr, sec, sec_len);
}

/* The ENVELOPE (SMS-PP DOWNLOAD) of a command packet: the first 10 bytes of
 * the header in clear, then the secured part */
size_t ota_wrap(uint8_t *env, size_t env_size, const uint8_t *hdr, const uint8_t *sec, size_t sec_len)
{
	uint8_t ud[240];
	size_t ud_len = 0, env_len;

	if (3 + 10 + sec_len > 140 || env_size < 40 + 140)
		return 0;
	/* user data: UDH with the command packet IEI '70', then the packet */
	ud[ud_len++] = 0x02;
	ud[ud_len++] = 0x70;
	ud[ud_len++] = 0x00;
	memcpy(ud + ud_len, hdr, 10);
	ud_len += 10;
	memcpy(ud + ud_len, sec, sec_len);
	ud_len += sec_len;

	/* ENVELOPE: SMS-PP DOWNLOAD tag, device identities (network to UICC),
	 * address, SMS TPDU: SMS-DELIVER with UDHI, OA, PID '7F', DCS 'F6',
	 * SCTS */
	env_len = hex2bin(env, env_size, "80C20000 00 D1 00 82028381 8605 10426587F9 8B 00");
	env_len += hex2bin(env + env_len, env_size - env_len, "60 03912143 7F F6 62408011934280");
	env[env_len++] = (uint8_t)ud_len;
	memcpy(env + env_len, ud, ud_len);
	env_len += ud_len;
	/* lengths: SMS TPDU, BER-TLV ('81' form above 127), Lc */
	env[19] = (uint8_t)(env_len - 20);
	if (env_len - 7 > 127) {
		memmove(env + 7, env + 6, env_len - 6);
		env[6] = 0x81;
		env_len++;
		env[7] = (uint8_t)(env_len - 8);
	} else {
		env[6] = (uint8_t)(env_len - 7);
	}
	env[4] = (uint8_t)(env_len - 5);
	return env_len;
}

size_t ota_envelope(uint8_t *env, size_t env_size, const char *cmds, uint64_t cntr, uint8_t spi2, bool bad_cc)
{
	uint8_t key = (uint8_t)(conf.ota_key_index << 4 | 0x02);

	return ota_envelope_hdr(env, env_size, cmds, cntr, 0x16, spi2, key, key, bad_cc);
}

/* Send the remote APDUs cmds (hex, concatenated) with SPI1 '16' (ciphered,
 * CC, counter higher) and SPI2 '19' (PoR required, with CC, ciphered, in the
 * SMS-DELIVER-REPORT); the deciphered PoR goes to por[], its length is
 * returned, 0 when there is none */
static size_t ota_send(const char *cmds, uint64_t cntr, bool bad_cc, uint8_t *por, uint16_t *sw_out)
{
	static const uint8_t zero_iv[16];
	uint8_t env[260], cc[16];
	size_t env_len, len;
	struct ss_aes_ctx aes;
	uint16_t sw;

	env_len = ota_envelope(env, sizeof(env), cmds, cntr, 0x19, bad_cc);
	REQUIRE(env_len > 0);
	sw = tx_bin(env, env_len);
	*sw_out = sw;
	/* PoR: response packet '02' '71' 00 CPL, header, ciphered part */
	if (rsp_len < 16 || rsp[0] != 0x02 || rsp[1] != 0x71)
		return 0;
	len = 5u + (size_t)(rsp[3] << 8 | rsp[4]);
	REQUIRE(len == rsp_len && len >= 24 && (len - 9) % 16 == 0);
	memcpy(por, rsp, len);
	/* ciphered from the counter on (TS 102 225 5.2) */
	ss_aes_setkey(&aes, conf.ota_kic, 16);
	ss_aes_cbc_decrypt(&aes, zero_iv, por + 9, len - 9);
	ss_aes_clear(&aes);
	/* checksum over the header and the data after it */
	ss_aes_cmac(cc, conf.ota_kid, 16, por, 16, por + 24, len - 24);
	CHECK(memcmp(cc, por + 16, 8) == 0);
	return len;
}

static void start(void)
{
	/* the terminal profile tells the card that SMS-PP data download is
	 * done by the terminal (TS 31.111 5.2) */
	uint16_t sw = tx("8010 0000 14 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");

	REQUIRE(sw == 0x9000 || (sw >> 8) == 0x91);
}

/* SELECT and READ BINARY of EF.ICCID by RFM: the PoR carries both results */
void t_ota_rfm(void)
{
	uint8_t por[256];
	uint16_t sw;
	size_t n;
	const uint8_t *d;

	start();
	n = ota_send("00A40004023F00 00A40004022FE2 00B000000A", fresh_cntr(), false, por, &sw);
	CHECK(sw == 0x9000 || (sw >> 8) == 0x91);
	REQUIRE(n > 0);
	note("PoR status %02x", por[15]);
	CHECK(por[15] == 0x00);
	/* response data: number of commands, last SW, its data */
	d = por + 24;
	CHECK(d[0] == 3);
	CHECK(d[1] == 0x90 && d[2] == 0x00);
	if (n >= 24 + 3 + 10)
		note("ICCID by RFM %02x%02x%02x...", d[3], d[4], d[5]);
}

void t_ota_bad_cc(void)
{
	uint8_t por[256];
	uint16_t sw;
	size_t n;

	start();
	n = ota_send("00A40004023F00", fresh_cntr(), true, por, &sw);
	/* TS 102 225 5.1.2: '01' RC/CC/DS failed, or no PoR at all */
	if (n)
		CHECK(por[15] == 0x01);
	else
		CHECK(sw == 0x6200 || sw == 0x9000);
}

void t_ota_replay(void)
{
	uint8_t por[256];
	uint16_t sw;
	uint64_t c = fresh_cntr();
	size_t n;

	start();
	n = ota_send("00A40004023F00", c, false, por, &sw);
	REQUIRE(n > 0 && por[15] == 0x00);
	n = ota_send("00A40004023F00", c, false, por, &sw);
	/* '02' CNTR low */
	REQUIRE(n > 0);
	CHECK(por[15] == 0x02);
}

/* The keys byte of the Triple DES key version: algorithm '9' for three
 * keys, '5' for two (TS 102 225 5.1.2) */
static uint8_t des_key_byte(void)
{
	return (uint8_t)(conf.ota_des_key_index << 4 | (conf.ota_des_kic_len == 24 ? 0x09 : 0x05));
}

/* SPI 16 19 with Triple DES: ciphered, CC (CBC MAC), counter higher; PoR
 * ciphered with CC. The deciphered PoR goes to por[], its length is
 * returned, 0 when there is none. */
static size_t ota_send_des(const char *cmds, uint64_t cntr, uint8_t *por, uint16_t *sw_out)
{
	uint8_t data[160], hdr[16], sec[192], env[260], iv[8] = { 0 }, mac[8], key = des_key_byte();
	size_t data_len = hex2bin(data, sizeof(data), cmds), pad, sec_len, env_len, len, mac_len;
	struct ss_tdes_key kic, kid;
	unsigned int i;

	pad = (8 - (6 + 8 + data_len) % 8) % 8;
	sec_len = 6 + 8 + data_len + pad;
	hdr[0] = 0x00;
	hdr[1] = (uint8_t)(8 + sec_len);
	hdr[2] = 13 + 8;
	hdr[3] = 0x16;
	hdr[4] = 0x19;
	hdr[5] = key;
	hdr[6] = key;
	memcpy(hdr + 7, conf.ota_tar, 3);
	for (i = 0; i < 5; i++)
		hdr[10 + i] = (uint8_t)(cntr >> (8 * (4 - i)));
	hdr[15] = (uint8_t)pad;
	memset(sec, 0, sizeof(sec));
	memcpy(sec, hdr + 10, 6);
	memcpy(sec + 14, data, data_len);
	REQUIRE(ss_tdes_setkey(&kic, conf.ota_des_kic, conf.ota_des_kic_len) == 0);
	REQUIRE(ss_tdes_setkey(&kid, conf.ota_des_kid, conf.ota_des_kid_len) == 0);
	/* CBC MAC over CPL to PCNTR, then the data and padding (whole blocks) */
	memcpy(mac, hdr, 8);
	ss_tdes_cbc(&kid, false, iv, mac, 8);
	memcpy(mac, hdr + 8, 8);
	ss_tdes_cbc(&kid, false, iv, mac, 8);
	for (i = 0; i < data_len + pad; i += 8) {
		memcpy(mac, sec + 14 + i, 8);
		ss_tdes_cbc(&kid, false, iv, mac, 8);
	}
	memcpy(sec + 6, iv, 8);
	memset(iv, 0, sizeof(iv));
	ss_tdes_cbc(&kic, false, iv, sec, sec_len);
	env_len = ota_wrap(env, sizeof(env), hdr, sec, sec_len);
	REQUIRE(env_len > 0);
	*sw_out = tx_bin(env, env_len);
	if (rsp_len < 16 || rsp[0] != 0x02 || rsp[1] != 0x71) {
		ss_tdes_wipe(&kic);
		ss_tdes_wipe(&kid);
		return 0;
	}
	len = 5u + (size_t)(rsp[3] << 8 | rsp[4]);
	REQUIRE(len == rsp_len && len >= 24 && (len - 9) % 8 == 0);
	memcpy(por, rsp, len);
	memset(iv, 0, sizeof(iv));
	ss_tdes_cbc(&kic, true, iv, por + 9, len - 9);
	/* CC over the header (16) and the data after the CC */
	memset(iv, 0, sizeof(iv));
	mac_len = len - 24;
	memcpy(mac, por, 8);
	ss_tdes_cbc(&kid, false, iv, mac, 8);
	memcpy(mac, por + 8, 8);
	ss_tdes_cbc(&kid, false, iv, mac, 8);
	for (i = 0; i < mac_len; i += 8) {
		memset(mac, 0, 8);
		memcpy(mac, por + 24 + i, mac_len - i < 8 ? mac_len - i : 8);
		ss_tdes_cbc(&kid, false, iv, mac, 8);
	}
	CHECK(memcmp(iv, por + 16, 8) == 0);
	ss_tdes_wipe(&kic);
	ss_tdes_wipe(&kid);
	return len;
}

/* RFM with Triple DES: SELECT and READ BINARY of EF.ICCID */
void t_ota_3des(void)
{
	uint8_t por[256];
	uint16_t sw;
	size_t n;

	if (conf.ota_des_kic_len != 16 && conf.ota_des_kic_len != 24)
		skip("no Triple DES keys (ota_des_kic, ota_des_kid)");
	start();
	n = ota_send_des("00A40004023F00 00A40004022FE2 00B000000A", fresh_cntr(), por, &sw);
	CHECK(sw == 0x9000 || (sw >> 8) == 0x91);
	REQUIRE(n > 0);
	note("PoR status %02x", por[15]);
	CHECK(por[15] == 0x00);
	CHECK(por[24] == 3 && por[25] == 0x90 && por[26] == 0x00);
}
