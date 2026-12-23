/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Remote file management over SMS-PP (ETSI TS 102 225, TS 102 226, 3GPP
 * TS 31.115): a secured command packet in an ENVELOPE (SMS-PP DOWNLOAD,
 * TS 31.111 7.1.1), with AES ciphering and an AES CMAC checksum, the
 * counter from the clock so that it is higher than any earlier one; the
 * PoR comes back in the response to the ENVELOPE. Also a wrong checksum
 * and a replayed counter, and the same remote APDUs with Triple DES
 * ciphering and the Triple DES CBC MAC (feature ota3des). The expanded
 * format with definite and indefinite length coding (feature expanded),
 * and remote application management on the ISD: GET STATUS in the
 * expanded and the compact format (feature ram). With feature ota_usim the
 * RFM TAR is bound to ADF.USIM. Script Chaining '11' with card resets
 * between the scripts (feature chain_reset).
 */

#include <stdio.h>
#include <string.h>
#include <time.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_des.h"
#include "test.h"

/* the last counter sent, so that each packet has a higher one */
static uint64_t last_cntr;
/* TAR of the next packets when not conf.ota_tar */
static const uint8_t *tar_override;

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
	memcpy(hdr + 7, tar_override ? tar_override : conf.ota_tar, 3);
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

/* Triple DES keys of a TAR */
struct des_keys {
	const uint8_t *tar;
	const uint8_t *kic, *kid;
	size_t kic_len, kid_len;
	uint8_t key_byte;
};

/* SPI 16 19 with Triple DES: ciphered, CC (CBC MAC), counter higher; PoR
 * ciphered with CC. The deciphered PoR goes to por[], its length is
 * returned, 0 when there is none. */
static size_t ota_send_des_keys(const struct des_keys *k, const char *cmds, uint64_t cntr, uint8_t *por,
				uint16_t *sw_out)
{
	uint8_t data[160], hdr[16], sec[192], env[260], iv[8] = { 0 }, mac[8], key = k->key_byte;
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
	memcpy(hdr + 7, k->tar, 3);
	for (i = 0; i < 5; i++)
		hdr[10 + i] = (uint8_t)(cntr >> (8 * (4 - i)));
	hdr[15] = (uint8_t)pad;
	memset(sec, 0, sizeof(sec));
	memcpy(sec, hdr + 10, 6);
	memcpy(sec + 14, data, data_len);
	REQUIRE(ss_tdes_setkey(&kic, k->kic, k->kic_len) == 0);
	REQUIRE(ss_tdes_setkey(&kid, k->kid, k->kid_len) == 0);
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

static size_t ota_send_des(const char *cmds, uint64_t cntr, uint8_t *por, uint16_t *sw_out)
{
	struct des_keys k = {
		.tar = conf.ota_tar,
		.kic = conf.ota_des_kic,
		.kic_len = conf.ota_des_kic_len,
		.kid = conf.ota_des_kid,
		.kid_len = conf.ota_des_kid_len,
		.key_byte = des_key_byte(),
	};

	return ota_send_des_keys(&k, cmds, cntr, por, sw_out);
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

/* EF.ICCID as stored: the ICCID digits swapped in pairs (TS 102 221 13.2) */
static size_t iccid_stored(uint8_t *out)
{
	size_t n = strlen(conf.iccid), i;

	memset(out, 0xFF, 10);
	for (i = 0; i < n && i < 20; i++) {
		uint8_t d = (uint8_t)(conf.iccid[i] - '0');

		if (i % 2)
			out[i / 2] = (uint8_t)((out[i / 2] & 0x0F) | d << 4);
		else
			out[i / 2] = (uint8_t)(0xF0 | d);
	}
	return 10;
}

/* The expanded format (TS 102 226 5.2): SELECT MF, SELECT and READ BINARY
 * of EF.ICCID; the response has the number of command TLVs and, with the
 * definite coding, only the R-APDU of the READ BINARY (Le present), with
 * the indefinite coding all three */
void t_ota_expanded(void)
{
	static const char *const sel = "2207 00A4000C023F00 2207 00A4000C022FE2 2205 00B000000A";
	uint8_t por[256], iccid[10], want[32];
	char script[128];
	uint16_t sw;
	size_t n, want_len;

	start();
	if (conf.have_ota_exp_tar)
		tar_override = conf.ota_exp_tar;
	iccid_stored(iccid);

	/* definite: AB 11 80 01 03 23 0C ICCID 9000 */
	snprintf(script, sizeof(script), "AA 19 %s", sel);
	n = ota_send(script, fresh_cntr(), false, por, &sw);
	CHECK(sw == 0x9000 || (sw >> 8) == 0x91);
	REQUIRE(n > 0);
	note("PoR status %02x", por[15]);
	CHECK(por[15] == 0x00);
	want_len = hex2bin(want, sizeof(want), "AB 11 80 01 03 23 0C");
	memcpy(want + want_len, iccid, 10);
	want_len += 10;
	want[want_len++] = 0x90;
	want[want_len++] = 0x00;
	CHECK(n >= 24 + want_len && memcmp(por + 24, want, want_len) == 0);

	/* indefinite: AF 80 23 02 9000 23 02 9000 23 0C ICCID 9000 00 00 */
	snprintf(script, sizeof(script), "AE 80 %s 0000", sel);
	n = ota_send(script, fresh_cntr(), false, por, &sw);
	REQUIRE(n > 0);
	CHECK(por[15] == 0x00);
	want_len = hex2bin(want, sizeof(want), "AF 80 2302 9000 2302 9000 23 0C");
	memcpy(want + want_len, iccid, 10);
	want_len += 10;
	want_len += hex2bin(want + want_len, sizeof(want) - want_len, "9000 0000");
	CHECK(n >= 24 + want_len && memcmp(por + 24, want, want_len) == 0);

	/* an unknown tag: Bad format TLV, error type '01' */
	n = ota_send("AA 02 9900", fresh_cntr(), false, por, &sw);
	REQUIRE(n > 0);
	want_len = hex2bin(want, sizeof(want), "AB 06 80 01 01 90 01 01");
	CHECK(n >= 24 + want_len && memcmp(por + 24, want, want_len) == 0);
	tar_override = NULL;
}

/* Script Chaining '11' (TS 102 226 5.2.1.4): the first script selects
 * EF.ICCID, the next ones, each after a card reset, read it without a
 * SELECT; after the last script the chain is gone, and a chain begun with
 * '01' does not survive a reset (Script Chaining Response '01') */
void t_ota_chain_reset(void)
{
	uint8_t por[256], iccid[10], want[32], atr[64];
	size_t n, want_len, l = sizeof(atr);
	uint16_t sw;

	start();
	if (conf.have_ota_exp_tar)
		tar_override = conf.ota_exp_tar;
	iccid_stored(iccid);

	n = ota_send("AA 15 830111 2207 00A4000C023F00 2207 00A4000C022FE2", fresh_cntr(), false, por, &sw);
	REQUIRE(n > 0);
	CHECK(por[15] == 0x00);
	want_len = hex2bin(want, sizeof(want), "AB 07 80 01 03 23 02 9000");
	/* Script Chaining Response: '02' not supported, '03' unable */
	if (n >= 24 + 8 && por[24 + 5] == 0x83) {
		tar_override = NULL;
		skip("no Script Chaining across a reset");
	}
	REQUIRE(n >= 24 + want_len && memcmp(por + 24, want, want_len) == 0);

	/* after a reset: more scripts follow */
	REQUIRE(card_reset(the_card, atr, &l) == 0);
	start();
	n = ota_send("AA 0A 830102 2205 00B000000A", fresh_cntr(), false, por, &sw);
	REQUIRE(n > 0);
	want_len = hex2bin(want, sizeof(want), "AB 11 80 01 02 23 0C");
	memcpy(want + want_len, iccid, 10);
	want_len += 10;
	want_len += hex2bin(want + want_len, sizeof(want) - want_len, "9000");
	CHECK(n >= 24 + want_len && memcmp(por + 24, want, want_len) == 0);

	/* after another reset: the last script */
	l = sizeof(atr);
	REQUIRE(card_reset(the_card, atr, &l) == 0);
	start();
	n = ota_send("AA 0A 830103 2205 00B000000A", fresh_cntr(), false, por, &sw);
	REQUIRE(n > 0);
	CHECK(n >= 24 + want_len && memcmp(por + 24, want, want_len) == 0);

	/* the chain has ended */
	n = ota_send("AA 0A 830103 2205 00B000000A", fresh_cntr(), false, por, &sw);
	REQUIRE(n > 0);
	want_len = hex2bin(want, sizeof(want), "AB 06 80 01 01 83 01 01");
	CHECK(n >= 24 + want_len && memcmp(por + 24, want, want_len) == 0);

	/* '01' ends with a reset */
	n = ota_send("AA 15 830101 2207 00A4000C023F00 2207 00A4000C022FE2", fresh_cntr(), false, por, &sw);
	REQUIRE(n > 0);
	l = sizeof(atr);
	REQUIRE(card_reset(the_card, atr, &l) == 0);
	start();
	n = ota_send("AA 0A 830103 2205 00B000000A", fresh_cntr(), false, por, &sw);
	REQUIRE(n > 0);
	CHECK(n >= 24 + want_len && memcmp(por + 24, want, want_len) == 0);
	tar_override = NULL;
}

/* Remote application management on the ISD: GET STATUS of the ISD in the
 * expanded format (case 4 with Le) and in the compact format (GET RESPONSE
 * after '61 xx'); the entry is template 'E3' with the ISD's AID */
void t_ota_ram(void)
{
	struct des_keys k = {
		.tar = conf.ram_tar,
		.kic = conf.ram_kic,
		.kic_len = conf.ram_kic_len,
		.kid = conf.ram_kid,
		.kid_len = conf.ram_kid_len,
		.key_byte = (uint8_t)(conf.ram_key_index << 4 | (conf.ram_kic_len == 24 ? 0x09 : 0x05)),
	};
	uint8_t por[256];
	char script[64];
	uint16_t sw;
	size_t n;
	const uint8_t *d;

	if ((conf.ram_kic_len != 16 && conf.ram_kic_len != 24) || (conf.ram_kid_len != 16 && conf.ram_kid_len != 24))
		skip("no RAM keys (ram_kic, ram_kid)");
	start();

	n = ota_send_des_keys(&k, "AA 0A 2208 80F28002024F0000", fresh_cntr(), por, &sw);
	CHECK(sw == 0x9000 || (sw >> 8) == 0x91);
	REQUIRE(n > 0);
	note("PoR status %02x", por[15]);
	REQUIRE(por[15] == 0x00);
	/* AB L 80 01 01 23 L E3 L 4F len AID ... 90 00 */
	d = por + 24;
	CHECK(d[0] == 0xAB && d[2] == 0x80 && d[3] == 0x01 && d[4] == 0x01 && d[5] == 0x23);
	CHECK(d[7] == 0xE3 && d[9] == 0x4F && d[10] == conf.isd_aid_len &&
	      memcmp(d + 11, conf.isd_aid, conf.isd_aid_len) == 0);
	CHECK(d[6] >= 2 && d[6 + d[6] - 1] == 0x90 && d[6 + d[6]] == 0x00);

	/* compact: the response bytes '61 xx', then GET RESPONSE */
	n = ota_send_des_keys(&k, "80F28002024F00", fresh_cntr(), por, &sw);
	REQUIRE(n > 0 && por[15] == 0x00);
	d = por + 24;
	CHECK(d[0] == 1 && d[1] == 0x61);
	snprintf(script, sizeof(script), "80F28002024F00 00C00000%02X", d[2]);
	n = ota_send_des_keys(&k, script, fresh_cntr(), por, &sw);
	REQUIRE(n > 0 && por[15] == 0x00);
	d = por + 24;
	CHECK(d[0] == 2 && d[1] == 0x90 && d[2] == 0x00 && d[3] == 0xE3 && d[5] == 0x4F);
}

/* The TAR of RFM is bound to ADF.USIM (TS 102 226 7.3): the ADF is selected
 * at the start of the command session, so EF.IMSI is selected without a
 * path, and READ BINARY gives the IMSI of the description */
void t_ota_usim(void)
{
	uint8_t por[256];
	char digits[17];
	const uint8_t *imsi;
	size_t n, i, d = 0;
	uint16_t sw;

	start();
	n = ota_send("00A4000C026F07 00B0000009", fresh_cntr(), false, por, &sw);
	REQUIRE(n > 0);
	note("PoR status %02x", por[15]);
	REQUIRE(por[15] == 0x00);
	/* number of commands, SW, data */
	CHECK(por[24] == 2 && por[25] == 0x90 && por[26] == 0x00);
	REQUIRE(n >= 24 + 3 + 9);
	imsi = por + 27;
	for (i = 1; i <= imsi[0] && i < 9; i++) {
		if (i > 1 && (imsi[i] & 0x0F) != 0x0F)
			digits[d++] = (char)('0' + (imsi[i] & 0x0F));
		if ((imsi[i] >> 4) != 0x0F)
			digits[d++] = (char)('0' + (imsi[i] >> 4));
	}
	digits[d] = 0;
	note("IMSI by RFM %s", digits);
	if (conf.imsi[0])
		CHECK(strcmp(digits, conf.imsi) == 0);
}
