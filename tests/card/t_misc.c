/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Card application toolkit start-up (3GPP TS 31.111 5, 6.6), SUSPEND UICC
 * (ETSI TS 102 221 11.1.22), GlobalPlatform SCP03 (GP Card Specification
 * v2.3 Amendment D) and SCP02 (annex E, option '35'), and CREATE FILE /
 * DELETE FILE (ETSI TS 102 222).
 */

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_des.h"
#include "test.h"

/* --------------------------------------------------------------- CAT */

/* TERMINAL RESPONSE to the proactive command in rsp: command details
 * echoed, device identities ME to UICC, result '00' or '30' (beyond the
 * terminal's capabilities) for commands that need more than a result */
static uint16_t terminal_response(void)
{
	const uint8_t *cmd, *det;
	uint8_t tr[5 + 16] = { 0x80, 0x14, 0x00, 0x00, 12 };
	size_t n, dn;
	uint8_t type;

	REQUIRE((cmd = tlv_find(rsp, rsp_len, 0xD0, &n)) != NULL);
	det = tlv_find(cmd, n, 0x81, &dn);
	if (!det)
		det = tlv_find(cmd, n, 0x01, &dn);
	REQUIRE(det && dn == 3);
	type = det[1];
	note("proactive command %02x", type);
	tr[5] = 0x81;
	tr[6] = 3;
	memcpy(tr + 7, det, 3);
	memcpy(tr + 10, "\x82\x02\x82\x81\x83\x01", 6);
	switch (type) {
	case 0x05: /* SET UP EVENT LIST */
	case 0x03: /* POLL INTERVAL... answered with the interval below */
	case 0x04: /* POLLING OFF */
	case 0x21: /* DISPLAY TEXT */
	case 0x25: /* SET UP MENU */
	case 0x28: /* SET UP IDLE MODE TEXT */
	case 0x01: /* REFRESH */
		tr[16] = 0x00;
		break;
	default:
		tr[16] = 0x30;
		break;
	}
	if (type == 0x03) {
		const uint8_t *d = tlv_find(cmd, n, 0x84, &dn);

		if (d && dn == 2) {
			tr[4] = 16;
			tr[17] = 0x84;
			tr[18] = 2;
			tr[19] = d[0];
			tr[20] = d[1];
			return tx_bin(tr, 21);
		}
	}
	return tx_bin(tr, 17);
}

void t_cat_profile(void)
{
	uint16_t sw = tx("8010 0000 14 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
	int rounds = 0;

	REQUIRE(sw == 0x9000 || (sw >> 8) == 0x91);
	while ((sw >> 8) == 0x91 && rounds++ < 16) {
		REQUIRE(tx("8012 0000 %02X", sw & 0xFF) == 0x9000);
		CHECK(rsp_len == (sw & 0xFF));
		sw = terminal_response();
		CHECK(sw == 0x9000 || (sw >> 8) == 0x91);
	}
	CHECK(sw == 0x9000);
	/* STATUS still answers: no proactive command left */
	CHECK_SW(tx("80F2 0000 00"), 0x9000);
}

/* ------------------------------------------------------------ SUSPEND */

void t_suspend(void)
{
	uint8_t token[8], atr[40];
	size_t l = sizeof(atr);
	uint16_t sw;

	/* minimum 1 minute, maximum 255 minutes (time unit '01') */
	sw = tx("8076 0000 04 0101 01FF");
	if (sw == 0x6D00 || sw == 0x6E00)
		skip("no SUSPEND UICC");
	REQUIRE(sw == 0x9000 && rsp_len == 10);
	memcpy(token, rsp + 2, 8);
	note("suspended for %02x %02x", rsp[0], rsp[1]);
	/* power off, power on, RESUME with the token */
	REQUIRE(card_reset(the_card, atr, &l) == 0);
	CHECK_SW(tx("8076 0100 08 %02X%02X%02X%02X%02X%02X%02X%02X", token[0], token[1], token[2], token[3], token[4],
		    token[5], token[6], token[7]),
		 0x9000);
	/* the token is used up */
	REQUIRE(card_reset(the_card, atr, &l) == 0);
	CHECK(tx("8076 0100 08 %02X%02X%02X%02X%02X%02X%02X%02X", token[0], token[1], token[2], token[3], token[4],
		 token[5], token[6], token[7]) != 0x9000);
}

/* ------------------------------------------------------------- SCP03 */

/* KDF of SCP03 (Amendment D 6.2.1, NIST SP 800-108 counter mode with CMAC) */
static void scp03_kdf(uint8_t *out, size_t out_bits, const uint8_t key[16], uint8_t constant, const uint8_t ctx[16])
{
	uint8_t data[32], block[16];
	size_t done = 0;
	uint8_t i;

	for (i = 1; done < out_bits / 8; i++) {
		memset(data, 0, 11);
		data[11] = constant;
		data[12] = 0x00;
		data[13] = (uint8_t)(out_bits >> 8);
		data[14] = (uint8_t)out_bits;
		data[15] = i;
		memcpy(data + 16, ctx, 16);
		ss_aes_cmac(block, key, 16, data, sizeof(data), NULL, 0);
		memcpy(out + done, block, out_bits / 8 - done < 16 ? out_bits / 8 - done : 16);
		done += 16;
	}
}

void t_scp03(void)
{
	uint8_t host[8], ctx[16], s_enc[16], s_mac[16], crypt[8], chain[16], mac_in[16 + 5 + 8 + 2], ea[13];
	uint8_t cmd[5 + 16];
	unsigned int seed = (unsigned int)time(NULL);
	int i;

	for (i = 0; i < 8; i++)
		host[i] = (uint8_t)rand_r(&seed);
	/* the ISD */
	{
		uint8_t sel[5 + 16] = { 0x00, 0xA4, 0x04, 0x00, (uint8_t)conf.isd_aid_len };

		memcpy(sel + 5, conf.isd_aid, conf.isd_aid_len);
		sel[5 + conf.isd_aid_len] = 0x00;
		REQUIRE(tx_bin(sel, 6 + conf.isd_aid_len) == 0x9000);
	}
	/* INITIALIZE UPDATE */
	memcpy(cmd, "\x80\x50\x00\x00\x08", 5);
	cmd[2] = conf.scp03_kvn;
	memcpy(cmd + 5, host, 8);
	cmd[13] = 0x00;
	REQUIRE(tx_bin(cmd, 14) == 0x9000);
	REQUIRE(rsp_len >= 29 && rsp[10] == conf.scp03_kvn && rsp[11] == 0x03);
	memcpy(ctx, host, 8);
	memcpy(ctx + 8, rsp + 13, 8);
	scp03_kdf(s_enc, 128, conf.scp03_enc, 0x04, ctx);
	scp03_kdf(s_mac, 128, conf.scp03_mac, 0x06, ctx);
	/* card cryptogram, then the host's */
	scp03_kdf(crypt, 64, s_mac, 0x00, ctx);
	CHECK(memcmp(crypt, rsp + 21, 8) == 0);
	scp03_kdf(crypt, 64, s_mac, 0x01, ctx);

	/* EXTERNAL AUTHENTICATE at security level '01' (C-MAC) */
	memset(chain, 0, 16);
	memcpy(ea, "\x84\x82\x01\x00\x10", 5);
	memcpy(ea + 5, crypt, 8);
	memcpy(mac_in, chain, 16);
	memcpy(mac_in + 16, ea, 13);
	ss_aes_cmac(chain, s_mac, 16, mac_in, 16 + 13, NULL, 0);
	memcpy(cmd, ea, 13);
	memcpy(cmd + 13, chain, 8);
	CHECK_SW(tx_bin(cmd, 21), 0x9000);

	/* GET STATUS of the ISD with C-MAC */
	memcpy(ea, "\x84\xF2\x80\x02\x0A\x4F\x00", 7);
	memcpy(mac_in, chain, 16);
	memcpy(mac_in + 16, ea, 7);
	ss_aes_cmac(chain, s_mac, 16, mac_in, 16 + 7, NULL, 0);
	memcpy(cmd, ea, 7);
	memcpy(cmd + 7, chain, 8);
	cmd[15] = 0x00;
	CHECK_SW(tx_bin(cmd, 16), 0x9000);
	/* a wrong C-MAC ends the session */
	cmd[14] ^= 1;
	CHECK(tx_bin(cmd, 16) != 0x9000);
	(void)s_enc;
}

/* ------------------------------------------------------------- SCP02 */

/* Session key: Triple DES CBC of constant || sequence counter || '00'... */
static void scp02_derive(uint8_t out[16], const uint8_t key[16], uint16_t constant, const uint8_t seq[2])
{
	struct ss_tdes_key ks;
	uint8_t iv[8] = { 0 };

	memset(out, 0, 16);
	out[0] = (uint8_t)(constant >> 8);
	out[1] = (uint8_t)constant;
	memcpy(out + 2, seq, 2);
	ss_tdes_setkey(&ks, key, 16);
	ss_tdes_cbc(&ks, false, iv, out, 16);
	ss_tdes_wipe(&ks);
}

/* Single DES plus final Triple DES MAC of msg padded with '80' '00'... */
static void scp02_mac(uint8_t out[8], const uint8_t key[16], const uint8_t icv[8], const uint8_t *msg, size_t len)
{
	struct ss_des_key k1;
	struct ss_tdes_key k12;
	uint8_t m[64] = { 0 }, chain[8];
	size_t padded = (len / 8 + 1) * 8, i, j;

	REQUIRE(padded <= sizeof(m));
	memcpy(m, msg, len);
	m[len] = 0x80;
	ss_des_setkey(&k1, key);
	ss_tdes_setkey(&k12, key, 16);
	memcpy(chain, icv, 8);
	for (i = 0; i < padded; i += 8) {
		for (j = 0; j < 8; j++)
			chain[j] ^= m[i + j];
		if (i + 8 < padded)
			ss_des_block(&k1, false, chain, chain);
		else
			ss_tdes_block(&k12, false, chain, chain);
	}
	memcpy(out, chain, 8);
	ss_tdes_wipe(&k12);
}

/* Full Triple DES MAC of 16 bytes padded with a block '80 00...' */
static void scp02_cryptogram(uint8_t out[8], const uint8_t key[16], const uint8_t data[16])
{
	struct ss_tdes_key ks;
	uint8_t buf[24] = { 0 }, iv[8] = { 0 };

	memcpy(buf, data, 16);
	buf[16] = 0x80;
	ss_tdes_setkey(&ks, key, 16);
	ss_tdes_cbc(&ks, false, iv, buf, 24);
	memcpy(out, iv, 8);
	ss_tdes_wipe(&ks);
}

void t_scp02(void)
{
	uint8_t host[8], s_enc[16], c_mac[16], block[16], crypt[8], icv[8], ea[13], cmd[32], seq[2], card[6];
	unsigned int seed = (unsigned int)time(NULL) ^ 0x5a5a;
	struct ss_des_key k1;
	int i;

	if (!conf.have_scp02)
		skip("no SCP02 keys in the description");
	for (i = 0; i < 8; i++)
		host[i] = (uint8_t)rand_r(&seed);
	{
		uint8_t sel[5 + 16] = { 0x00, 0xA4, 0x04, 0x00, (uint8_t)conf.isd_aid_len };

		memcpy(sel + 5, conf.isd_aid, conf.isd_aid_len);
		sel[5 + conf.isd_aid_len] = 0x00;
		REQUIRE(tx_bin(sel, 6 + conf.isd_aid_len) == 0x9000);
	}
	/* INITIALIZE UPDATE: diversification data, KVN, '02', sequence
	 * counter, card challenge, card cryptogram */
	memcpy(cmd, "\x80\x50\x00\x00\x08", 5);
	cmd[2] = conf.scp02_kvn;
	memcpy(cmd + 5, host, 8);
	cmd[13] = 0x00;
	REQUIRE(tx_bin(cmd, 14) == 0x9000);
	REQUIRE(rsp_len >= 28 && rsp[11] == 0x02);
	note("KVN %02x, sequence counter %02x%02x", rsp[10], rsp[12], rsp[13]);
	memcpy(seq, rsp + 12, 2);
	memcpy(card, rsp + 14, 6);
	scp02_derive(s_enc, conf.scp02_enc, 0x0182, seq);
	scp02_derive(c_mac, conf.scp02_mac, 0x0101, seq);
	memcpy(block, host, 8);
	memcpy(block + 8, seq, 2);
	memcpy(block + 10, card, 6);
	scp02_cryptogram(crypt, s_enc, block);
	CHECK(memcmp(crypt, rsp + 20, 8) == 0);
	memcpy(block, seq, 2);
	memcpy(block + 2, card, 6);
	memcpy(block + 8, host, 8);
	scp02_cryptogram(crypt, s_enc, block);

	/* EXTERNAL AUTHENTICATE at security level '01', C-MAC from a zero ICV */
	memcpy(ea, "\x84\x82\x01\x00\x10", 5);
	memcpy(ea + 5, crypt, 8);
	memset(icv, 0, 8);
	scp02_mac(icv, c_mac, icv, ea, 13);
	memcpy(cmd, ea, 13);
	memcpy(cmd + 13, icv, 8);
	CHECK_SW(tx_bin(cmd, 21), 0x9000);

	/* GET STATUS of the ISD with C-MAC; the ICV is the last C-MAC under
	 * single DES with the first half of the C-MAC key */
	ss_des_setkey(&k1, c_mac);
	ss_des_block(&k1, false, icv, icv);
	memcpy(ea, "\x84\xF2\x80\x02\x0A\x4F\x00", 7);
	scp02_mac(icv, c_mac, icv, ea, 7);
	memcpy(cmd, ea, 7);
	memcpy(cmd + 7, icv, 8);
	cmd[15] = 0x00;
	CHECK_SW(tx_bin(cmd, 16), 0x9000);
	/* a wrong C-MAC ends the session */
	cmd[14] ^= 1;
	CHECK(tx_bin(cmd, 16) != 0x9000);
	(void)s_enc;
}

/* An SCP02 session of the ISD at security level sl; false when the card
 * refuses the level. The C-MAC and R-MAC session keys and the ICVs come
 * back (the R-MAC chain starts with the C-MAC of EXTERNAL AUTHENTICATE). */
static bool scp02_open(uint8_t sl, uint8_t c_mac[16], uint8_t r_mac[16], uint8_t icv[8])
{
	uint8_t host[8], s_enc[16], block[16], crypt[8], ea[13], cmd[32], seq[2], card[6];
	unsigned int seed = (unsigned int)time(NULL) ^ sl;
	uint8_t sel[5 + 16] = { 0x00, 0xA4, 0x04, 0x00, (uint8_t)conf.isd_aid_len };
	uint16_t sw;
	int i;

	for (i = 0; i < 8; i++)
		host[i] = (uint8_t)rand_r(&seed);
	memcpy(sel + 5, conf.isd_aid, conf.isd_aid_len);
	sel[5 + conf.isd_aid_len] = 0x00;
	REQUIRE(tx_bin(sel, 6 + conf.isd_aid_len) == 0x9000);
	memcpy(cmd, "\x80\x50\x00\x00\x08", 5);
	cmd[2] = conf.scp02_kvn;
	memcpy(cmd + 5, host, 8);
	cmd[13] = 0x00;
	REQUIRE(tx_bin(cmd, 14) == 0x9000 && rsp_len >= 28 && rsp[11] == 0x02);
	memcpy(seq, rsp + 12, 2);
	memcpy(card, rsp + 14, 6);
	scp02_derive(s_enc, conf.scp02_enc, 0x0182, seq);
	scp02_derive(c_mac, conf.scp02_mac, 0x0101, seq);
	scp02_derive(r_mac, conf.scp02_mac, 0x0102, seq);
	memcpy(block, seq, 2);
	memcpy(block + 2, card, 6);
	memcpy(block + 8, host, 8);
	scp02_cryptogram(crypt, s_enc, block);
	memcpy(ea, "\x84\x82\x00\x00\x10", 5);
	ea[2] = sl;
	memcpy(ea + 5, crypt, 8);
	memset(icv, 0, 8);
	scp02_mac(icv, c_mac, icv, ea, 13);
	memcpy(cmd, ea, 13);
	memcpy(cmd + 13, icv, 8);
	sw = tx_bin(cmd, 21);
	return sw == 0x9000;
}

/* a command with C-MAC: the ICV is the last C-MAC under single DES */
static uint16_t scp02_send(const uint8_t c_mac[16], uint8_t icv[8], const uint8_t *hdr4, const uint8_t *data, size_t lc)
{
	struct ss_des_key k1;
	uint8_t cmd[64];

	REQUIRE(lc + 14 <= sizeof(cmd));
	ss_des_setkey(&k1, c_mac);
	ss_des_block(&k1, false, icv, icv);
	memcpy(cmd, hdr4, 4);
	cmd[0] |= 0x04;
	cmd[4] = (uint8_t)(lc + 8);
	memcpy(cmd + 5, data, lc);
	scp02_mac(icv, c_mac, icv, cmd, 5 + lc);
	memcpy(cmd + 5 + lc, icv, 8);
	cmd[13 + lc] = 0x00;
	return tx_bin(cmd, 14 + lc);
}

/* the R-MAC of a command (stripped header, Lc, clear data) and its
 * response (Li, data, SW), from the last R-MAC (GP 2.3.1 E.4.5) */
static void scp02_rmac(uint8_t r_icv[8], const uint8_t r_mac[16], const uint8_t *hdr4, const uint8_t *data, size_t lc,
		       const uint8_t *r, size_t rl, uint16_t sw)
{
	uint8_t m[5 + 32 + 1 + 64 + 2];
	size_t n = 0;

	REQUIRE(lc <= 32 && rl <= 64);
	m[n++] = (uint8_t)(hdr4[0] & 0x80);
	memcpy(m + n, hdr4 + 1, 3);
	n += 3;
	m[n++] = (uint8_t)lc;
	memcpy(m + n, data, lc);
	n += lc;
	m[n++] = (uint8_t)rl;
	memcpy(m + n, r, rl);
	n += rl;
	m[n++] = (uint8_t)(sw >> 8);
	m[n++] = (uint8_t)sw;
	scp02_mac(r_icv, r_mac, r_icv, m, n);
}

/* R-MAC of SCP02: from EXTERNAL AUTHENTICATE ('11') in each response, and a
 * session of BEGIN and END R-MAC SESSION; skipped when the card has no R-MAC */
void t_scp02_rmac(void)
{
	static const uint8_t get_status[4] = { 0x80, 0xF2, 0x80, 0x02 }, begin[4] = { 0x80, 0x7A, 0x00, 0x01 },
			     end[4] = { 0x80, 0x78, 0x00, 0x03 };
	static const uint8_t q[2] = { 0x4F, 0x00 }, chal[5] = { 0x04, 0x01, 0x02, 0x03, 0x04 };
	uint8_t c_mac[16], r_mac[16], icv[8], r_icv[8], data[64];
	size_t n;

	if (!conf.have_scp02)
		skip("no SCP02 keys in the description");
	if (!scp02_open(0x11, c_mac, r_mac, icv))
		skip("no R-MAC (EXTERNAL AUTHENTICATE '11' refused)");
	memcpy(r_icv, icv, 8);
	CHECK_SW(scp02_send(c_mac, icv, get_status, q, sizeof(q)), 0x9000);
	REQUIRE(rsp_len > 8);
	n = rsp_len - 8;
	memcpy(data, rsp, n);
	scp02_rmac(r_icv, r_mac, get_status, q, sizeof(q), data, n, 0x9000);
	CHECK(memcmp(rsp + n, r_icv, 8) == 0);

	/* an R-MAC session from BEGIN R-MAC SESSION '00': the R-MAC only in the
	 * answer to END R-MAC SESSION */
	REQUIRE(scp02_open(0x01, c_mac, r_mac, icv));
	memcpy(r_icv, icv, 8);
	CHECK_SW(scp02_send(c_mac, icv, begin, chal, sizeof(chal)), 0x9000);
	scp02_rmac(r_icv, r_mac, begin, chal, sizeof(chal), NULL, 0, 0x9000);
	CHECK_SW(scp02_send(c_mac, icv, get_status, q, sizeof(q)), 0x9000);
	scp02_rmac(r_icv, r_mac, get_status, q, sizeof(q), rsp, rsp_len, 0x9000);
	CHECK_SW(scp02_send(c_mac, icv, end, NULL, 0), 0x9000);
	CHECK(rsp_len == 8 && memcmp(rsp, r_icv, 8) == 0);
}

/* -------------------------------------------------- CREATE / DELETE */

void t_create_delete(void)
{
	uint16_t sw;

	if (!conf.have_create_arr)
		skip("no create_arr in the description");
	select_mf();
	verify_adm();
	/* a transparent EF '2FFE' of 16 bytes, access rules by reference to
	 * EF.ARR record of the description */
	if (tx("00A4 0004 02 2FFE 00") == 0x9000)
		CHECK_SW(tx("00E4 0000 02 2FFE"), 0x9000);
	select_mf();
	sw = tx("00E0 0000 %02X 62 %02X 8202 4121 83022FFE 8A0105 8B03%02X%02X%02X 800200 10 8800", 0x18, 0x16,
		conf.create_arr[0], conf.create_arr[1], conf.create_arr[2]);
	/* the access rules of the MF decide whether ADM may create */
	if (sw == 0x6982)
		skip("CREATE FILE in the MF not allowed with ADM");
	CHECK_SW(sw, 0x9000);
	REQUIRE(tx("00A4 0004 02 2FFE 00") == 0x9000);
	CHECK_SW(tx("00D6 0000 04 01020304"), 0x9000);
	CHECK_SW(tx("00B0 0000 04"), 0x9000);
	CHECK(rsp_len == 4 && !memcmp(rsp, "\x01\x02\x03\x04", 4));
	select_mf();
	CHECK_SW(tx("00E4 0000 02 2FFE"), 0x9000);
	CHECK_SW(tx("00A4 0004 02 2FFE 00"), 0x6A82);
}
