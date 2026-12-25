/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The SIM (3GPP TS 51.011) on the GSM interface of the card (class 'A0'),
 * for a card with the feature gsm:
 *
 * - gsm_files: SELECT of DF_GSM '7F20' with the response of 9.2.1 fetched
 *   by GET RESPONSE after '9FXX', CHV1 by VERIFY CHV when it is enabled,
 *   EF.IMSI against the IMSI of the description, EF.Phase and EF.SST
 *   (10.3.19, 10.3.7), STATUS of DF_GSM;
 * - gsm_algorithm: RUN GSM ALGORITHM (9.2.16) with a random RAND, SRES and
 *   Kc by GET RESPONSE against GSM-MILENAGE (TS 55.205, SRES derivation
 *   function gsm_sres), the GSM context of Tuak (TS 33.102 6.8.1.2) or
 *   COMP128-1 with gsm_k and gsm_opc (else k and opc); refused in the MF.
 *   Skipped when gsm_aka of the description is none (another A3/A8).
 */

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "milenage/ss_milenage.h"
#include "test.h"

/* SELECT by file ID and GET RESPONSE of what '9FXX' announces */
static uint16_t select_2g(uint16_t fid)
{
	uint16_t sw = tx("A0A4 0000 02 %04X", fid);

	if ((sw >> 8) != 0x9F)
		return sw;
	return tx("A0C0 0000 %02X", sw & 0xFF);
}

static uint16_t fid_of(void)
{
	return rsp_len >= 6 ? (uint16_t)(rsp[4] << 8 | rsp[5]) : 0;
}

/* DF_GSM, and CHV1 if it is enabled (byte 14 b8 of the response) */
static void select_gsm(void)
{
	REQUIRE(select_2g(0x3F00) == 0x9000);
	if (select_2g(0x7F20) != 0x9000)
		skip("no DF_GSM on the GSM interface");
	REQUIRE(rsp_len >= 22 && fid_of() == 0x7F20 && rsp[6] == 0x02);
	if (!(rsp[13] & 0x80))
		REQUIRE(tx("A020 0001 08 %02X%02X%02X%02X%02X%02X%02X%02X", conf.pin1[0], conf.pin1[1], conf.pin1[2],
			   conf.pin1[3], conf.pin1[4], conf.pin1[5], conf.pin1[6], conf.pin1[7]) == 0x9000);
}

/* The first len bytes of a transparent EF of DF_GSM; len or 0 */
static size_t read_ef(uint16_t fid, uint8_t *out, size_t len)
{
	if (select_2g(fid) != 0x9000 || tx("A0B0 0000 %02X", (unsigned int)len) != 0x9000 || rsp_len != len)
		return 0;
	memcpy(out, rsp, len);
	return len;
}

/* The digits of EF.IMSI (TS 51.011 10.3.2) into out */
static void imsi_digits(const uint8_t ef[9], char out[16])
{
	size_t n = 0, i;

	for (i = 1; i <= ef[0] && i < 9 && n < 15; i++) {
		uint8_t lo = ef[i] & 0x0F, hi = ef[i] >> 4;

		/* the low nibble of byte 2 is the parity */
		if (i > 1 && lo <= 9)
			out[n++] = (char)('0' + lo);
		if (hi <= 9 && n < 15)
			out[n++] = (char)('0' + hi);
	}
	out[n] = 0;
}

void t_gsm_files(void)
{
	uint8_t imsi[9], phase[1], sst[2];
	char digits[16];

	select_gsm();
	REQUIRE(select_2g(0x6F07) == 0x9000);
	/* an EF, transparent, 9 bytes; READ CHV1, UPDATE ADM */
	CHECK(rsp_len >= 14 && fid_of() == 0x6F07 && rsp[6] == 0x04 && rsp[13] == 0x00);
	CHECK(rsp[2] == 0x00 && rsp[3] == 9);
	CHECK(rsp_len >= 9 && (rsp[8] >> 4) == 0x1);
	REQUIRE(read_ef(0x6F07, imsi, 9) == 9);
	imsi_digits(imsi, digits);
	note("IMSI %s", digits);
	if (conf.imsi[0])
		CHECK(!strcmp(digits, conf.imsi));
	REQUIRE(read_ef(0x6FAE, phase, 1) == 1);
	note("phase %02X", phase[0]);
	CHECK(phase[0] == 0x00 || phase[0] == 0x02 || phase[0] == 0x03);
	/* phase 2 and later: at least two bytes */
	CHECK(read_ef(0x6F38, sst, 2) == 2);
	CHECK_SW(tx("A0F2 0000 16"), 0x9000);
	CHECK(rsp_len == 22 && fid_of() == 0x7F20);
}

static void random_rand(uint8_t r[16])
{
	unsigned int seed = (unsigned int)time(NULL);
	int i;

	for (i = 0; i < 16; i++)
		r[i] = (uint8_t)rand_r(&seed);
}

void t_gsm_algorithm(void)
{
	struct ss_milenage_key key;
	uint8_t r[16], sres[4], kc[8];
	bool tuak = !strcmp(conf.gsm_aka, "tuak"), comp128 = !strcmp(conf.gsm_aka, "comp128v1");

	if (strcmp(conf.gsm_aka, "milenage") && !tuak && !comp128)
		skip("A3/A8 of the card not known (gsm_aka)");
	select_gsm();
	random_rand(r);
	memset(&key, 0, sizeof(key));
	memcpy(key.k, conf.have_gsm_keys ? conf.gsm_k : conf.k, sizeof(key.k));
	memcpy(key.opc, conf.have_gsm_keys ? conf.gsm_opc : conf.opc, sizeof(key.opc));
	key.alg = tuak ? SS_AKA_TUAK : comp128 ? SS_AKA_COMP128V1 : SS_AKA_MILENAGE;
	if (tuak) {
		struct ss_tuak_params p = { (uint8_t)conf.k_len, 8, conf.res_len, 16, 16, conf.tuak_iterations };

		key.tuak = p;
	}
	key.gsm_sres2 = conf.gsm_sres == 2;
	REQUIRE(ss_aka_gsm(&key, r, sres, kc) == 0);
	REQUIRE(tx("A088 0000 10 %02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X", r[0], r[1], r[2],
		   r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[11], r[12], r[13], r[14], r[15]) == 0x9F0C);
	CHECK_SW(tx("A0C0 0000 0C"), 0x9000);
	CHECK(rsp_len == 12 && !memcmp(rsp, sres, 4) && !memcmp(rsp + 4, kc, 8));
	/* not in the MF */
	REQUIRE(select_2g(0x3F00) == 0x9000);
	CHECK(tx("A088 0000 10 %02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X", r[0], r[1], r[2],
		 r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[11], r[12], r[13], r[14], r[15]) != 0x9F0C);
}
