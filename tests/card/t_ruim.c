/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The R-UIM (3GPP2 C.S0023-D) on the GSM interface of the card (class 'A0',
 * TS 51.011 9), for a card with the feature ruim:
 *
 * - ruim_files: SELECT of the MF, DF_CDMA '7F25' and EF.IMSI_M with the
 *   responses of TS 51.011 9.2.1 fetched by GET RESPONSE after '9FXX'
 *   (file ID, type of file, the structure and the size of an EF), CHV1 by
 *   VERIFY CHV when it is enabled, READ BINARY, STATUS of DF_CDMA, an EF of
 *   the MF not found from DF_CDMA ('9404');
 * - ruim_cave: RUN CAVE (AUTHENTICATE, P1 '00') and GENERATE KEY/VPM of
 *   C.S0023 against CAVE (S.S0053) with the SSD of the description, the
 *   results by GET RESPONSE; skipped without cave_ssd.
 */

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "milenage/ss_cave.h"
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

/* DF_CDMA, and CHV1 if it is enabled (byte 14 b8 of the response) */
static void select_cdma(void)
{
	REQUIRE(select_2g(0x3F00) == 0x9000);
	if (select_2g(0x7F25) != 0x9000)
		skip("no DF_CDMA on the GSM interface");
	REQUIRE(rsp_len >= 22 && fid_of() == 0x7F25);
	if (!(rsp[13] & 0x80))
		REQUIRE(tx("A020 0001 08 %02X%02X%02X%02X%02X%02X%02X%02X", conf.pin1[0], conf.pin1[1], conf.pin1[2],
			   conf.pin1[3], conf.pin1[4], conf.pin1[5], conf.pin1[6], conf.pin1[7]) == 0x9000);
}

/* The first len bytes of a transparent EF of DF_CDMA; len or 0 */
static size_t read_ef(uint16_t fid, uint8_t *out, size_t len)
{
	if (select_2g(fid) != 0x9000 || tx("A0B0 0000 %02X", (unsigned int)len) != 0x9000 || rsp_len != len)
		return 0;
	memcpy(out, rsp, len);
	return len;
}

void t_ruim_files(void)
{
	REQUIRE(select_2g(0x3F00) == 0x9000);
	CHECK(rsp_len >= 22 && fid_of() == 0x3F00 && rsp[6] == 0x01);
	select_cdma();
	CHECK(rsp[6] == 0x02);
	REQUIRE(select_2g(0x6F22) == 0x9000);
	/* an EF, transparent, 10 bytes */
	CHECK(rsp_len >= 14 && fid_of() == 0x6F22 && rsp[6] == 0x04 && rsp[13] == 0x00);
	CHECK(rsp[2] == 0x00 && rsp[3] == 10);
	CHECK_SW(tx("A0B0 0000 0A"), 0x9000);
	CHECK(rsp_len == 10);
	CHECK_SW(tx("A0F2 0000 16"), 0x9000);
	CHECK(rsp_len == 22 && fid_of() == 0x7F25);
	/* EF.ICCID is a child of the MF */
	CHECK_SW(tx("A0A4 0000 02 2FE2"), 0x9404);
}

/* What RUN CAVE puts into CAVE: the ESN (EF.USGIND, EF.RUIMID or the
 * ESN_ME), IMSI_S1 and IMSI_S2 (EF.IMSI_M or EF.IMSI_T) */
static void inputs(uint8_t esn[4], uint32_t *s1, const uint8_t esn_me[4])
{
	uint8_t usg[1], id[5], imsi[10];
	int i;

	REQUIRE(read_ef(0x6F42, usg, 1) == 1);
	if (usg[0] & 1) {
		REQUIRE(read_ef(0x6F31, id, 5) == 5);
		for (i = 0; i < 4; i++)
			esn[i] = id[4 - i];
	} else {
		for (i = 0; i < 4; i++)
			esn[i] = esn_me[3 - i];
	}
	REQUIRE(read_ef(0x6F22, imsi, 10) == 10);
	if (!(imsi[7] & 0x80))
		REQUIRE(read_ef(0x6F23, imsi, 10) == 10);
	*s1 = (uint32_t)imsi[5] << 16 | (uint32_t)imsi[4] << 8 | imsi[3];
}

void t_ruim_cave(void)
{
	static const uint8_t esn_me[4] = { 0xEC, 0x96, 0x5A, 0xD7 };
	struct ss_cave_saved saved = { 0 };
	uint8_t r[4], esn[4], data[3], cmea[8], vpm[SS_CAVE_VPM_LEN];
	unsigned int seed = (unsigned int)time(NULL);
	uint32_t s1, sig;
	uint16_t sw;
	int i;

	if (!conf.have_cave_ssd)
		skip("no cave_ssd in the description");
	select_cdma();
	inputs(esn, &s1, esn_me);
	for (i = 0; i < 4; i++)
		r[i] = (uint8_t)rand_r(&seed);
	/* RAND, no digits: AUTH_DATA is IMSI_S1; the registers saved */
	data[0] = (uint8_t)(s1 >> 16);
	data[1] = (uint8_t)(s1 >> 8);
	data[2] = (uint8_t)s1;
	sig = ss_cave_auth_signature(r, esn, data, conf.cave_ssd, &saved);
	sw = tx("A088 0000 11 00 %02X%02X%02X%02X 00 000000 10 %02X%02X%02X%02X 000000", r[0], r[1], r[2], r[3],
		esn_me[0], esn_me[1], esn_me[2], esn_me[3]);
	REQUIRE(sw == 0x9F03);
	CHECK_SW(tx("A0C0 0000 03"), 0x9000);
	CHECK(rsp_len == 3 && ((uint32_t)rsp[0] << 16 | (uint32_t)rsp[1] << 8 | rsp[2]) == sig);
	ss_cave_key_vpm(&saved, conf.cave_ssd + 8, esn, cmea, vpm);
	CHECK_SW(tx("A08E 0000 02 0040"), 0x9F00 | (8 + SS_CAVE_VPM_LEN));
	CHECK_SW(tx("A0C0 0000 %02X", 8 + SS_CAVE_VPM_LEN), 0x9000);
	CHECK(rsp_len == 8 + SS_CAVE_VPM_LEN && !memcmp(rsp, cmea, 8) && !memcmp(rsp + 8, vpm, SS_CAVE_VPM_LEN));
}
