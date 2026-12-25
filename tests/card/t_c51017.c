/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * 3GPP TS 51.017 (SIM conformance test specification), the test procedures of
 * clause 6 that a reader can run, on the GSM interface (class 'A0') of a card
 * with the feature gsm. The procedures set up their initial conditions
 * themselves (the contents of EF.Kc, EF.ADN and EF.ACM, CHV1 and CHV2
 * enabled) and put the card back as it was; they use the PINs of the card
 * description instead of the CHV values of the test SIM.
 *
 * - c51017_fid (6.3.1.1, 6.6.3): the type of each file of TS 51.011 10.7
 *   by its file ID, the structure of the EFs;
 * - c51017_df (6.3.2): DF_GSM, DF_TELECOM;
 * - c51017_ef (6.3.3): the size and the record length of the EFs of DF_GSM
 *   and DF_TELECOM read, past the end refused;
 * - c51017_selection (6.3.4): current directory and EF, the valid selections
 *   of TS 51.011 6.5;
 * - c51017_reserved (6.3.5): no file of the reserved IDs other than those of
 *   TS 51.011 10;
 * - c51017_access (6.4.2), MODIFY: ALWAYS, CHV1, CHV2 and NEVER;
 * - c51017_mapping (6.6.1), MODIFY: the APDUs of SELECT, GET RESPONSE, READ
 *   BINARY, INVALIDATE and REHABILITATE (with ADM by VERIFY PIN of TS 102 221);
 * - c51017_select (6.6.2.1), c51017_status (6.6.2.2), MODIFY: the responses
 *   of a DF and an EF;
 * - c51017_read_binary, c51017_update_binary (6.6.2.3, 6.6.2.4), MODIFY;
 * - c51017_read_record, c51017_update_record (6.6.2.5, 6.6.2.6), MODIFY:
 *   the record modes on EF.ADN and the cyclic EF.ACM;
 * - c51017_seek (6.6.2.7), c51017_increase (6.6.2.8), MODIFY;
 * - c51017_verify_chv, c51017_change_chv, c51017_disable_chv,
 *   c51017_enable_chv, c51017_unblock_chv (6.6.2.9 to 6.6.2.13 procedure 1),
 *   DESTRUCTIVE: CHV1 blocked and unblocked with the PUK of the description;
 *   procedure 2 of 6.6.2.13, which blocks the UNBLOCK CHV1 for good, is not
 *   run;
 * - c51017_invalidate, c51017_rehabilitate (6.6.2.14, 6.6.2.15), MODIFY:
 *   EF.LOCI with ADM;
 * - c51017_run_gsm (6.6.2.16), MODIFY; c51017_sleep (6.6.2.17);
 *   c51017_get_response (6.6.2.18).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test.h"

#define MF 0x3F00
#define DF_TELECOM 0x7F10
#define DF_GSM 0x7F20
#define EF_ICCID 0x2FE2
#define EF_ADN 0x6F3A
#define EF_LP 0x6F05
#define EF_IMSI 0x6F07
#define EF_KC 0x6F20
#define EF_ACM 0x6F39
#define EF_LOCI 0x6F7E

#define SW_OK 0x9000
#define SW_ACCESS 0x9804
#define SW_BLOCKED 0x9840
#define SW_CONTRADICTION 0x9808
#define SW_INVALIDATED 0x9810
#define SW_OUT_OF_RANGE 0x9402
#define SW_NOT_FOUND 0x9404
#define SW_INCONSISTENT 0x9408
#define SW_NO_EF 0x9400

/* --------------------------------------------------------------- steps */

static void reset(void)
{
	uint8_t atr[40];
	size_t len = sizeof(atr);

	REQUIRE(card_reset(the_card, atr, &len) == 0);
}

static void hex8(char out[17], const uint8_t v[8])
{
	int i;

	for (i = 0; i < 8; i++)
		snprintf(out + 2 * i, 3, "%02X", v[i]);
}

/* A CHV of eight ASCII digits d */
static void chv_of(uint8_t out[8], char d)
{
	memset(out, d, 8);
}

/* A wrong CHV: other digits than the right one */
static void wrong_of(uint8_t out[8], const uint8_t right[8])
{
	chv_of(out, '9');
	if (!memcmp(out, right, 8))
		chv_of(out, '8');
}

/* SELECT by file ID; after '9FXX' the response by GET RESPONSE (rsp) */
static uint16_t sel(uint16_t fid)
{
	uint16_t sw = tx("A0A4 0000 02 %04X", fid);

	if ((sw >> 8) != 0x9F)
		return sw;
	return tx("A0C0 0000 %02X", sw & 0xFF);
}

/* A file by its path from the MF, the response in rsp */
static uint16_t sel_path(uint16_t df, uint16_t df2, uint16_t fid)
{
	uint16_t sw = sel(MF);

	if (sw == SW_OK && df)
		sw = sel(df);
	if (sw == SW_OK && df2)
		sw = sel(df2);
	if (sw == SW_OK && fid)
		sw = sel(fid);
	return sw;
}

static uint16_t fid_of(void)
{
	return rsp_len >= 6 ? (uint16_t)(rsp[4] << 8 | rsp[5]) : 0;
}

/* Of an EF response: size, record length, structure; of a DF: CHV1
 * disabled, tries */
static size_t ef_size(void)
{
	return rsp_len >= 4 ? (size_t)(rsp[2] << 8 | rsp[3]) : 0;
}

static size_t ef_rec_len(void)
{
	return rsp_len >= 15 ? rsp[14] : 0;
}

static bool df_chv1_disabled(void)
{
	return rsp_len >= 14 && (rsp[13] & 0x80);
}

static unsigned int chv1_tries(void)
{
	return rsp_len >= 19 ? rsp[18] & 0x0F : 0xFF;
}

static unsigned int unblock1_tries(void)
{
	return rsp_len >= 20 ? rsp[19] & 0x0F : 0xFF;
}

static uint16_t chv(const char *ins_p2, const uint8_t a[8], const uint8_t *b)
{
	char ha[17], hb[17];

	hex8(ha, a);
	if (!b)
		return tx("A0%s 08 %s", ins_p2, ha);
	hex8(hb, b);
	return tx("A0%s 10 %s%s", ins_p2, ha, hb);
}

static uint16_t verify1(const uint8_t v[8])
{
	return chv("20 0001", v, NULL);
}

static uint16_t verify2(void)
{
	return chv("20 0002", conf.pin2, NULL);
}

static uint16_t status(void)
{
	return tx("A0F2 0000 16");
}

/* A record of the current EF */
static uint16_t read_rec(uint8_t rec, uint8_t mode, size_t len)
{
	return tx("A0B2 %02X%02X %02X", rec, mode, (unsigned int)len);
}

/* A record of the current EF, all bytes b */
static uint16_t update_rec(uint8_t rec, uint8_t mode, size_t len, uint8_t b)
{
	char hex[2 * 255 + 1];
	size_t i;

	for (i = 0; i < len; i++)
		snprintf(hex + 2 * i, 3, "%02X", b);
	return tx("A0DC %02X%02X %02X %s", rec, mode, (unsigned int)len, hex);
}

static uint16_t update_rec_data(uint8_t rec, uint8_t mode, const uint8_t *d, size_t len)
{
	char hex[2 * 255 + 1];
	size_t i;

	for (i = 0; i < len; i++)
		snprintf(hex + 2 * i, 3, "%02X", d[i]);
	return tx("A0DC %02X%02X %02X %s", rec, mode, (unsigned int)len, hex);
}

static bool rsp_all(uint8_t b, size_t len)
{
	size_t i;

	if (rsp_len != len)
		return false;
	for (i = 0; i < len; i++)
		if (rsp[i] != b)
			return false;
	return true;
}

/* ------------------------------------------------- the card put back */

/* What a procedure changed: CHV1 or CHV2 enabled for it, EF contents */
static struct saved {
	bool chv1_enabled, chv2_enabled;
	uint8_t kc[9];
	bool kc_saved;
	uint8_t loci[11];
	bool loci_saved;
	uint8_t *adn;
	size_t adn_rec_len, adn_recs;
	uint8_t acm[32][3];
	size_t acm_recs;
} saved;

/* CHV1 enabled for the procedure; the card reset */
static void need_chv1(void)
{
	memset(&saved, 0, sizeof(saved));
	reset();
	REQUIRE(sel_path(DF_GSM, 0, 0) == SW_OK);
	if (df_chv1_disabled()) {
		REQUIRE(chv("28 0001", conf.pin1, NULL) == SW_OK);
		saved.chv1_enabled = true;
		note("CHV1 enabled for the test");
	}
	reset();
}

/* CHV2 enabled (with ENABLE PIN of TS 102 221 in the USIM, whose session ends
 * with the reset); the card reset */
static void need_chv2(void)
{
	static const uint8_t none[8];

	if (!memcmp(conf.pin2, none, 8))
		skip("no pin2 in the card description");
	reset();
	if (verify2() == SW_CONTRADICTION) {
		reset();
		if (tx("00A4 0404 07 A0000000871002 00") != SW_OK)
			skip("CHV2 disabled");
		REQUIRE(tx("0028 0081 08 %02X%02X%02X%02X%02X%02X%02X%02X", conf.pin2[0], conf.pin2[1], conf.pin2[2],
			   conf.pin2[3], conf.pin2[4], conf.pin2[5], conf.pin2[6], conf.pin2[7]) == SW_OK);
		saved.chv2_enabled = true;
		note("CHV2 enabled for the test");
	}
	reset();
}

/* ADM (key reference '0A') by VERIFY PIN of TS 102 221, which the GSM
 * interface does not have */
static void need_adm(void)
{
	if (tx("0020 000A 08 %02X%02X%02X%02X%02X%02X%02X%02X", conf.adm[0], conf.adm[1], conf.adm[2], conf.adm[3],
	       conf.adm[4], conf.adm[5], conf.adm[6], conf.adm[7]) != SW_OK)
		skip("ADM not verified");
}

static void save_kc(void)
{
	REQUIRE(sel_path(DF_GSM, 0, EF_KC) == SW_OK);
	REQUIRE(tx("A0B0 0000 09") == SW_OK && rsp_len == 9);
	memcpy(saved.kc, rsp, 9);
	saved.kc_saved = true;
}

static void save_loci(void)
{
	REQUIRE(sel_path(DF_GSM, 0, EF_LOCI) == SW_OK);
	REQUIRE(tx("A0B0 0000 0B") == SW_OK && rsp_len == 11);
	memcpy(saved.loci, rsp, 11);
	saved.loci_saved = true;
}

/* EF.ADN: its record length and number into the saved copy */
static void save_adn(void)
{
	size_t i;

	if (sel_path(DF_TELECOM, 0, EF_ADN) != SW_OK)
		skip("no EF.ADN in DF_TELECOM");
	saved.adn_rec_len = ef_rec_len();
	REQUIRE(saved.adn_rec_len >= 16 && ef_size() % saved.adn_rec_len == 0);
	saved.adn_recs = ef_size() / saved.adn_rec_len;
	REQUIRE(saved.adn_recs >= 2 && saved.adn_recs < 255);
	saved.adn = malloc(saved.adn_rec_len * saved.adn_recs);
	REQUIRE(saved.adn != NULL);
	for (i = 0; i < saved.adn_recs; i++) {
		REQUIRE(read_rec((uint8_t)(i + 1), 0x04, saved.adn_rec_len) == SW_OK);
		memcpy(saved.adn + i * saved.adn_rec_len, rsp, saved.adn_rec_len);
	}
}

/* EF.ACM, from the last updated record on */
static void save_acm(void)
{
	size_t i, n;

	if (sel_path(DF_GSM, 0, EF_ACM) != SW_OK)
		skip("no EF.ACM in DF_GSM");
	REQUIRE(rsp_len >= 15 && rsp[13] == 0x03 && ef_rec_len() == 3);
	n = ef_size() / 3;
	REQUIRE(n >= 3 && n <= 32);
	for (i = 0; i < n; i++) {
		REQUIRE(read_rec((uint8_t)(i + 1), 0x04, 3) == SW_OK);
		memcpy(saved.acm[i], rsp, 3);
	}
	saved.acm_recs = n;
}

/* EF.ACM (current) written with PREVIOUS from record n to record 1:
 * records[0] is then the last updated one */
static void fill_acm(const uint8_t (*records)[3], size_t n)
{
	size_t i;

	for (i = n; i > 0; i--)
		REQUIRE(update_rec_data(0, 0x03, records[i - 1], 3) == SW_OK);
}

/* The ACM records '0X 0X 0X' (record 1 the last updated), or all '00 00 01' */
static void acm_pattern(uint8_t (*r)[3], size_t n, int kind)
{
	size_t i;

	for (i = 0; i < n; i++) {
		if (kind == 0)
			memset(r[i], (int)(i + 1), 3);
		else if (kind == 1)
			memset(r[i], (int)(0x11 * (i + 1)), 3);
		else
			r[i][0] = r[i][1] = 0, r[i][2] = 1;
	}
}

/* EF.ADN records 1, 2, second last and last: 16 bytes of pattern p, then
 * 'FF' */
static void fill_adn(const uint8_t p[4][16])
{
	uint8_t rec[255];
	size_t i, n = saved.adn_recs;

	for (i = 0; i < n; i++) {
		memset(rec, 0xFF, saved.adn_rec_len);
		if (i == 0)
			memcpy(rec, p[0], 16);
		else if (i == 1)
			memcpy(rec, p[1], 16);
		else if (p[2][0] != 0xFF && i == n - 2)
			memcpy(rec, p[2], 16);
		else if (p[3][0] != 0xFF && i == n - 1)
			memcpy(rec, p[3], 16);
		REQUIRE(update_rec_data((uint8_t)(i + 1), 0x04, rec, saved.adn_rec_len) == SW_OK);
	}
}

/* Everything back: contents, CHV2 and CHV1 as they were */
static void put_back(void)
{
	size_t i;

	reset();
	if (saved.kc_saved || saved.loci_saved || saved.adn || saved.acm_recs) {
		uint16_t sw;

		REQUIRE(sel_path(DF_GSM, 0, 0) == SW_OK);
		if (!df_chv1_disabled())
			CHECK_SW(verify1(conf.pin1), SW_OK);
		if (saved.kc_saved) {
			sw = sel_path(DF_GSM, 0, EF_KC);
			CHECK(sw == SW_OK && tx("A0D6 0000 09 %02X%02X%02X%02X%02X%02X%02X%02X%02X", saved.kc[0],
						saved.kc[1], saved.kc[2], saved.kc[3], saved.kc[4], saved.kc[5],
						saved.kc[6], saved.kc[7], saved.kc[8]) == SW_OK);
		}
		if (saved.loci_saved) {
			need_adm();
			sw = sel_path(DF_GSM, 0, EF_LOCI);
			tx("A044 0000 00");
			CHECK(sw == SW_OK &&
			      tx("A0D6 0000 0B %02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X", saved.loci[0],
				 saved.loci[1], saved.loci[2], saved.loci[3], saved.loci[4], saved.loci[5],
				 saved.loci[6], saved.loci[7], saved.loci[8], saved.loci[9], saved.loci[10]) == SW_OK);
		}
		if (saved.adn) {
			CHECK(sel_path(DF_TELECOM, 0, EF_ADN) == SW_OK);
			/* valid again if a step left it invalidated */
			if (rsp_len >= 12 && !(rsp[11] & 0x01) && verify2() == SW_OK)
				tx("A044 0000 00");
			for (i = 0; i < saved.adn_recs; i++)
				CHECK(update_rec_data((uint8_t)(i + 1), 0x04, saved.adn + i * saved.adn_rec_len,
						      saved.adn_rec_len) == SW_OK);
			free(saved.adn);
			saved.adn = NULL;
		}
		if (saved.acm_recs) {
			CHECK(sel_path(DF_GSM, 0, EF_ACM) == SW_OK);
			fill_acm((const uint8_t(*)[3])saved.acm, saved.acm_recs);
		}
		reset();
	}
	if (saved.chv2_enabled) {
		CHECK_SW(tx("00A4 0404 07 A0000000871002 00"), SW_OK);
		CHECK_SW(tx("0026 0081 08 %02X%02X%02X%02X%02X%02X%02X%02X", conf.pin2[0], conf.pin2[1], conf.pin2[2],
			    conf.pin2[3], conf.pin2[4], conf.pin2[5], conf.pin2[6], conf.pin2[7]),
			 SW_OK);
		reset();
	}
	if (saved.chv1_enabled) {
		CHECK_SW(chv("26 0001", conf.pin1, NULL), SW_OK);
		reset();
	}
	memset(&saved, 0, sizeof(saved));
}

/* ----------------------------------------------------- 6.3 file system */

/* The files of TS 51.011 10.7: (DF, DF, file) from the MF */
static const struct gsm_file {
	uint16_t df, df2, fid;
} gsm_files[] = {
	{ 0, 0, MF },
	{ 0, 0, 0x2FE2 },
	{ 0, 0, 0x2F05 },
	{ 0, 0, DF_TELECOM },
	{ 0, 0, DF_GSM },
	{ 0, 0, 0x7F22 },
	{ 0, 0, 0x7F23 },
	{ DF_TELECOM, 0, 0x6F3A },
	{ DF_TELECOM, 0, 0x6F3B },
	{ DF_TELECOM, 0, 0x6F3C },
	{ DF_TELECOM, 0, 0x6F3D },
	{ DF_TELECOM, 0, 0x6F40 },
	{ DF_TELECOM, 0, 0x6F42 },
	{ DF_TELECOM, 0, 0x6F43 },
	{ DF_TELECOM, 0, 0x6F44 },
	{ DF_TELECOM, 0, 0x6F47 },
	{ DF_TELECOM, 0, 0x6F49 },
	{ DF_TELECOM, 0, 0x6F4A },
	{ DF_TELECOM, 0, 0x6F4B },
	{ DF_TELECOM, 0, 0x6F4C },
	{ DF_TELECOM, 0, 0x6F4D },
	{ DF_TELECOM, 0, 0x6F4E },
	{ DF_TELECOM, 0, 0x6F4F },
	{ DF_TELECOM, 0, 0x6F58 },
	{ DF_TELECOM, 0, 0x5F50 },
	{ DF_TELECOM, 0x5F50, 0x4F20 },
	{ DF_GSM, 0, 0x5F30 },
	{ DF_GSM, 0, 0x5F31 },
	{ DF_GSM, 0, 0x5F32 },
	{ DF_GSM, 0, 0x5F33 },
	{ DF_GSM, 0, 0x5F3C },
	{ DF_GSM, 0, 0x5F40 },
	{ DF_GSM, 0, 0x5F60 },
	{ DF_GSM, 0, 0x5F70 },
	{ DF_GSM, 0, 0x6F05 },
	{ DF_GSM, 0, 0x6F07 },
	{ DF_GSM, 0, 0x6F20 },
	{ DF_GSM, 0, 0x6F2C },
	{ DF_GSM, 0, 0x6F30 },
	{ DF_GSM, 0, 0x6F31 },
	{ DF_GSM, 0, 0x6F32 },
	{ DF_GSM, 0, 0x6F37 },
	{ DF_GSM, 0, 0x6F38 },
	{ DF_GSM, 0, 0x6F39 },
	{ DF_GSM, 0, 0x6F3E },
	{ DF_GSM, 0, 0x6F3F },
	{ DF_GSM, 0, 0x6F41 },
	{ DF_GSM, 0, 0x6F45 },
	{ DF_GSM, 0, 0x6F46 },
	{ DF_GSM, 0, 0x6F48 },
	{ DF_GSM, 0, 0x6F50 },
	{ DF_GSM, 0, 0x6F51 },
	{ DF_GSM, 0, 0x6F52 },
	{ DF_GSM, 0, 0x6F53 },
	{ DF_GSM, 0, 0x6F54 },
	{ DF_GSM, 0, 0x6F60 },
	{ DF_GSM, 0, 0x6F61 },
	{ DF_GSM, 0, 0x6F62 },
	{ DF_GSM, 0, 0x6F63 },
	{ DF_GSM, 0, 0x6F64 },
	{ DF_GSM, 0, 0x6F74 },
	{ DF_GSM, 0, 0x6F78 },
	{ DF_GSM, 0, 0x6F7B },
	{ DF_GSM, 0, 0x6F7E },
	{ DF_GSM, 0, 0x6FAD },
	{ DF_GSM, 0, 0x6FAE },
	{ DF_GSM, 0, 0x6FB1 },
	{ DF_GSM, 0, 0x6FB2 },
	{ DF_GSM, 0, 0x6FB3 },
	{ DF_GSM, 0, 0x6FB4 },
	{ DF_GSM, 0, 0x6FB5 },
	{ DF_GSM, 0, 0x6FB6 },
	{ DF_GSM, 0, 0x6FB7 },
	{ DF_GSM, 0, 0x6FC5 },
	{ DF_GSM, 0, 0x6FC6 },
	{ DF_GSM, 0, 0x6FC7 },
	{ DF_GSM, 0, 0x6FC8 },
	{ DF_GSM, 0, 0x6FC9 },
	{ DF_GSM, 0, 0x6FCA },
	{ DF_GSM, 0, 0x6FCB },
	{ DF_GSM, 0, 0x6FCC },
	{ DF_GSM, 0, 0x6FCD },
	{ DF_GSM, 0, 0x6FCE },
	{ DF_GSM, 0, 0x6FCF },
	{ DF_GSM, 0, 0x6FD0 },
	{ DF_GSM, 0, 0x6FD1 },
	{ DF_GSM, 0, 0x6FD2 },
};

#define N_FILES (sizeof(gsm_files) / sizeof(gsm_files[0]))

static uint16_t sel_file(const struct gsm_file *f)
{
	if (f->fid == MF)
		return sel(MF);
	return sel_path(f->df, f->df2, f->fid);
}

/* 6.3.1.1 and 6.6.3: byte 7 by the first byte of the file ID ('3F' MF,
 * '7F' and '5F' DF, '2F', '6F' and '4F' EF); the structure of an EF '00',
 * '01' or '03' */
void t_c51017_fid(void)
{
	size_t i, found = 0;

	for (i = 0; i < N_FILES; i++) {
		const struct gsm_file *f = &gsm_files[i];
		uint8_t hi = (uint8_t)(f->fid >> 8), want;

		if (sel_file(f) != SW_OK)
			continue;
		found++;
		REQUIRE(rsp_len >= 7);
		CHECK(fid_of() == f->fid);
		want = hi == 0x3F ? 0x01 : (hi == 0x7F || hi == 0x5F) ? 0x02 : 0x04;
		if (rsp[6] != want)
			note("%04X: type %02X", f->fid, rsp[6]);
		CHECK(rsp[6] == want);
		if (want == 0x04) {
			CHECK(rsp_len >= 14 && (rsp[13] == 0x00 || rsp[13] == 0x01 || rsp[13] == 0x03));
		}
	}
	note("%zu files of TS 51.011 10.7 there", found);
	CHECK(found >= 3);
}

/* 6.3.2: DF_GSM; DF_TELECOM or '9404' */
void t_c51017_df(void)
{
	uint16_t sw;

	sw = tx("A0A4 0000 02 7F20");
	CHECK((sw >> 8) == 0x9F);
	reset();
	sw = tx("A0A4 0000 02 7F10");
	CHECK((sw >> 8) == 0x9F || sw == SW_NOT_FOUND);
}

/* 6.3.3: each EF of DF_GSM and DF_TELECOM that may be read with CHV1:
 * the whole body or all records, nothing past the end */
void t_c51017_ef(void)
{
	size_t i, read = 0;
	bool chv1_ok = false;

	REQUIRE(sel_path(DF_GSM, 0, 0) == SW_OK);
	if (df_chv1_disabled() || verify1(conf.pin1) == SW_OK)
		chv1_ok = true;
	for (i = 0; i < N_FILES; i++) {
		const struct gsm_file *f = &gsm_files[i];
		size_t size, rl;
		uint8_t ac;

		if ((f->fid >> 8) != 0x6F || sel_file(f) != SW_OK)
			continue;
		REQUIRE(rsp_len >= 15);
		ac = rsp[8] >> 4;
		/* READ ALWAYS or CHV1; not invalidated */
		if (!(ac == 0 || (ac == 1 && chv1_ok)) || !(rsp[11] & 0x01))
			continue;
		size = ef_size();
		rl = ef_rec_len();
		read++;
		if (rsp[13] == 0x00) {
			size_t n = size > 0xFF ? 0xFF : size;

			CHECK_SW(tx("A0B0 0000 %02X", (unsigned int)n), SW_OK);
			if (size <= 0xFF)
				CHECK(tx("A0B0 0001 %02X", (unsigned int)n) != SW_OK);
		} else {
			REQUIRE(rl > 0);
			CHECK(size % rl == 0);
			CHECK_SW(read_rec(1, 0x04, rl), SW_OK);
			if (size / rl < 255) {
				CHECK_SW(read_rec((uint8_t)(size / rl), 0x04, rl), SW_OK);
				CHECK_SW(read_rec((uint8_t)(size / rl + 1), 0x04, rl), SW_OUT_OF_RANGE);
			}
		}
	}
	note("%zu EFs read", read);
	CHECK(read > 0);
}

/* 6.3.4: the current directory and EF; each valid selection of TS 51.011 6.5
 * from each last selected file: MF, DF_TELECOM, DF_GSM, EF.ICCID, EF.ADN (or
 * another EF of DF_TELECOM), EF.LP, EF.IMSI */
void t_c51017_selection(void)
{
	enum { S_MF, S_DF1, S_DF2, S_EF1, S_EF2, S_EF3, S_EF4, S_N };
	static const uint8_t valid[S_N][4] = {
		{ S_DF1, S_DF2, S_EF1 },       { S_MF, S_DF2, S_EF2 }, { S_MF, S_DF1, S_EF3, S_EF4 },
		{ S_MF, S_DF1, S_DF2 },	       { S_MF, S_DF1, S_DF2 }, { S_MF, S_DF1, S_DF2, S_EF4 },
		{ S_MF, S_DF1, S_DF2, S_EF3 },
	};
	static const uint8_t n_valid[S_N] = { 3, 3, 4, 3, 3, 4, 4 };
	uint16_t id[S_N] = { MF, DF_TELECOM, DF_GSM, EF_ICCID, EF_ADN, EF_LP, EF_IMSI };
	int from, k;
	size_t i;

	/* b) to g) */
	REQUIRE(sel(DF_GSM) == SW_OK);
	CHECK_SW(status(), SW_OK);
	CHECK(fid_of() == DF_GSM);
	CHECK_SW(tx("A0B0 0000 01"), SW_NO_EF);
	REQUIRE(sel(EF_LP) == SW_OK);
	CHECK(fid_of() == EF_LP);
	CHECK_SW(status(), SW_OK);
	CHECK(fid_of() == DF_GSM);

	/* EF2: EF.ADN, else another EF of DF_TELECOM */
	if (sel_path(DF_TELECOM, 0, EF_ADN) != SW_OK) {
		id[S_EF2] = 0;
		for (i = 0; i < N_FILES && !id[S_EF2]; i++)
			if (gsm_files[i].df == DF_TELECOM && !gsm_files[i].df2 && (gsm_files[i].fid >> 8) == 0x6F &&
			    sel_path(DF_TELECOM, 0, gsm_files[i].fid) == SW_OK)
				id[S_EF2] = gsm_files[i].fid;
	}
	if (!id[S_EF2])
		skip("no DF_TELECOM with an EF");
	/* h) to l) */
	for (from = 0; from < S_N; from++) {
		for (k = 0; k < n_valid[from]; k++) {
			int to = valid[from][k];
			uint16_t sw;

			switch (from) {
			case S_MF:
				REQUIRE(sel(MF) == SW_OK);
				break;
			case S_DF1:
			case S_DF2:
				REQUIRE(sel_path(id[from], 0, 0) == SW_OK);
				break;
			case S_EF1:
				REQUIRE(sel_path(0, 0, id[from]) == SW_OK);
				break;
			case S_EF2:
				REQUIRE(sel_path(DF_TELECOM, 0, id[from]) == SW_OK);
				break;
			default:
				REQUIRE(sel_path(DF_GSM, 0, id[from]) == SW_OK);
			}
			sw = tx("A0A4 0000 02 %04X", id[to]);
			if ((sw >> 8) != 0x9F)
				note("from %04X to %04X: %04X", id[from], id[to], sw);
			CHECK((sw >> 8) == 0x9F);
		}
	}
}

/* 6.3.5: under the MF no '2F1X'; under DF_GSM and DF_TELECOM no '6F2X',
 * '6F3X', '6F4X' other than the files of TS 51.011 10 */
void t_c51017_reserved(void)
{
	static const uint16_t dfs[] = { DF_GSM, DF_TELECOM };
	unsigned int fid;
	size_t d, i;

	for (fid = 0x2F10; fid <= 0x2F1F; fid++) {
		REQUIRE(sel(MF) == SW_OK);
		CHECK(tx("A0A4 0000 02 %04X", fid) == SW_NOT_FOUND);
	}
	for (d = 0; d < sizeof(dfs) / sizeof(dfs[0]); d++) {
		if (sel_path(dfs[d], 0, 0) != SW_OK)
			continue;
		for (fid = 0x6F20; fid <= 0x6F4F; fid++) {
			bool known = false;
			uint16_t sw;

			for (i = 0; i < N_FILES; i++)
				if (gsm_files[i].df == dfs[d] && !gsm_files[i].df2 && gsm_files[i].fid == fid)
					known = true;
			if (known)
				continue;
			sw = tx("A0A4 0000 02 %04X", fid);
			if (sw != SW_NOT_FOUND) {
				note("%04X/%04X there", dfs[d], fid);
				REQUIRE(sel_path(dfs[d], 0, 0) == SW_OK);
			}
			CHECK(sw == SW_NOT_FOUND);
		}
	}
}

/* --------------------------------------------------------- 6.4.2 access */

void t_c51017_access(void)
{
	uint8_t iccid0;
	size_t rl;

	need_chv1();
	need_chv2();
	REQUIRE(sel_path(DF_GSM, 0, 0) == SW_OK);
	REQUIRE(verify1(conf.pin1) == SW_OK);
	save_adn();
	reset();
	/* b), c) ALWAYS */
	REQUIRE(sel_path(0, 0, EF_ICCID) == SW_OK);
	CHECK_SW(tx("A0B0 0000 01"), SW_OK);
	iccid0 = rsp_len ? rsp[0] : 0;
	/* d) to g) CHV1 */
	REQUIRE(sel_path(DF_TELECOM, 0, EF_ADN) == SW_OK);
	rl = ef_rec_len();
	CHECK_SW(read_rec(1, 0x04, rl), SW_ACCESS);
	CHECK_SW(verify1(conf.pin1), SW_OK);
	CHECK_SW(read_rec(1, 0x04, rl), SW_OK);
	/* h) to j) CHV2 */
	CHECK_SW(tx("A004 0000 00"), SW_ACCESS);
	CHECK_SW(verify2(), SW_OK);
	CHECK_SW(tx("A004 0000 00"), SW_OK);
	CHECK_SW(tx("A044 0000 00"), SW_OK);
	/* k), l) NEVER */
	REQUIRE(sel_path(0, 0, EF_ICCID) == SW_OK);
	CHECK_SW(tx("A0D6 0000 01 %02X", iccid0), SW_ACCESS);
	put_back();
}

/* ------------------------------------------------- 6.6 the commands */

/* 6.6.1: the APDUs as they are on EF.LOCI */
void t_c51017_mapping(void)
{
	uint16_t sw;

	need_adm();
	REQUIRE(sel_path(DF_GSM, 0, 0) == SW_OK);
	if (!df_chv1_disabled())
		REQUIRE(verify1(conf.pin1) == SW_OK);
	sw = tx("A0A4 0000 02 6F7E");
	REQUIRE((sw >> 8) == 0x9F);
	CHECK_SW(tx("A0C0 0000 %02X", sw & 0xFF), SW_OK);
	CHECK(rsp_len == (sw & 0xFF));
	CHECK_SW(tx("A0B0 0000 02"), SW_OK);
	CHECK(rsp_len == 2);
	CHECK_SW(tx("A004 0000 00"), SW_OK);
	CHECK_SW(tx("A044 0000 00"), SW_OK);
}

/* The DF checks of 6.6.2.1 c) and 6.6.2.2 c) on rsp, sw2 the length */
static void check_df_gsm(unsigned int sw2)
{
	REQUIRE(rsp_len >= 22);
	CHECK(fid_of() == DF_GSM);
	CHECK(rsp[6] == 0x02);
	CHECK(rsp[12] + 13u <= sw2);
	CHECK(!df_chv1_disabled());
	CHECK(rsp[14] <= 8 && rsp[15] > 0);
	note("DF_GSM: %u DFs, %u EFs; CHV1 %u, UNBLOCK %u, CHV2 %u, UNBLOCK %u", rsp[14], rsp[15], rsp[18] & 0x0F,
	     rsp[19] & 0x0F, rsp[20] & 0x0F, rsp[21] & 0x0F);
	CHECK(chv1_tries() == 3);
	CHECK(unblock1_tries() == 10);
	CHECK((rsp[20] & 0x0F) == 3);
	CHECK((rsp[21] & 0x0F) == 10);
}

/* 6.6.2.1: the responses of SELECT for DF_GSM, the MF, EF.ADN and EF.ACM */
void t_c51017_select(void)
{
	uint8_t wrong[8], acm[32][3];
	uint16_t sw;

	need_chv1();
	need_chv2();
	/* EF.ACM: '11 11 11' last updated, '22 22 22', ... */
	REQUIRE(sel_path(DF_GSM, 0, 0) == SW_OK);
	REQUIRE(verify1(conf.pin1) == SW_OK);
	save_acm();
	acm_pattern(acm, saved.acm_recs, 1);
	fill_acm((const uint8_t(*)[3])acm, saved.acm_recs);
	reset();

	/* b), c) */
	REQUIRE(sel(MF) == SW_OK);
	sw = tx("A0A4 0000 02 7F20");
	REQUIRE((sw >> 8) == 0x9F);
	REQUIRE(tx("A0C0 0000 %02X", sw & 0xFF) == SW_OK);
	check_df_gsm(sw & 0xFF);
	/* d), e) */
	REQUIRE(sel(MF) == SW_OK);
	CHECK(rsp_len >= 16 && rsp[6] == 0x01 && rsp[14] > 0 && rsp[15] > 0);
	/* f) to h) */
	wrong_of(wrong, conf.pin1);
	CHECK_SW(verify1(wrong), SW_ACCESS);
	REQUIRE(sel(DF_GSM) == SW_OK);
	CHECK(chv1_tries() == 2);
	/* i) to k) */
	CHECK_SW(chv("26 0001", conf.pin1, NULL), SW_OK);
	REQUIRE(sel(DF_GSM) == SW_OK);
	CHECK(df_chv1_disabled());
	CHECK(chv1_tries() == 3);
	/* l) to p) */
	REQUIRE(sel(MF) == SW_OK);
	REQUIRE(sel(DF_TELECOM) == SW_OK);
	CHECK_SW(chv("28 0001", conf.pin1, NULL), SW_OK);
	if (sel(EF_ADN) == SW_OK) {
		CHECK(fid_of() == EF_ADN);
		/* READ, UPDATE CHV1; INVALIDATE, REHABILITATE CHV2 */
		CHECK(rsp_len >= 15 && rsp[8] == 0x11 && (rsp[10] == 0x22));
		CHECK(rsp[11] & 0x01);
		CHECK(rsp[13] == 0x01 && rsp[14] >= 14);
		/* q) to u) */
		CHECK_SW(verify2(), SW_OK);
		CHECK_SW(tx("A004 0000 00"), SW_OK);
		CHECK(sel(EF_ADN) == SW_OK && !(rsp[11] & 0x01));
		CHECK_SW(tx("A044 0000 00"), SW_OK);
	} else {
		note("no EF.ADN: steps o) to u) not run");
	}
	/* v) to y) */
	REQUIRE(sel(MF) == SW_OK);
	REQUIRE(sel(DF_GSM) == SW_OK);
	REQUIRE(sel(EF_ACM) == SW_OK);
	CHECK(rsp_len >= 14 && rsp[13] == 0x03);
	CHECK_SW(verify1(conf.pin1), SW_OK);
	CHECK_SW(read_rec(0, 0x04, 3), SW_OK);
	CHECK(rsp_all(0x11, 3));
	put_back();
}

/* 6.6.2.2: STATUS of DF_GSM and the MF */
void t_c51017_status(void)
{
	uint8_t wrong[8];

	need_chv1();
	need_chv2();
	REQUIRE(sel(DF_GSM) == SW_OK);
	CHECK_SW(status(), SW_OK);
	check_df_gsm(0x16);
	REQUIRE(sel(MF) == SW_OK);
	CHECK_SW(status(), SW_OK);
	CHECK(rsp_len >= 16 && fid_of() == MF && rsp[6] == 0x01 && rsp[14] > 0 && rsp[15] > 0);
	wrong_of(wrong, conf.pin1);
	CHECK_SW(verify1(wrong), SW_ACCESS);
	REQUIRE(sel(DF_GSM) == SW_OK);
	CHECK_SW(status(), SW_OK);
	CHECK(chv1_tries() == 2);
	CHECK_SW(chv("26 0001", conf.pin1, NULL), SW_OK);
	REQUIRE(sel(DF_GSM) == SW_OK);
	CHECK_SW(status(), SW_OK);
	CHECK(df_chv1_disabled() && chv1_tries() == 3);
	CHECK_SW(chv("28 0001", conf.pin1, NULL), SW_OK);
	put_back();
}

static const char kc_a[] = "A1A2A3A4A5A6A7A8A9";

/* 6.6.2.3 READ BINARY on EF.Kc 'A1' .. 'A9' */
void t_c51017_read_binary(void)
{
	static const uint8_t want[9] = { 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9 };
	uint16_t sw;

	need_chv1();
	REQUIRE(sel_path(DF_GSM, 0, 0) == SW_OK && verify1(conf.pin1) == SW_OK);
	save_kc();
	REQUIRE(tx("A0D6 0000 09 %s", kc_a) == SW_OK);
	reset();
	REQUIRE(sel_path(DF_GSM, 0, EF_KC) == SW_OK);
	CHECK_SW(tx("A0B0 0000 09"), SW_ACCESS);
	CHECK_SW(verify1(conf.pin1), SW_OK);
	CHECK_SW(tx("A0B0 0000 09"), SW_OK);
	CHECK(rsp_len == 9 && !memcmp(rsp, want, 9));
	CHECK_SW(tx("A0B0 0000 01"), SW_OK);
	CHECK(rsp_len == 1 && rsp[0] == 0xA1);
	CHECK_SW(tx("A0B0 0001 08"), SW_OK);
	CHECK(rsp_len == 8 && !memcmp(rsp, want + 1, 8));
	sw = tx("A0B0 0000 0A");
	CHECK(sw == 0x6709 || sw == 0x6700);
	sw = tx("A0B0 000A 01");
	CHECK((sw >> 8) == 0x6B);
	sw = tx("A0B0 0005 05");
	CHECK(sw != SW_OK && (sw >> 8) != 0x9F);
	put_back();
}

/* 6.6.2.4 UPDATE BINARY on EF.Kc */
void t_c51017_update_binary(void)
{
	static const uint8_t a[9] = { 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9 };
	uint8_t want[9];

	need_chv1();
	REQUIRE(sel_path(DF_GSM, 0, 0) == SW_OK && verify1(conf.pin1) == SW_OK);
	save_kc();
	REQUIRE(tx("A0D6 0000 09 FFFFFFFFFFFFFFFFFF") == SW_OK);
	reset();
	REQUIRE(sel_path(DF_GSM, 0, EF_KC) == SW_OK);
	CHECK_SW(tx("A0D6 0000 09 %s", kc_a), SW_ACCESS);
	CHECK_SW(verify1(conf.pin1), SW_OK);
	CHECK_SW(tx("A0B0 0000 09"), SW_OK);
	CHECK(rsp_all(0xFF, 9));
	CHECK_SW(tx("A0D6 0000 09 %s", kc_a), SW_OK);
	CHECK_SW(tx("A0B0 0000 09"), SW_OK);
	CHECK(rsp_len == 9 && !memcmp(rsp, a, 9));
	CHECK_SW(tx("A0D6 0000 01 E4"), SW_OK);
	memcpy(want, a, 9);
	want[0] = 0xE4;
	CHECK_SW(tx("A0B0 0000 09"), SW_OK);
	CHECK(rsp_len == 9 && !memcmp(rsp, want, 9));
	CHECK_SW(tx("A0D6 0001 01 E5"), SW_OK);
	want[1] = 0xE5;
	CHECK_SW(tx("A0B0 0000 09"), SW_OK);
	CHECK(rsp_len == 9 && !memcmp(rsp, want, 9));
	put_back();
}

/* The EF.ADN patterns of 6.6.2.5 and 6.6.2.6: '10' .. '1F', '20' .. '2F',
 * 'E0' .. 'EF', 'F0' .. 'FF' */
static void adn_patterns(uint8_t p[4][16])
{
	int i;

	for (i = 0; i < 16; i++) {
		p[0][i] = (uint8_t)(0x10 + i);
		p[1][i] = (uint8_t)(0x20 + i);
		p[2][i] = (uint8_t)(0xE0 + i);
		p[3][i] = (uint8_t)(0xF0 + i);
	}
}

/* rsp is the record r of the ADN patterns (16 bytes, 'FF' after) */
static bool is_adn(const uint8_t p[16], size_t rl)
{
	size_t i;

	if (rsp_len != rl || memcmp(rsp, p, 16))
		return false;
	for (i = 16; i < rl; i++)
		if (rsp[i] != 0xFF)
			return false;
	return true;
}

/* Set up EF.ADN with the patterns and EF.ACM with '0X 0X 0X'; reset */
static void setup_records(uint8_t p[4][16], int acm_kind)
{
	uint8_t acm[32][3];

	need_chv1();
	REQUIRE(sel_path(DF_GSM, 0, 0) == SW_OK && verify1(conf.pin1) == SW_OK);
	save_adn();
	adn_patterns(p);
	fill_adn((const uint8_t(*)[16])p);
	if (acm_kind >= 0 && sel_path(DF_GSM, 0, EF_ACM) == SW_OK) {
		save_acm();
		acm_pattern(acm, saved.acm_recs, acm_kind);
		fill_acm((const uint8_t(*)[3])acm, saved.acm_recs);
	}
	reset();
}

/* 6.6.2.5 READ RECORD, procedures 1 and 2 */
void t_c51017_read_record(void)
{
	uint8_t p[4][16];
	size_t rl, n, x;

	setup_records(p, 0);
	rl = saved.adn_rec_len;
	n = saved.adn_recs;
	x = saved.acm_recs;
	/* procedure 1 */
	REQUIRE(sel_path(DF_TELECOM, 0, EF_ADN) == SW_OK);
	CHECK_SW(read_rec(1, 0x04, rl), SW_ACCESS);
	CHECK_SW(verify1(conf.pin1), SW_OK);
	CHECK_SW(read_rec(1, 0x04, rl), SW_OK);
	CHECK(is_adn(p[0], rl));
	REQUIRE(sel_path(DF_TELECOM, 0, EF_ADN) == SW_OK);
	CHECK_SW(read_rec(0, 0x02, rl), SW_OK);
	CHECK_SW(read_rec(2, 0x04, rl), SW_OK);
	CHECK(is_adn(p[1], rl));
	CHECK_SW(read_rec(0, 0x04, rl), SW_OK);
	CHECK(is_adn(p[0], rl));
	CHECK_SW(read_rec(0, 0x02, rl), SW_OK);
	CHECK(is_adn(p[1], rl));
	CHECK_SW(read_rec((uint8_t)n, 0x04, rl), SW_OK);
	CHECK(is_adn(p[3], rl));
	CHECK_SW(read_rec((uint8_t)(n + 1), 0x04, rl), SW_OUT_OF_RANGE);
	CHECK_SW(read_rec(0, 0x04, rl), SW_OK);
	CHECK(is_adn(p[1], rl));
	if (x) {
		REQUIRE(sel_path(DF_GSM, 0, EF_ACM) == SW_OK);
		CHECK_SW(read_rec(0, 0x04, 3), SW_OK);
		CHECK(rsp_all(0x01, 3));
		CHECK_SW(read_rec(3, 0x04, 3), SW_OK);
		CHECK(rsp_all(0x03, 3));
		CHECK_SW(read_rec((uint8_t)(x + 1), 0x04, 3), SW_OUT_OF_RANGE);
		CHECK_SW(read_rec(0, 0x04, 3), SW_OK);
		CHECK(rsp_all(0x01, 3));
	}
	/* procedure 2 */
	reset();
	REQUIRE(sel_path(DF_GSM, 0, 0) == SW_OK);
	CHECK_SW(verify1(conf.pin1), SW_OK);
	REQUIRE(sel_path(DF_TELECOM, 0, EF_ADN) == SW_OK);
	CHECK_SW(read_rec(0, 0x02, rl), SW_OK);
	CHECK(is_adn(p[0], rl));
	CHECK_SW(read_rec(0, 0x04, rl), SW_OK);
	CHECK(is_adn(p[0], rl));
	CHECK_SW(read_rec(0xFF, 0x02, rl), SW_OK);
	CHECK(is_adn(p[1], rl));
	CHECK_SW(read_rec(0, 0x04, rl), SW_OK);
	CHECK(is_adn(p[1], rl));
	REQUIRE(sel(EF_ADN) == SW_OK);
	CHECK_SW(read_rec(0, 0x03, rl), SW_OK);
	CHECK(is_adn(p[3], rl));
	CHECK_SW(read_rec(0, 0x02, rl), SW_OUT_OF_RANGE);
	CHECK_SW(read_rec(0, 0x04, rl), SW_OK);
	CHECK(is_adn(p[3], rl));
	CHECK_SW(read_rec(0xFF, 0x03, rl), SW_OK);
	CHECK(is_adn(p[2], rl));
	REQUIRE(sel(EF_ADN) == SW_OK);
	CHECK_SW(read_rec(0, 0x02, rl), SW_OK);
	CHECK_SW(read_rec(0, 0x03, rl), SW_OUT_OF_RANGE);
	CHECK_SW(read_rec(0, 0x04, rl), SW_OK);
	CHECK(is_adn(p[0], rl));
	if (x) {
		REQUIRE(sel_path(DF_GSM, 0, EF_ACM) == SW_OK);
		CHECK_SW(read_rec(0, 0x03, 3), SW_OK);
		CHECK(rsp_all((uint8_t)x, 3));
		CHECK_SW(read_rec(0, 0x04, 3), SW_OK);
		CHECK(rsp_all((uint8_t)x, 3));
		CHECK_SW(read_rec(0, 0x02, 3), SW_OK);
		CHECK(rsp_all(0x01, 3));
		CHECK_SW(read_rec(0, 0x04, 3), SW_OK);
		CHECK(rsp_all(0x01, 3));
	}
	put_back();
}

/* 6.6.2.6 UPDATE RECORD, procedures 1 and 2 */
void t_c51017_update_record(void)
{
	uint8_t p[4][16];
	size_t rl, n, x;
	uint16_t sw;

	setup_records(p, 0);
	rl = saved.adn_rec_len;
	n = saved.adn_recs;
	x = saved.acm_recs;
	/* procedure 1 */
	REQUIRE(sel_path(DF_TELECOM, 0, EF_ADN) == SW_OK);
	CHECK_SW(update_rec(1, 0x04, rl, 0xC1), SW_ACCESS);
	CHECK_SW(verify1(conf.pin1), SW_OK);
	CHECK_SW(update_rec(1, 0x04, rl, 0xC2), SW_OK);
	CHECK_SW(read_rec(1, 0x04, rl), SW_OK);
	CHECK(rsp_all(0xC2, rl));
	REQUIRE(sel_path(DF_TELECOM, 0, EF_ADN) == SW_OK);
	CHECK_SW(update_rec(0, 0x02, rl, 0xD0), SW_OK);
	CHECK_SW(update_rec(2, 0x04, rl, 0xC3), SW_OK);
	CHECK_SW(read_rec(2, 0x04, rl), SW_OK);
	CHECK(rsp_all(0xC3, rl));
	CHECK_SW(update_rec(0, 0x04, rl, 0xC4), SW_OK);
	CHECK_SW(read_rec(1, 0x04, rl), SW_OK);
	CHECK(rsp_all(0xC4, rl));
	CHECK_SW(update_rec(0, 0x02, rl, 0xC5), SW_OK);
	CHECK_SW(read_rec(2, 0x04, rl), SW_OK);
	CHECK(rsp_all(0xC5, rl));
	CHECK_SW(update_rec((uint8_t)n, 0x04, rl, 0xC7), SW_OK);
	CHECK_SW(read_rec((uint8_t)n, 0x04, rl), SW_OK);
	CHECK(rsp_all(0xC7, rl));
	CHECK_SW(update_rec((uint8_t)(n + 1), 0x04, rl, 0xC8), SW_OUT_OF_RANGE);
	CHECK_SW(update_rec(0, 0x04, rl, 0xC9), SW_OK);
	CHECK_SW(read_rec(2, 0x04, rl), SW_OK);
	CHECK(rsp_all(0xC9, rl));
	if (x) {
		REQUIRE(sel_path(DF_GSM, 0, EF_ACM) == SW_OK);
		sw = update_rec(0, 0x04, 3, 0xCA);
		CHECK((sw >> 8) == 0x6B);
		sw = update_rec(3, 0x04, 3, 0xCB);
		CHECK((sw >> 8) == 0x6B);
	}
	/* procedure 2 */
	reset();
	REQUIRE(sel_path(DF_GSM, 0, 0) == SW_OK);
	CHECK_SW(verify1(conf.pin1), SW_OK);
	REQUIRE(sel_path(DF_TELECOM, 0, EF_ADN) == SW_OK);
	CHECK_SW(update_rec(0, 0x02, rl, 0xC2), SW_OK);
	CHECK_SW(read_rec(1, 0x04, rl), SW_OK);
	CHECK(rsp_all(0xC2, rl));
	CHECK_SW(update_rec(0, 0x04, rl, 0xC3), SW_OK);
	CHECK_SW(read_rec(1, 0x04, rl), SW_OK);
	CHECK(rsp_all(0xC3, rl));
	CHECK_SW(update_rec(0xFF, 0x02, rl, 0xC4), SW_OK);
	CHECK_SW(read_rec(2, 0x04, rl), SW_OK);
	CHECK(rsp_all(0xC4, rl));
	CHECK_SW(update_rec(0, 0x04, rl, 0xC5), SW_OK);
	CHECK_SW(read_rec(2, 0x04, rl), SW_OK);
	CHECK(rsp_all(0xC5, rl));
	REQUIRE(sel(EF_ADN) == SW_OK);
	CHECK_SW(update_rec(0, 0x03, rl, 0xC6), SW_OK);
	CHECK_SW(read_rec((uint8_t)n, 0x04, rl), SW_OK);
	CHECK(rsp_all(0xC6, rl));
	CHECK_SW(update_rec(0, 0x02, rl, 0xC7), SW_OUT_OF_RANGE);
	CHECK_SW(update_rec(0, 0x04, rl, 0xC8), SW_OK);
	CHECK_SW(read_rec((uint8_t)n, 0x04, rl), SW_OK);
	CHECK(rsp_all(0xC8, rl));
	CHECK_SW(update_rec(0xFF, 0x03, rl, 0xC9), SW_OK);
	CHECK_SW(read_rec((uint8_t)(n - 1), 0x04, rl), SW_OK);
	CHECK(rsp_all(0xC9, rl));
	REQUIRE(sel(EF_ADN) == SW_OK);
	CHECK_SW(update_rec(0, 0x02, rl, 0xCA), SW_OK);
	CHECK_SW(update_rec(0, 0x03, rl, 0xCB), SW_OUT_OF_RANGE);
	CHECK_SW(update_rec(0, 0x04, rl, 0xCC), SW_OK);
	CHECK_SW(read_rec(1, 0x04, rl), SW_OK);
	CHECK(rsp_all(0xCC, rl));
	if (x) {
		REQUIRE(sel_path(DF_GSM, 0, EF_ACM) == SW_OK);
		CHECK_SW(update_rec(0, 0x03, 3, 0xCD), SW_OK);
		CHECK_SW(read_rec(1, 0x04, 3), SW_OK);
		CHECK(rsp_all(0xCD, 3));
		sw = update_rec(0, 0x02, 3, 0xC2);
		CHECK((sw >> 8) == 0x6B);
	}
	put_back();
}

/* 6.6.2.7 SEEK on EF.ADN: records 1 and 2 'A0 A1 A2 ...' */
void t_c51017_seek(void)
{
	uint8_t p[4][16];
	size_t rl, i;
	char pat[2 * 256 + 1];

	need_chv1();
	REQUIRE(sel_path(DF_GSM, 0, 0) == SW_OK && verify1(conf.pin1) == SW_OK);
	save_adn();
	memset(p, 0xFF, sizeof(p));
	for (i = 0; i < 13; i++) {
		p[0][3 + i] = (uint8_t)(0x11 + i);
		p[1][3 + i] = (uint8_t)(0x21 + i);
	}
	p[0][0] = p[1][0] = 0xA0;
	p[0][1] = p[1][1] = 0xA1;
	p[0][2] = p[1][2] = 0xA2;
	fill_adn((const uint8_t(*)[16])p);
	reset();
	rl = saved.adn_rec_len;

	REQUIRE(sel_path(DF_TELECOM, 0, EF_ADN) == SW_OK);
	CHECK_SW(tx("A0A2 0000 01 A0"), SW_ACCESS);
	CHECK_SW(verify1(conf.pin1), SW_OK);
	CHECK_SW(tx("A0A2 0000 01 A0"), SW_OK);
	REQUIRE(sel_path(DF_TELECOM, 0, EF_ADN) == SW_OK);
	CHECK_SW(tx("A0A2 0010 01 A0"), 0x9F01);
	CHECK(tx("A0C0 0000 01") == SW_OK && rsp_len == 1 && rsp[0] == 1);
	CHECK_SW(tx("A0A2 0010 03 A0A1A2"), 0x9F01);
	CHECK(tx("A0C0 0000 01") == SW_OK && rsp_len == 1 && rsp[0] == 1);
	CHECK_SW(tx("A0A2 0011 03 A0A1A2"), 0x9F01);
	CHECK(tx("A0C0 0000 01") == SW_OK && rsp_len == 1 && rsp[0] == 2);
	CHECK_SW(tx("A0A2 0013 10 A0A1A2111213141516171819 1A1B1C1D"), 0x9F01);
	CHECK(tx("A0C0 0000 01") == SW_OK && rsp_len == 1 && rsp[0] == 1);
	CHECK_SW(tx("A0A2 0012 03 A0A1A2"), 0x9F01);
	CHECK(tx("A0C0 0000 01") == SW_OK && rsp_len == 1 && rsp[0] == 2);
	REQUIRE(sel(EF_ADN) == SW_OK);
	CHECK_SW(tx("A0A2 0012 03 A0A1A2"), 0x9F01);
	CHECK(tx("A0C0 0000 01") == SW_OK && rsp_len == 1 && rsp[0] == 1);
	REQUIRE(sel(EF_ADN) == SW_OK);
	CHECK_SW(tx("A0A2 0013 03 A0A1A2"), 0x9F01);
	CHECK(tx("A0C0 0000 01") == SW_OK && rsp_len == 1 && rsp[0] == 2);
	CHECK_SW(read_rec(0, 0x04, rl), SW_OK);
	CHECK(is_adn(p[1], rl));
	CHECK_SW(tx("A0A2 0010 05 A1A2111213"), SW_NOT_FOUND);
	CHECK_SW(read_rec(0, 0x04, rl), SW_OK);
	CHECK(is_adn(p[1], rl));
	REQUIRE(sel_path(DF_TELECOM, 0, EF_ADN) == SW_OK);
	for (i = 0; i <= rl && i < 256; i++)
		snprintf(pat + 2 * i, 3, "FF");
	CHECK((tx("A0A2 0010 %02X %s", (unsigned int)(rl + 1), pat) >> 8) == 0x67);
	put_back();
}

/* 6.6.2.8 INCREASE on EF.ACM, all records '00 00 01' */
void t_c51017_increase(void)
{
	uint8_t acm[32][3];

	need_chv1();
	REQUIRE(sel_path(DF_GSM, 0, 0) == SW_OK && verify1(conf.pin1) == SW_OK);
	save_acm();
	acm_pattern(acm, saved.acm_recs, 2);
	fill_acm((const uint8_t(*)[3])acm, saved.acm_recs);
	reset();
	REQUIRE(sel_path(DF_GSM, 0, EF_ACM) == SW_OK);
	CHECK_SW(tx("A032 0000 03 000002"), SW_ACCESS);
	CHECK_SW(verify1(conf.pin1), SW_OK);
	CHECK_SW(tx("A032 0000 03 000003"), 0x9F06);
	CHECK(tx("A0C0 0000 06") == SW_OK && rsp_len == 6 && !memcmp(rsp, "\x00\x00\x04\x00\x00\x03", 6));
	CHECK_SW(tx("A032 0000 03 010200"), 0x9F06);
	CHECK(tx("A0C0 0000 06") == SW_OK && rsp_len == 6 && !memcmp(rsp, "\x01\x02\x04\x01\x02\x00", 6));
	CHECK_SW(read_rec(1, 0x04, 3), SW_OK);
	CHECK(rsp_len == 3 && !memcmp(rsp, "\x01\x02\x04", 3));
	CHECK_SW(tx("A032 0000 03 FF0000"), 0x9850);
	CHECK_SW(tx("A032 0000 03 00FFFD"), 0x9F06);
	CHECK(tx("A0C0 0000 06") == SW_OK && rsp_len == 6 && !memcmp(rsp, "\x02\x02\x01\x00\xFF\xFD", 6));
	put_back();
}

/* ------------------------------------------------ 6.6.2.9 to 6.6.2.13 */

/* EF.Kc readable: '9000', or '9804' */
static uint16_t read_kc2(void)
{
	REQUIRE(sel_path(DF_GSM, 0, EF_KC) == SW_OK);
	return tx("A0B0 0000 02");
}

static uint16_t read_loci2(void)
{
	REQUIRE(sel_path(DF_GSM, 0, EF_LOCI) == SW_OK);
	return tx("A0B0 0000 02");
}

static void df_gsm_status(void)
{
	REQUIRE(sel(DF_GSM) == SW_OK);
	REQUIRE(status() == SW_OK);
}

/* 6.6.2.9 VERIFY CHV */
void t_c51017_verify_chv(void)
{
	uint8_t wrong[8];

	need_chv1();
	wrong_of(wrong, conf.pin1);
	CHECK_SW(read_kc2(), SW_ACCESS);
	CHECK_SW(verify1(conf.pin1), SW_OK);
	CHECK_SW(read_kc2(), SW_OK);
	CHECK_SW(verify1(wrong), SW_ACCESS);
	df_gsm_status();
	CHECK(chv1_tries() == 2);
	CHECK_SW(verify1(conf.pin1), SW_OK);
	df_gsm_status();
	CHECK(chv1_tries() == 3);
	CHECK_SW(verify1(wrong), SW_ACCESS);
	CHECK_SW(verify1(wrong), SW_ACCESS);
	reset();
	CHECK_SW(verify1(wrong), SW_BLOCKED);
	reset();
	CHECK_SW(verify1(conf.pin1), SW_BLOCKED);
	CHECK_SW(read_kc2(), SW_ACCESS);
	CHECK_SW(chv("2C 0000", conf.puk1, conf.pin1), SW_OK);
	CHECK_SW(chv("26 0001", conf.pin1, NULL), SW_OK);
	reset();
	CHECK_SW(read_kc2(), SW_OK);
	CHECK_SW(verify1(conf.pin1), SW_CONTRADICTION);
	/* enabled again, as need_chv1() left it */
	CHECK_SW(chv("28 0001", conf.pin1, NULL), SW_OK);
	put_back();
}

/* 6.6.2.10 CHANGE CHV: to '33333333', blocked, unblocked to '55555555',
 * back to the PIN of the description */
void t_c51017_change_chv(void)
{
	uint8_t wrong[8], c3[8], c5[8], c7[8];

	need_chv1();
	wrong_of(wrong, conf.pin1);
	chv_of(c3, '3');
	chv_of(c5, '5');
	chv_of(c7, '7');
	CHECK_SW(chv("24 0001", wrong, c3), SW_ACCESS);
	df_gsm_status();
	CHECK(chv1_tries() == 2);
	CHECK_SW(chv("24 0001", conf.pin1, c3), SW_OK);
	df_gsm_status();
	CHECK(chv1_tries() == 3);
	CHECK_SW(chv("24 0001", conf.pin1, c5), SW_ACCESS);
	CHECK_SW(chv("24 0001", c5, c3), SW_ACCESS);
	reset();
	CHECK_SW(chv("24 0001", conf.pin1, c5), SW_BLOCKED);
	reset();
	CHECK_SW(chv("24 0001", c3, c5), SW_BLOCKED);
	CHECK_SW(chv("2C 0000", conf.puk1, c5), SW_OK);
	CHECK_SW(chv("26 0001", c5, NULL), SW_OK);
	reset();
	CHECK_SW(chv("24 0001", c5, c7), SW_CONTRADICTION);
	CHECK_SW(chv("28 0001", c5, NULL), SW_OK);
	/* the PIN of the description again */
	CHECK_SW(chv("24 0001", c5, conf.pin1), SW_OK);
	put_back();
}

/* 6.6.2.11 DISABLE CHV */
void t_c51017_disable_chv(void)
{
	uint8_t wrong[8];

	need_chv1();
	wrong_of(wrong, conf.pin1);
	CHECK_SW(read_loci2(), SW_ACCESS);
	CHECK_SW(chv("26 0001", wrong, NULL), SW_ACCESS);
	CHECK_SW(tx("A0B0 0000 02"), SW_ACCESS);
	CHECK_SW(status(), SW_OK);
	CHECK(!df_chv1_disabled() && chv1_tries() == 2);
	CHECK_SW(chv("26 0001", conf.pin1, NULL), SW_OK);
	CHECK_SW(status(), SW_OK);
	CHECK(df_chv1_disabled() && chv1_tries() == 3);
	CHECK_SW(chv("28 0001", conf.pin1, NULL), SW_OK);
	CHECK_SW(tx("A0B0 0000 02"), SW_OK);
	CHECK_SW(chv("26 0001", wrong, NULL), SW_ACCESS);
	CHECK_SW(chv("26 0001", wrong, NULL), SW_ACCESS);
	reset();
	CHECK_SW(chv("26 0001", wrong, NULL), SW_BLOCKED);
	reset();
	CHECK_SW(chv("26 0001", conf.pin1, NULL), SW_BLOCKED);
	CHECK_SW(chv("2C 0000", conf.puk1, conf.pin1), SW_OK);
	CHECK_SW(chv("26 0001", conf.pin1, NULL), SW_OK);
	CHECK_SW(chv("26 0001", conf.pin1, NULL), SW_CONTRADICTION);
	CHECK_SW(chv("28 0001", conf.pin1, NULL), SW_OK);
	put_back();
}

/* 6.6.2.12 ENABLE CHV, from CHV1 disabled */
void t_c51017_enable_chv(void)
{
	uint8_t wrong[8];
	uint16_t sw;

	need_chv1();
	wrong_of(wrong, conf.pin1);
	REQUIRE(chv("26 0001", conf.pin1, NULL) == SW_OK);
	reset();
	CHECK_SW(read_loci2(), SW_OK);
	CHECK_SW(chv("28 0001", wrong, NULL), SW_ACCESS);
	CHECK_SW(tx("A0B0 0000 02"), SW_OK);
	CHECK_SW(status(), SW_OK);
	CHECK(df_chv1_disabled() && chv1_tries() == 2);
	CHECK_SW(chv("28 0001", conf.pin1, NULL), SW_OK);
	CHECK_SW(status(), SW_OK);
	CHECK(!df_chv1_disabled() && chv1_tries() == 3);
	reset();
	CHECK_SW(read_loci2(), SW_ACCESS);
	CHECK_SW(chv("26 0001", conf.pin1, NULL), SW_OK);
	CHECK_SW(chv("28 0001", wrong, NULL), SW_ACCESS);
	CHECK_SW(chv("28 0001", wrong, NULL), SW_ACCESS);
	reset();
	CHECK_SW(chv("28 0001", wrong, NULL), SW_BLOCKED);
	reset();
	sw = chv("28 0001", conf.pin1, NULL);
	CHECK(sw == SW_BLOCKED || sw == SW_CONTRADICTION);
	CHECK_SW(chv("2C 0000", conf.puk1, conf.pin1), SW_OK);
	CHECK_SW(chv("28 0001", conf.pin1, NULL), SW_CONTRADICTION);
	put_back();
}

/* 6.6.2.13 UNBLOCK CHV, procedure 1 */
void t_c51017_unblock_chv(void)
{
	uint8_t wrong[8], wrong_puk[8];

	need_chv1();
	wrong_of(wrong, conf.pin1);
	wrong_of(wrong_puk, conf.puk1);
	REQUIRE(sel_path(DF_GSM, 0, EF_KC) == SW_OK);
	CHECK_SW(verify1(conf.pin1), SW_OK);
	CHECK_SW(chv("2C 0000", wrong_puk, conf.pin1), SW_ACCESS);
	CHECK_SW(status(), SW_OK);
	CHECK(!df_chv1_disabled() && chv1_tries() == 3 && unblock1_tries() == 9);
	CHECK_SW(chv("26 0001", conf.pin1, NULL), SW_OK);
	CHECK_SW(chv("2C 0000", wrong_puk, conf.pin1), SW_ACCESS);
	CHECK_SW(status(), SW_OK);
	CHECK(df_chv1_disabled() && chv1_tries() == 3 && unblock1_tries() == 8);
	CHECK_SW(chv("2C 0000", conf.puk1, conf.pin1), SW_OK);
	CHECK_SW(status(), SW_OK);
	CHECK(!df_chv1_disabled() && chv1_tries() == 3 && unblock1_tries() == 10);
	CHECK_SW(verify1(wrong), SW_ACCESS);
	reset();
	CHECK_SW(chv("2C 0000", conf.puk1, conf.pin1), SW_OK);
	df_gsm_status();
	CHECK(chv1_tries() == 3);
	CHECK_SW(read_kc2(), SW_OK);
	put_back();
}

/* ---------------------------------------- 6.6.2.14 to 6.6.2.18 */

/* 6.6.2.14 INVALIDATE of EF.LOCI */
void t_c51017_invalidate(void)
{
	need_chv1();
	REQUIRE(sel_path(DF_GSM, 0, 0) == SW_OK && verify1(conf.pin1) == SW_OK);
	save_loci();
	reset();
	REQUIRE(sel_path(DF_GSM, 0, EF_LOCI) == SW_OK);
	CHECK_SW(tx("A004 0000 00"), SW_ACCESS);
	need_adm();
	REQUIRE(sel(EF_LOCI) == SW_OK);
	CHECK(rsp_len >= 12 && (rsp[11] & 0x01));
	CHECK_SW(tx("A004 0000 00"), SW_OK);
	CHECK(sel(EF_LOCI) == SW_OK);
	CHECK(rsp_len >= 12 && !(rsp[11] & 0x01));
	CHECK_SW(verify1(conf.pin1), SW_OK);
	CHECK_SW(tx("A0D6 0000 01 C1"), SW_INVALIDATED);
	CHECK_SW(tx("A0B0 0000 0B"), SW_INVALIDATED);
	CHECK_SW(tx("A044 0000 00"), SW_OK);
	put_back();
}

/* 6.6.2.15 REHABILITATE of EF.LOCI */
void t_c51017_rehabilitate(void)
{
	need_chv1();
	REQUIRE(sel_path(DF_GSM, 0, 0) == SW_OK && verify1(conf.pin1) == SW_OK);
	save_loci();
	need_adm();
	REQUIRE(sel_path(DF_GSM, 0, EF_LOCI) == SW_OK);
	REQUIRE(tx("A004 0000 00") == SW_OK);
	reset();
	REQUIRE(sel_path(DF_GSM, 0, EF_LOCI) == SW_OK);
	CHECK_SW(tx("A044 0000 00"), SW_ACCESS);
	need_adm();
	REQUIRE(sel(EF_LOCI) == SW_OK);
	CHECK(rsp_len >= 12 && !(rsp[11] & 0x01));
	CHECK_SW(tx("A044 0000 00"), SW_OK);
	REQUIRE(sel(EF_LOCI) == SW_OK);
	CHECK(rsp_len >= 12 && (rsp[11] & 0x01));
	CHECK_SW(verify1(conf.pin1), SW_OK);
	CHECK_SW(tx("A0D6 0000 01 D1"), SW_OK);
	put_back();
}

/* 6.6.2.16 RUN GSM ALGORITHM: before CHV1, outside DF_GSM, then SRES and Kc
 * (their values: test gsm/gsm_algorithm) */
void t_c51017_run_gsm(void)
{
	static const char r[] = "000102030405060708090A0B0C0D0E0F";

	need_chv1();
	REQUIRE(sel(DF_GSM) == SW_OK);
	CHECK_SW(tx("A088 0000 10 %s", r), SW_ACCESS);
	reset();
	CHECK_SW(verify1(conf.pin1), SW_OK);
	CHECK_SW(tx("A088 0000 10 %s", r), SW_INCONSISTENT);
	REQUIRE(sel(DF_GSM) == SW_OK);
	CHECK_SW(tx("A088 0000 10 %s", r), 0x9F0C);
	CHECK(tx("A0C0 0000 0C") == SW_OK && rsp_len == 12);
	put_back();
}

/* 6.6.2.17 SLEEP */
void t_c51017_sleep(void)
{
	CHECK_SW(tx("A0FA 0000 00"), SW_OK);
}

/* 6.6.2.18 GET RESPONSE as the first command (the MF), not after STATUS */
void t_c51017_get_response(void)
{
	uint16_t sw;

	CHECK_SW(tx("A0C0 0000 08"), SW_OK);
	CHECK(rsp_len == 8 && fid_of() == MF);
	CHECK_SW(status(), SW_OK);
	sw = tx("A0C0 0000 05");
	CHECK((sw >> 8) == 0x6F);
}
