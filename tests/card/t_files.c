/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * ATR and the file system of the UICC and the USIM (ETSI TS 102 221 6, 8,
 * 11.1; 3GPP TS 31.102 4).
 */

#include <string.h>
#include "test.h"

/* ATR (ISO/IEC 7816-3 8): TS, T0, the interface bytes, the historical bytes
 * and TCK, which must make the XOR of T0..TCK zero when a protocol other than
 * T=0 is offered */
void t_atr(void)
{
	uint8_t atr[40], y, x = 0;
	size_t len = sizeof(atr), pos = 2, hist, i;
	bool only_t0 = true;

	REQUIRE(card_reset(the_card, atr, &len) == 0);
	REQUIRE(len >= 2);
	CHECK(atr[0] == 0x3B || atr[0] == 0x3F);
	hist = atr[1] & 0x0F;
	y = atr[1] >> 4;
	if (conf.have_ta1) {
		CHECK(y & 1);
		CHECK(len > 2 && atr[2] == conf.ta1);
	}
	while (y) {
		pos += (size_t)((y & 1) + ((y >> 1) & 1) + ((y >> 2) & 1));
		if (!(y & 8))
			break;
		REQUIRE(pos < len);
		if ((atr[pos] & 0x0F) != 0)
			only_t0 = false;
		y = atr[pos] >> 4;
		pos++;
	}
	REQUIRE(pos + hist <= len);
	note("%zu historical bytes, protocols %s", hist, only_t0 ? "T=0" : "T=0 and others");
	if (hist)
		CHECK(atr[pos] == 0x80 || atr[pos] == 0x00 || atr[pos] == 0x10);
	if (!only_t0) {
		REQUIRE(len == pos + hist + 1);
		for (i = 1; i < len; i++)
			x ^= atr[i];
		CHECK(x == 0);
	}
}

/* SELECT MF: FCP template with a DF descriptor, FID '3F00', life cycle
 * status and the PIN status template (TS 102 221 11.1.1.3) */
void t_select_mf(void)
{
	const uint8_t *fcp, *v;
	size_t fcp_len, n;

	REQUIRE(tx("00A4 0004 02 3F00 00") == 0x9000);
	REQUIRE(rsp_len > 2 && rsp[0] == 0x62);
	fcp = rsp + 2;
	fcp_len = rsp_len - 2;
	CHECK((v = tlv_find(fcp, fcp_len, 0x82, &n)) && n >= 2 && (v[0] & 0x38) == 0x38);
	CHECK((v = tlv_find(fcp, fcp_len, 0x83, &n)) && n == 2 && v[0] == 0x3F && v[1] == 0x00);
	CHECK(tlv_find(fcp, fcp_len, 0x8A, &n) != NULL);
	CHECK(tlv_find(fcp, fcp_len, 0xC6, &n) != NULL);
	/* STATUS gives the FCP of the current DF */
	CHECK_SW(tx("80F2 0000 00"), 0x9000);
	CHECK(rsp_len > 2 && rsp[0] == 0x62);
}

/* EF.ICCID: 10 bytes, the digits of the description (TS 102 221 13.2) */
void t_iccid(void)
{
	char digits[21];
	size_t i;

	select_mf();
	REQUIRE(tx("00A4 0004 02 2FE2 00") == 0x9000);
	REQUIRE(tx("00B0 0000 0A") == 0x9000 && rsp_len == 10);
	for (i = 0; i < 10; i++) {
		digits[2 * i] = "0123456789ABCDEF"[rsp[i] & 0x0F];
		digits[2 * i + 1] = "0123456789ABCDEF"[rsp[i] >> 4];
	}
	digits[20] = 0;
	note("ICCID %s", digits);
	if (conf.iccid[0])
		CHECK(strncmp(digits, conf.iccid, strlen(conf.iccid)) == 0);
	/* beyond the end: '6B00' */
	CHECK_SW(tx("00B0 0020 01"), 0x6B00);
	/* not writeable without ADM */
	CHECK_SW(tx("00D6 0000 01 00"), 0x6982);
}

/* EF.DIR lists the USIM (TS 102 221 13.1) */
void t_dir(void)
{
	static const uint8_t usim[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02 };
	const uint8_t *app, *aid;
	size_t n, an;
	bool found = false;
	int rec;

	select_mf();
	REQUIRE(tx("00A4 0004 02 2F00 00") == 0x9000);
	for (rec = 1; rec < 16 && !found; rec++) {
		if (tx("00B2 %02X04 00", rec) != 0x9000)
			break;
		if ((app = tlv_find(rsp, rsp_len, 0x61, &n)) && (aid = tlv_find(app, n, 0x4F, &an)) &&
		    an >= sizeof(usim) && !memcmp(aid, usim, sizeof(usim)))
			found = true;
	}
	CHECK(found);
	/* a record that is not there */
	CHECK_SW(tx("00B2 FE04 00"), 0x6A83);
}

/* Errors of selection and reading (TS 102 221 10.2.1.5) */
void t_errors(void)
{
	select_mf();
	CHECK_SW(tx("00A4 0004 02 2F99 00"), 0x6A82);
	/* no current EF */
	CHECK_SW(tx("00B0 0000 01"), 0x6986);
	/* wrong class ('A0' is the GSM interface of a card with an R-UIM or
	 * a SIM, t_ruim.c) */
	CHECK_SW(tx("B0A4 0004 02 3F00 00"), 0x6E00);
	/* unknown instruction */
	CHECK_SW(tx("0050 0000 00"), 0x6D00);
}

/* ADF.USIM by its AID, EF.IMSI by FID and by SFI (TS 31.102 4.2.2) */
void t_usim(void)
{
	const uint8_t *v;
	char digits[17];
	size_t n, i, d = 0;
	uint8_t imsi[9];

	REQUIRE(tx("00A4 0404 07 A0000000871002 00") == 0x9000);
	CHECK((v = tlv_find(rsp + 2, rsp_len - 2, 0x84, &n)) && n >= 7);
	verify_pin1();
	REQUIRE(tx("00A4 0004 02 6F07 00") == 0x9000);
	REQUIRE(tx("00B0 0000 09") == 0x9000 && rsp_len == 9);
	memcpy(imsi, rsp, 9);
	for (i = 1; i <= imsi[0] && i < 9; i++) {
		if (i > 1 && (imsi[i] & 0x0F) != 0x0F)
			digits[d++] = (char)('0' + (imsi[i] & 0x0F));
		if ((imsi[i] >> 4) != 0x0F)
			digits[d++] = (char)('0' + (imsi[i] >> 4));
	}
	digits[d] = 0;
	note("IMSI %s", digits);
	if (conf.imsi[0])
		CHECK(strcmp(digits, conf.imsi) == 0);
	/* SFI '07' */
	CHECK_SW(tx("00B0 8700 09"), 0x9000);
	CHECK(rsp_len == 9 && !memcmp(rsp, imsi, 9));
	/* only ADM may write it */
	CHECK_SW(tx("00D6 0000 01 08"), 0x6982);
}

/* DF.5GS (TS 31.102 4.4.11): 5GS location by SFI, routing indicator */
void t_5gs(void)
{
	select_usim();
	verify_pin1();
	REQUIRE(tx("00A4 0004 02 5FC0 00") == 0x9000);
	CHECK_SW(tx("00B0 8100 14"), 0x9000);
	CHECK(rsp_len == 20);
	CHECK_SW(tx("00A4 0004 02 4F0A 00"), 0x9000);
	CHECK_SW(tx("00B0 0000 04"), 0x9000);
	CHECK(rsp_len == 4 && (rsp[0] & 0x0F) <= 9);
}
