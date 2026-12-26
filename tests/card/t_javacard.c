/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Java Card applets through the ISD, for a card with the feature javacard
 * and the SCP03 keys of the description:
 *
 * - javacard_basic: LOAD of the test applet Basic (tests/javacard, its load
 *   file in tests/jcvm/caps.h), INSTALL [for install and make selectable]
 *   with application data, SELECT and commands of the virtual machine and
 *   javacard.framework (short arithmetic, exceptions, static fields,
 *   transactions, OwnerPIN, transient arrays over a reset), DELETE with the
 *   instance. The answers are those of the reference implementation (the
 *   Oracle Java Card simulator) for the same commands (tests/jcvm/basic.ok).
 * - javacard_ext: extended length APDUs (Runtime Environment Specification
 *   9.4.4) with the test applets Ext (javacardx.apdu.ExtendedLength) and
 *   Plain: over T=1 as they are, over T=0 in ENVELOPE commands and case 2E
 *   with P3 '00', the responses with GET RESPONSE: 600 bytes of data
 *   received in parts, 400 bytes back reversed, 1000 bytes of response,
 *   Ne, an extended APDU to an applet without ExtendedLength refused.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "card.h"
#include "../jcvm/caps.h"
#include "gp.h"
#include "test.h"

static const uint8_t pkg[] = { 0xF0, 0x55, 0x49, 0x43, 0x43, 0x10 };
static const uint8_t app[] = { 0xF0, 0x55, 0x49, 0x43, 0x43, 0x10, 0x01 };

/* a command and the response data and status word expected */
static void expect(const char *cmd, const char *want)
{
	uint8_t w[300];
	size_t n = hex2bin(w, sizeof(w), want);
	uint16_t sw = tx("%s", cmd);

	if (n < 2 || sw != (uint16_t)(w[n - 2] << 8 | w[n - 1]) || rsp_len != n - 2 || memcmp(rsp, w, n - 2)) {
		char got[2 * 258 + 1];
		size_t i;

		for (i = 0; i < rsp_len && i < 258; i++)
			snprintf(got + 2 * i, 3, "%02x", rsp[i]);
		got[2 * i] = 0;
		note("%s: %s%04x, expected %s", cmd, got, sw, want);
		CHECK(0);
	}
}

void t_javacard_basic(void)
{
	static const uint8_t c9[] = { 0xC9, 0x03, 0xAA, 0xBB, 0xCC };
	uint8_t atr[64];
	size_t l = sizeof(atr);

	if (!gp_open())
		skip("no SCP03 session with the ISD");
	/* left over from an earlier run */
	gp_delete(pkg, sizeof(pkg), true);
	REQUIRE(gp_load(pkg, sizeof(pkg), cap_basic, sizeof(cap_basic)) == 0x9000);
	REQUIRE(gp_install(pkg, sizeof(pkg), app, sizeof(app), app, sizeof(app), c9, sizeof(c9)) == 0x9000);

	expect("00A4 0400 07 F0554943431001 00", "00005e9000");
	expect("803E 0000 00", "c903aabbcc00009000");
	expect("8030 1234 00", "123b122d7f6c02990005edcc91a00246024602041f3f1d3b003400000000123513610f799000");
	expect("8033 0005 00", "6a85");
	expect("8033 0601 00", "00016f0100039000");
	expect("8034 0000 00", "00010900350007fc187fff00039000");
	expect("8037 0000 00", "01010102009000");
	expect("8038 0000 00", "000000c90000010002669000");
	expect("8038 0100 00", "0100000a550063000002669000");
	expect("8039 0000 04 31323334 00", "03009000");
	expect("8039 0100 04 31323335 00", "0002009000");
	expect("8039 0100 04 31323334 00", "0103019000");
	/* CLEAR_ON_RESET and CLEAR_ON_DESELECT after a reset; the static
	 * counter kept */
	REQUIRE(card_reset(the_card, atr, &l) == 0);
	expect("00A4 0400 07 F0554943431001 00", "00005e9000");
	expect("8037 0000 00", "01010102009000");
	expect("8034 0000 00", "00020b00350007fc187fff00039000");

	REQUIRE(gp_open());
	CHECK_SW(gp_delete(pkg, sizeof(pkg), true), 0x9000);
	/* gone */
	CHECK(tx("00A4 0400 07 F0554943431001 00") != 0x9000);
}

static const uint8_t ext_pkg[] = { 0xF0, 0x55, 0x49, 0x43, 0x43, 0xB0 };
static const uint8_t ext_app[] = { 0xF0, 0x55, 0x49, 0x43, 0x43, 0xB0, 0x01 };
static const uint8_t plain_app[] = { 0xF0, 0x55, 0x49, 0x43, 0x43, 0xB0, 0x02 };

static uint8_t ext_rsp[4096];
static size_t ext_rsp_len;

/* an extended APDU: header, Lc (0 for none), data, Le (-1 for none) */
static uint16_t ext(uint8_t ins, uint16_t p1p2, const uint8_t *data, size_t lc, long le)
{
	static uint8_t cmd[7 + 2048 + 2];
	size_t n = 0;
	uint16_t sw;

	cmd[n++] = 0x80;
	cmd[n++] = ins;
	cmd[n++] = (uint8_t)(p1p2 >> 8);
	cmd[n++] = (uint8_t)p1p2;
	cmd[n++] = 0x00;
	if (lc) {
		cmd[n++] = (uint8_t)(lc >> 8);
		cmd[n++] = (uint8_t)lc;
		memcpy(cmd + n, data, lc);
		n += lc;
	}
	if (le >= 0) {
		cmd[n++] = (uint8_t)(le >> 8);
		cmd[n++] = (uint8_t)le;
	}
	sw = card_apdu_ext(the_card, cmd, n, ext_rsp, sizeof(ext_rsp), &ext_rsp_len);
	note("extended %02X, Lc %zu: %zu bytes, %04X", ins, lc, ext_rsp_len, sw);
	return sw;
}

void t_javacard_ext(void)
{
	static uint8_t d[600], want[1000], pattern[2048];
	size_t i, j;
	uint16_t sum = 0;
	bool t1 = !strcmp(card_protocol(the_card), "T=1");

	if (!gp_open())
		skip("no SCP03 session with the ISD");
	gp_delete(ext_pkg, sizeof(ext_pkg), true);
	REQUIRE(gp_load(ext_pkg, sizeof(ext_pkg), cap_ext, sizeof(cap_ext)) == 0x9000);
	REQUIRE(gp_install(ext_pkg, sizeof(ext_pkg), ext_app, sizeof(ext_app), ext_app, sizeof(ext_app), NULL, 0) ==
		0x9000);
	REQUIRE(gp_install(ext_pkg, sizeof(ext_pkg), plain_app, sizeof(plain_app), plain_app, sizeof(plain_app), NULL,
			   0) == 0x9000);
	REQUIRE(tx("00A4 0400 07 F055494343B001 00") == 0x9000);

	/* 1000 bytes (case 2E): the applet sends parts of 200 bytes from
	 * data[p & 0x7F] of its array, 00 01 ... FF and zeros after it */
	for (i = 0; i < 256; i++)
		pattern[i] = (uint8_t)i;
	for (i = 0; i < sizeof(want); i += 200)
		for (j = 0; j < 200 && i + j < sizeof(want); j++)
			want[i + j] = pattern[(i & 0x7F) + j];
	CHECK_SW(ext(0x20, 1000, NULL, 0, 0), 0x9000);
	CHECK(ext_rsp_len == 1000 && !memcmp(ext_rsp, want, 1000));

	/* 600 bytes received in parts: length, sum, offset 7, Nc, header */
	for (i = 0; i < sizeof(d); i++) {
		d[i] = (uint8_t)(i * 3 + 7);
		sum = (uint16_t)(sum + d[i]);
	}
	CHECK_SW(ext(0x50, 0, d, sizeof(d), 0), 0x9000);
	CHECK(ext_rsp_len == 10 && ext_rsp[0] == 0x02 && ext_rsp[1] == 0x58 && ext_rsp[2] == (uint8_t)(sum >> 8) &&
	      ext_rsp[3] == (uint8_t)sum && ext_rsp[4] == 7 && ext_rsp[5] == 0x02 && ext_rsp[6] == 0x58 &&
	      ext_rsp[7] == 0x00 && ext_rsp[8] == 0x02 && ext_rsp[9] == 0x58);

	/* 400 bytes back reversed (case 4E) */
	CHECK_SW(ext(0x30, 0, d, 400, 0), 0x9000);
	CHECK(ext_rsp_len == 400);
	for (i = 0; i < 400 && ext_rsp_len == 400; i++)
		CHECK(ext_rsp[i] == d[399 - i]);

	/* Ne: 1024 over T=1; over T=0 case 2E is P3 '00', which an applet
	 * with ExtendedLength sees as 32767 (9.4.4.1.4) */
	CHECK_SW(ext(0x22, 0, NULL, 0, 0x400), 0x9000);
	CHECK(ext_rsp_len == 2 && ext_rsp[0] == (t1 ? 0x04 : 0x7F) && ext_rsp[1] == (t1 ? 0x00 : 0xFF));

	/* an applet without ExtendedLength: '6700' over T=1, over T=0 the
	 * ENVELOPE is its command (here INS 'C2' not known) */
	REQUIRE(tx("00A4 0400 07 F055494343B002 00") == 0x9000);
	{
		uint16_t sw = ext(0x50, 0, d, 300, -1);

		CHECK(sw == (t1 ? 0x6700 : 0x6D00));
	}

	REQUIRE(gp_open());
	CHECK_SW(gp_delete(ext_pkg, sizeof(ext_pkg), true), 0x9000);
}
