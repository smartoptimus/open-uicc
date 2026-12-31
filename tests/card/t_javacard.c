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
 * - javacard_combined: the test applet Basic through the combined INSTALL
 *   [for load, install and make selectable] (GP Card Specification v2.3.1
 *   11.5.2.2: P2 '01', LOAD, P2 '03'), then a second instance by a chain of
 *   two INSTALL commands (11.5.2.1, a data field of more than 255 bytes).
 * - javacard_rmi: Java Card RMI (Runtime Environment Specification chapter
 *   8) with the test applet Rmi: the answer to SELECT (FCI with the INVOKE
 *   instruction and the initial reference of PurseImpl in its package),
 *   INVOKE of methods with short and array parameters, a remote reference
 *   returned and used, an exception of the method, an identifier of an
 *   earlier selection refused.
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

static const uint8_t rmi_pkg[] = { 0xF0, 0x55, 0x49, 0x43, 0x43, 0xC0 };
static const uint8_t rmi_app[] = { 0xF0, 0x55, 0x49, 0x43, 0x43, 0xC0, 0x01 };

/* INVOKE of method mid on object id with the parameters (hex) */
static uint16_t invoke(uint8_t ins, uint16_t id, const char *mid, const char *params)
{
	return tx("80%02X 0202 %02zX %04X %s %s 00", ins, 4 + strlen(params) / 2, id, mid, params);
}

void t_javacard_rmi(void)
{
	static const char pkg_class[] = "\x17org/openuicc/jctest/rmi\x09PurseImpl";
	uint16_t purse, counter;
	uint8_t ins;

	if (!gp_open())
		skip("no SCP03 session with the ISD");
	gp_delete(rmi_pkg, sizeof(rmi_pkg), true);
	REQUIRE(gp_load(rmi_pkg, sizeof(rmi_pkg), cap_rmi, sizeof(cap_rmi)) == 0x9000);
	REQUIRE(gp_install(rmi_pkg, sizeof(rmi_pkg), rmi_app, sizeof(rmi_app), rmi_app, sizeof(rmi_app), NULL, 0) ==
		0x9000);

	/* 6F 6E 5E, version 2.2, the INVOKE instruction, 81 and the reference
	 * with the class name (8.4.1) */
	REQUIRE(tx("00A4 0400 07 F055494343C001 00") == 0x9000);
	REQUIRE(rsp_len == 13 + sizeof(pkg_class) - 1 && rsp[0] == 0x6F && rsp[2] == 0x6E && rsp[4] == 0x5E &&
		rsp[6] == 0x02 && rsp[7] == 0x02 && rsp[9] == 0x81 && rsp[12] == 0x00);
	ins = rsp[8];
	CHECK(ins == 0x38);
	purse = (uint16_t)(rsp[10] << 8 | rsp[11]);
	CHECK(!memcmp(rsp + 13, pkg_class, sizeof(pkg_class) - 1));

	CHECK_SW(invoke(ins, purse, "ECA8", ""), 0x9000);
	CHECK(rsp_len == 3 && rsp[0] == 0x81 && rsp[1] == 0 && rsp[2] == 0);
	CHECK_SW(invoke(ins, purse, "F10F", "0100"), 0x9000);
	CHECK(rsp_len == 1 && rsp[0] == 0x81);
	CHECK_SW(invoke(ins, purse, "9357", "0040"), 0x9000);
	CHECK_SW(invoke(ins, purse, "ECA8", ""), 0x9000);
	CHECK(rsp_len == 3 && rsp[0] == 0x81 && rsp[1] == 0x00 && rsp[2] == 0xC0);
	/* UserException 1234 of debit() (8.3.5.2) */
	CHECK_SW(invoke(ins, purse, "9357", "1000"), 0x9000);
	CHECK(rsp_len == 4 && rsp[0] == 0x82 && rsp[1] == 0x27 && rsp[2] == 0x12 && rsp[3] == 0x34);
	/* an array in and out */
	CHECK_SW(invoke(ins, purse, "1F47", "03AABBCC"), 0x9000);
	CHECK(rsp_len == 5 && rsp[0] == 0x81 && rsp[1] == 3 && rsp[2] == 0xCC && rsp[3] == 0xBB && rsp[4] == 0xAA);
	/* a remote reference, then its method */
	CHECK_SW(invoke(ins, purse, "AEE4", ""), 0x9000);
	REQUIRE(rsp_len > 3 && rsp[0] == 0x81);
	counter = (uint16_t)(rsp[1] << 8 | rsp[2]);
	CHECK_SW(invoke(ins, counter, "7649", ""), 0x9000);
	CHECK(rsp_len == 3 && rsp[0] == 0x81 && rsp[1] == 0 && rsp[2] == 1);
	/* a method identifier the object has not: error 2 */
	CHECK_SW(invoke(ins, counter, "0000", ""), 0x9000);
	CHECK(rsp_len == 3 && rsp[0] == 0x99 && rsp[1] == 0x00 && rsp[2] == 0x02);
	/* a new selection: the counter of the earlier one is no longer valid */
	REQUIRE(tx("00A4 0400 07 F055494343C001 00") == 0x9000);
	CHECK_SW(invoke(ins, counter, "7649", ""), 0x9000);
	CHECK(rsp_len == 3 && rsp[0] == 0x99 && rsp[1] == 0x00 && rsp[2] == 0x01);

	REQUIRE(gp_open());
	CHECK_SW(gp_delete(rmi_pkg, sizeof(rmi_pkg), true), 0x9000);
}

static const uint8_t app2[] = { 0xF0, 0x55, 0x49, 0x43, 0x43, 0x10, 0x02 };

void t_javacard_combined(void)
{
	uint8_t d[400];
	size_t n = 0, off;
	uint8_t nr = 0;
	uint16_t sw;

	if (!gp_open())
		skip("no SCP03 session with the ISD");
	gp_delete(pkg, sizeof(pkg), true);
	/* P2 '01': the data of INSTALL [for load] */
	d[n++] = sizeof(pkg);
	memcpy(d + n, pkg, sizeof(pkg));
	n += sizeof(pkg);
	memset(d + n, 0, 4);
	n += 4;
	sw = gp_cmd(0xE6, 0x0E, 0x01, d, n, true);
	if (sw == 0x6A86)
		skip("no combined INSTALL [for load, install and make selectable]");
	REQUIRE(sw == 0x9000 && rsp_len == 1 && rsp[0] == 0x00);
	for (off = 0; off < sizeof(cap_basic); off += 200) {
		size_t k = sizeof(cap_basic) - off > 200 ? 200 : sizeof(cap_basic) - off;

		REQUIRE(gp_cmd(0xE8, off + k == sizeof(cap_basic) ? 0x80 : 0x00, nr++, cap_basic + off, k, true) ==
			0x9000);
	}
	/* P2 '03': the data of INSTALL [for install] */
	n = 0;
	d[n++] = sizeof(pkg);
	memcpy(d + n, pkg, sizeof(pkg));
	n += sizeof(pkg);
	d[n++] = sizeof(app);
	memcpy(d + n, app, sizeof(app));
	n += sizeof(app);
	d[n++] = sizeof(app);
	memcpy(d + n, app, sizeof(app));
	n += sizeof(app);
	d[n++] = 1;
	d[n++] = 0x00;
	memcpy(d + n, "\x05\xC9\x03\xAA\xBB\xCC\x00", 7);
	n += 7;
	CHECK_SW(gp_cmd(0xE6, 0x0E, 0x03, d, n, true), 0x9000);
	/* the application data of the install parameters, the counter */
	expect("00A4 0400 07 F0554943431001 00", "00005e9000");
	expect("803E 0000 00", "aabbcc00009000");

	/* a second instance by two INSTALL commands: system specific
	 * parameters ('EF', ignored) of 220 bytes */
	REQUIRE(gp_open());
	n = 0;
	d[n++] = sizeof(pkg);
	memcpy(d + n, pkg, sizeof(pkg));
	n += sizeof(pkg);
	d[n++] = sizeof(app);
	memcpy(d + n, app, sizeof(app));
	n += sizeof(app);
	d[n++] = sizeof(app2);
	memcpy(d + n, app2, sizeof(app2));
	n += sizeof(app2);
	d[n++] = 1;
	d[n++] = 0x00;
	d[n++] = 0x81;
	d[n++] = 3 + 220 + 5;
	d[n++] = 0xEF;
	d[n++] = 0x81;
	d[n++] = 220;
	memset(d + n, 0x00, 220);
	n += 220;
	memcpy(d + n, "\xC9\x03\xAA\xBB\xCC\x00", 6);
	n += 6;
	REQUIRE(n > 255);
	CHECK_SW(gp_cmd(0xE6, 0x8C, 0x00, d, 200, true), 0x9000);
	CHECK_SW(gp_cmd(0xE6, 0x0C, 0x00, d + 200, n - 200, true), 0x9000);
	/* the second instance: the deselect count (a static field) has the
	 * deselection of the first */
	expect("00A4 0400 07 F0554943431002 00", "00015e9000");
	expect("803E 0000 00", "aabbcc00009000");

	REQUIRE(gp_open());
	CHECK_SW(gp_delete(pkg, sizeof(pkg), true), 0x9000);
	CHECK(tx("00A4 0400 07 F0554943431001 00") != 0x9000);
}
