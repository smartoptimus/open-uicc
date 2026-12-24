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
 */

#include <stdio.h>
#include <string.h>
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
