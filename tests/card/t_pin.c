/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * PIN commands (ETSI TS 102 221 11.1.9 to 11.1.13). The tests that change
 * the PIN or its counter put it back.
 */

#include <string.h>
#include "test.h"

/* a PIN that is not the one of the card */
static const uint8_t *wrong_pin(void)
{
	static const uint8_t a[8] = { 0x39, 0x39, 0x39, 0x39, 0xFF, 0xFF, 0xFF, 0xFF };
	static const uint8_t b[8] = { 0x38, 0x38, 0x38, 0x38, 0xFF, 0xFF, 0xFF, 0xFF };

	return memcmp(a, conf.pin1, 8) ? a : b;
}

static uint16_t verify(uint8_t ref, const uint8_t *value)
{
	uint8_t cmd[13] = { 0x00, 0x20, 0x00, ref, 0x08 };

	memcpy(cmd + 5, value, 8);
	return tx_bin(cmd, sizeof(cmd));
}

/* VERIFY without data reports the state: '63CX' (TS 102 221 11.1.9.1.2),
 * or '9000' for a PIN that needs no verification now (ISO/IEC 7816-4) */
static bool status_ok(uint16_t sw)
{
	return sw == 0x9000 || ((sw & 0xFFF0) == 0x63C0 && (sw & 0x0F) > 0);
}

void t_pin_status(void)
{
	uint16_t sw = tx("0020 0001");

	CHECK(status_ok(sw));
	note("PIN1: %04x, %s", sw, pin_state(0x01) == 1 ? "enabled" : "disabled or not known");
	CHECK_SW(verify(0x0A, conf.adm), 0x9000);
	CHECK(status_ok(tx("0020 000A")));
}

/* PIN1 enabled for a test; true when it was disabled before, so that the
 * test disables it again at the end */
static bool enable_pin1(void)
{
	uint8_t cmd[13] = { 0x00, 0x28, 0x00, 0x01, 0x08 };

	select_mf();
	if (pin_state(0x01) != 0)
		return false;
	memcpy(cmd + 5, conf.pin1, 8);
	REQUIRE(tx_bin(cmd, sizeof(cmd)) == 0x9000);
	CHECK(pin_state(0x01) == 1);
	return true;
}

static void disable_pin1(void)
{
	uint8_t cmd[13] = { 0x00, 0x26, 0x00, 0x01, 0x08 };

	memcpy(cmd + 5, conf.pin1, 8);
	CHECK_SW(tx_bin(cmd, sizeof(cmd)), 0x9000);
	CHECK(pin_state(0x01) == 0);
}

/* A wrong PIN costs a try, the right one gives them back */
void t_pin_wrong_right(void)
{
	const uint8_t *wrong = wrong_pin();
	bool was_disabled = enable_pin1();
	uint16_t before, sw;

	before = tx("0020 0001");
	if ((before & 0xFFF0) == 0x63C0 && (before & 0x0F) < 2)
		skip("PIN1 has fewer than 2 tries left");
	if (before == 0x9000) {
		/* verified: a reset makes the count visible */
		uint8_t atr[40];
		size_t l = sizeof(atr);

		card_reset(the_card, atr, &l);
		before = tx("0020 0001");
	}
	sw = verify(0x01, wrong);
	CHECK(sw == (uint16_t)(before - 1));
	CHECK_SW(tx("0020 0001"), sw);
	CHECK_SW(verify(0x01, conf.pin1), 0x9000);
	/* the tries are back */
	sw = tx("0020 0001");
	CHECK(sw == 0x9000 || sw == before);
	if (was_disabled)
		disable_pin1();
}

/* CHANGE PIN to another value and back */
void t_pin_change(void)
{
	static const uint8_t other[8] = { 0x34, 0x33, 0x32, 0x31, 0xFF, 0xFF, 0xFF, 0xFF };
	uint8_t cmd[21] = { 0x00, 0x24, 0x00, 0x01, 0x10 };
	bool was_disabled = enable_pin1();

	memcpy(cmd + 5, conf.pin1, 8);
	memcpy(cmd + 13, other, 8);
	CHECK_SW(tx_bin(cmd, sizeof(cmd)), 0x9000);
	CHECK_SW(verify(0x01, other), 0x9000);
	memcpy(cmd + 5, other, 8);
	memcpy(cmd + 13, conf.pin1, 8);
	CHECK_SW(tx_bin(cmd, sizeof(cmd)), 0x9000);
	CHECK_SW(verify(0x01, conf.pin1), 0x9000);
	if (was_disabled)
		disable_pin1();
}

/* Blocked by wrong tries, unblocked with the PUK (to the same PIN) */
void t_pin_block(void)
{
	const uint8_t *wrong = wrong_pin();
	uint8_t cmd[21] = { 0x00, 0x2C, 0x00, 0x01, 0x10 };
	bool was_disabled = enable_pin1();
	uint16_t sw;
	int i;

	for (i = 0; i < 16; i++) {
		if (verify(0x01, wrong) == 0x63C0)
			break;
	}
	/* TS 102 221 11.1.9.1.2: '63C0' or '6983' for a blocked PIN */
	sw = tx("0020 0001");
	CHECK(sw == 0x63C0 || sw == 0x6983);
	CHECK_SW(verify(0x01, conf.pin1), 0x6983);
	memcpy(cmd + 5, conf.puk1, 8);
	memcpy(cmd + 13, conf.pin1, 8);
	CHECK_SW(tx_bin(cmd, sizeof(cmd)), 0x9000);
	CHECK(status_ok(tx("0020 0001")));
	if (was_disabled)
		disable_pin1();
}
