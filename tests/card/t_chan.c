/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Logical channels (ETSI TS 102 221 11.1.17, 10.1.1): MANAGE CHANNEL opens
 * a channel, which has its own current application and file; closing it
 * frees the number.
 */

#include <string.h>
#include "test.h"

/* class byte for channel ch (TS 102 221 10.1.1) */
static uint8_t cla(uint8_t ch)
{
	return ch < 4 ? ch : (uint8_t)(0x40 | (ch - 4));
}

void t_chan_open_close(void)
{
	uint8_t ch, imsi[9];

	REQUIRE(tx("0070 0000 01") == 0x9000 && rsp_len == 1);
	ch = rsp[0];
	note("channel %u", ch);
	CHECK(ch >= 1 && ch <= 19);
	/* the USIM on the new channel, the MF on the basic one */
	REQUIRE(tx("%02XA4 0404 07 A0000000871002 00", cla(ch)) == 0x9000);
	verify_pin1();
	REQUIRE(tx("%02XA4 0004 02 6F07 00", cla(ch)) == 0x9000);
	select_mf();
	REQUIRE(tx("%02XB0 0000 09", cla(ch)) == 0x9000 && rsp_len == 9);
	memcpy(imsi, rsp, 9);
	/* the basic channel has no current EF */
	CHECK_SW(tx("00B0 0000 01"), 0x6986);
	/* STATUS on the channel: the USIM */
	CHECK_SW(tx("%02XF2 0000 00", cla(ch) | 0x80), 0x9000);
	CHECK_SW(tx("0070 80%02X", ch), 0x9000);
	/* closed: not usable */
	CHECK_SW(tx("%02XB0 0000 09", cla(ch)), 0x6881);
	(void)imsi;
}

/* All channels the card offers, then one more */
void t_chan_all(void)
{
	uint8_t open[20];
	unsigned int n = 0, i;
	uint16_t sw = 0;

	for (i = 0; i < 20; i++) {
		sw = tx("0070 0000 01");
		if (sw != 0x9000)
			break;
		open[n++] = rsp[0];
	}
	note("%u channels opened", n);
	CHECK(n == conf.lchans);
	CHECK(sw == 0x6A81 || sw == 0x6981);
	for (i = 0; i < n; i++)
		CHECK_SW(tx("0070 80%02X", open[i]), 0x9000);
	/* the basic channel cannot be closed */
	CHECK(tx("0070 8000") != 0x9000);
}
