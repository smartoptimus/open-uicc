/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The ARA-M as the Access Control Enforcer of a device sees it
 * (GlobalPlatform Secure Element Access Control v1.1, chapter 4), read
 * only: SELECT on a logical channel, GET DATA [Config] right after SELECT
 * and not later, [Refresh tag], [All] followed by [Next] until the whole
 * Response-ALL-REF-AR-DO is read, and the coding of each REF-AR-DO (also
 * in the form of Android's UICC carrier privileges).
 */

#include <string.h>
#include "test.h"

#define ARA_M "A00000015141434C00"

static uint8_t cla(uint8_t ch, bool proprietary)
{
	uint8_t c = ch < 4 ? ch : (uint8_t)(0x40 | (ch - 4));

	return proprietary ? (uint8_t)(c | 0x80) : c;
}

/* Tag and length; returns the size of both, 0 if wrong */
static size_t tl(const uint8_t *p, size_t n, unsigned int *tag, size_t *len)
{
	size_t i = 0;

	if (n < 2)
		return 0;
	*tag = p[i++];
	if ((*tag & 0x1F) == 0x1F)
		*tag = (*tag << 8) | p[i++];
	if (i >= n)
		return 0;
	if (p[i] < 0x80) {
		*len = p[i++];
	} else if (p[i] == 0x81 && i + 1 < n) {
		*len = p[i + 1];
		i += 2;
	} else if (p[i] == 0x82 && i + 2 < n) {
		*len = (size_t)p[i + 1] << 8 | p[i + 2];
		i += 3;
	} else {
		return 0;
	}
	return i;
}

/* REF-AR-DOs one after the other (6.1, 6.2); returns their number, -1 if
 * one is wrong */
static int check_rules(const uint8_t *p, size_t n)
{
	size_t pos = 0, h, len, h2, len2, q;
	unsigned int tag, t2;
	int count = 0;

	while (pos < n) {
		h = tl(p + pos, n - pos, &tag, &len);
		if (!h || tag != 0xE2 || len > n - pos - h)
			return -1;
		/* REF-DO: AID-REF-DO and DeviceAppID-REF-DO */
		q = pos + h;
		h2 = tl(p + q, n - q, &t2, &len2);
		if (!h2 || t2 != 0xE1)
			return -1;
		{
			/* [AID-REF-DO] DeviceAppID-REF-DO [PKG-REF-DO]; without
			 * AID-REF-DO and with PKG-REF-DO: Android's carrier
			 * privileges */
			const uint8_t *r = p + q + h2;
			size_t rh, rl, rp = 0;
			unsigned int rt;

			rh = tl(r, len2, &rt, &rl);
			if (rh && ((rt == 0x4F && (rl == 0 || (rl >= 5 && rl <= 16))) || (rt == 0xC0 && rl == 0))) {
				rp = rh + rl;
				rh = tl(r + rp, len2 - rp, &rt, &rl);
			}
			if (!rh || rt != 0xC1 || (rl != 0 && rl != 20 && rl != 32))
				return -1;
			rp += rh + rl;
			if (rp < len2 && (!tl(r + rp, len2 - rp, &rt, &rl) || rt != 0xCA || rl < 1 || rl > 127))
				return -1;
		}
		q += h2 + len2;
		/* AR-DO */
		h2 = tl(p + q, n - q, &t2, &len2);
		if (!h2 || t2 != 0xE3)
			return -1;
		pos += h + len;
		count++;
	}
	return count;
}

void t_aram(void)
{
	uint8_t ch, tag1[8], all[2048];
	size_t got = 0, total = 0, h = 0;
	unsigned int tag;
	uint16_t sw;
	int n;

	REQUIRE(tx("0070 0000 01") == 0x9000 && rsp_len == 1);
	ch = rsp[0];
	REQUIRE(tx("%02XA4 0400 09 " ARA_M " 00", cla(ch, false)) == 0x9000);

	/* the version of the device interface, right after SELECT only */
	sw = tx("%02XCA DF21 07 E405E603010100 00", cla(ch, true));
	if (sw == 0x9000) {
		CHECK(rsp_len >= 10 && rsp[0] == 0xDF && rsp[1] == 0x21 && rsp[3] == 0xE5 && rsp[5] == 0xE6 &&
		      rsp[6] == 0x03);
		if (rsp_len >= 10)
			note("ARA-M device interface %u.%u.%u", rsp[7], rsp[8], rsp[9]);
		CHECK_SW(tx("%02XCA DF21 07 E405E603010100 00", cla(ch, true)), 0x6985);
	} else {
		/* an ARA-M of version 1.0 (4.4) */
		note("GET DATA [Config]: %04X, device interface 1.0", sw);
	}

	REQUIRE(tx("%02XCA DF20 00", cla(ch, true)) == 0x9000);
	CHECK(rsp_len == 11 && rsp[0] == 0xDF && rsp[1] == 0x20 && rsp[2] == 0x08);
	memcpy(tag1, rsp + 3, 8);

	/* Next without All */
	CHECK_SW(tx("%02XCA FF60 00", cla(ch, true)), 0x6985);

	sw = tx("%02XCA FF40 00", cla(ch, true));
	if (sw == 0x6A88) {
		note("no rules");
	} else {
		REQUIRE(sw == 0x9000);
		h = tl(rsp, rsp_len, &tag, &total);
		REQUIRE(h && tag == 0xFF40 && h + total <= sizeof(all));
		memcpy(all, rsp, rsp_len);
		got = rsp_len;
		/* [Next] until the whole Response-ALL-REF-AR-DO is read */
		while (got < h + total) {
			REQUIRE(tx("%02XCA FF60 00", cla(ch, true)) == 0x9000 && rsp_len > 0);
			REQUIRE(got + rsp_len <= h + total);
			memcpy(all + got, rsp, rsp_len);
			got += rsp_len;
		}
		n = check_rules(all + h, total);
		CHECK(n >= 0);
		note("%d rules, %zu bytes", n, total);
		/* all read: no more [Next] */
		CHECK_SW(tx("%02XCA FF60 00", cla(ch, true)), 0x6985);
	}

	/* nothing changed meanwhile */
	REQUIRE(tx("%02XCA DF20 00", cla(ch, true)) == 0x9000);
	CHECK(rsp_len == 11 && !memcmp(rsp + 3, tag1, 8));
	CHECK_SW(tx("0070 80%02X", ch), 0x9000);
}
