/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The ARA-M as the Access Control Enforcer of a device sees it
 * (GlobalPlatform Secure Element Access Control v1.1, chapter 4), read
 * only: SELECT on a logical channel, GET DATA [Config] right after SELECT
 * and not later, [Refresh tag], [All] followed by [Next] until the whole
 * Response-ALL-REF-AR-DO is read, and the coding of each REF-AR-DO (also
 * in the form of Android's UICC carrier privileges).
 *
 * t_aram_arf: the access rules in the file system (chapter 7) read as an
 * enforcer reads them (PKCS#15 DF by its AID or through EF.DIR, ODF, DODF,
 * ACMF, ACRF, ACCFs) and, when the ARA-M answers with them (an option of
 * the issuer, 2.3), each of them in GET DATA [All] at least as strict as
 * in the ARF (table G-2 for what it leaves out, 3.4.1 for the combination
 * with the rules of the ARAs).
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

/* GET DATA [All] and [Next] until the whole Response-ALL-REF-AR-DO is in
 * all; the size of its tag and length in *h, of its value in *total.
 * Returns the SW of [All]. */
static uint16_t read_all(uint8_t ch, uint8_t *all, size_t size, size_t *h, size_t *total)
{
	unsigned int tag;
	size_t got;
	uint16_t sw;

	sw = tx("%02XCA FF40 00", cla(ch, true));
	if (sw != 0x9000)
		return sw;
	*h = tl(rsp, rsp_len, &tag, total);
	REQUIRE(*h && tag == 0xFF40 && *h + *total <= size);
	memcpy(all, rsp, rsp_len);
	got = rsp_len;
	while (got < *h + *total) {
		REQUIRE(tx("%02XCA FF60 00", cla(ch, true)) == 0x9000 && rsp_len > 0);
		REQUIRE(got + rsp_len <= *h + *total);
		memcpy(all + got, rsp, rsp_len);
		got += rsp_len;
	}
	return sw;
}

void t_aram(void)
{
	uint8_t ch, tag1[8], all[2048];
	size_t total = 0, h = 0;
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

	sw = read_all(ch, all, sizeof(all), &h, &total);
	if (sw == 0x6A88) {
		note("no rules");
	} else {
		REQUIRE(sw == 0x9000);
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

/* ------------------------------------------------------------------------
 * The ARF as an enforcer reads it
 * ---------------------------------------------------------------------- */

#define PKCS15_AID "A000000063504B43532D3135"
#define ARF_FILE 2048
#define ARF_RULES 32

struct arf_rule {
	/* AID-REF-DO and DeviceAppID-REF-DO */
	uint8_t ref[2 + 16 + 2 + 32];
	size_t ref_len;
	/* '00' NEVER, '01' ALWAYS, else APDU filters */
	uint8_t apdu[256];
	size_t apdu_len;
	uint8_t nfc;
};

/* how the PKCS#15 DF is selected: by its AID, or its path from the MF */
static bool by_aid;
static uint8_t df_path[8];
static size_t df_path_len;
static struct arf_rule arf[ARF_RULES];
static size_t n_arf;

static bool select_df(void)
{
	uint8_t cmd[5 + 8];

	if (by_aid)
		return tx("00A4 040C 0C " PKCS15_AID) == 0x9000;
	cmd[0] = 0x00;
	cmd[1] = 0xA4;
	cmd[2] = 0x08;
	cmd[3] = 0x0C;
	cmd[4] = (uint8_t)df_path_len;
	memcpy(cmd + 5, df_path, df_path_len);
	return tx_bin(cmd, 5 + df_path_len) == 0x9000;
}

/* the PKCS#15 DF (7.1.3): by its AID, else from its record in EF.DIR */
static bool find_df(void)
{
	unsigned int t;
	size_t h, l, pos, rec;

	by_aid = true;
	if (select_df())
		return true;
	by_aid = false;
	select_mf();
	if (tx("00A4 000C 02 2F00") != 0x9000)
		return false;
	for (rec = 1; rec < 255 && tx("00B2 %02zX 04 00", rec) == 0x9000; rec++) {
		bool match = false;
		const uint8_t *p;

		h = tl(rsp, rsp_len, &t, &l);
		if (!h || t != 0x61 || h + l > rsp_len)
			continue;
		p = rsp + h;
		for (pos = 0; pos < l;) {
			unsigned int u;
			size_t uh, ul;

			uh = tl(p + pos, l - pos, &u, &ul);
			if (!uh || uh + ul > l - pos)
				break;
			if (u == 0x4F && ul == 12 &&
			    !memcmp(p + pos + uh, "\xA0\x00\x00\x00\x63\x50\x4B\x43\x53\x2D\x31\x35", 12))
				match = true;
			if (u == 0x51 && ul >= 2 && ul <= sizeof(df_path) + 2 && ul % 2 == 0) {
				/* without the MF for SELECT by path */
				size_t skip = p[pos + uh] == 0x3F && p[pos + uh + 1] == 0x00 ? 2 : 0;

				df_path_len = ul - skip;
				memcpy(df_path, p + pos + uh + skip, df_path_len);
			}
			pos += uh + ul;
		}
		if (match && df_path_len)
			return select_df();
		df_path_len = 0;
	}
	return false;
}

/* A transparent EF of the ARF at a path relative to the PKCS#15 DF (7.1.1);
 * its size, 0 if it is not there */
static size_t read_ef(const uint8_t *fids, size_t len, uint8_t *out, size_t size)
{
	const uint8_t *v;
	size_t vl, n, got = 0, i;

	if (!select_df())
		return 0;
	for (i = 0; i + 1 < len; i += 2) {
		if (i + 2 >= len) {
			if (tx("00A4 0004 02 %02X%02X 00", fids[i], fids[i + 1]) != 0x9000)
				return 0;
		} else if (tx("00A4 000C 02 %02X%02X", fids[i], fids[i + 1]) != 0x9000) {
			return 0;
		}
	}
	if (rsp_len < 2 || rsp[0] != 0x62)
		return 0;
	v = tlv_find(rsp + 2, rsp_len - 2, 0x80, &vl);
	if (!v || !vl || vl > 2)
		return 0;
	n = vl == 1 ? v[0] : (size_t)v[0] << 8 | v[1];
	if (n > size)
		return 0;
	while (got < n) {
		size_t chunk = n - got < 0xFF ? n - got : 0xFF;

		if (tx("00B0 %02zX%02zX %02zX", got >> 8, got & 0xFF, chunk) != 0x9000 || rsp_len != chunk)
			return 0;
		memcpy(out + got, rsp, chunk);
		got += chunk;
	}
	return n;
}

/* the next DER element of a list, false at its end or at 'FF' padding */
static bool der(const uint8_t *p, size_t n, size_t *pos, unsigned int *tag, const uint8_t **v, size_t *len)
{
	size_t h;

	if (*pos >= n || p[*pos] == 0xFF || p[*pos] == 0x00)
		return false;
	h = tl(p + *pos, n - *pos, tag, len);
	if (!h || *len > n - *pos - h)
		return false;
	*v = p + *pos + h;
	*pos += h + *len;
	return true;
}

/* the path of a Path: (path OCTET STRING [index, length]); the part of the
 * file it names is cut from data when index and length are there */
static bool path_of(const uint8_t *v, size_t n, const uint8_t **fids, size_t *len, size_t *index, size_t *length)
{
	size_t pos = 0, l;
	unsigned int t;
	const uint8_t *x;

	*index = *length = (size_t)-1;
	if (!der(v, n, &pos, &t, fids, len) || t != 0x04 || !*len || *len % 2)
		return false;
	if (pos < n && der(v, n, &pos, &t, &x, &l) && t == 0x02 && l && l <= 2) {
		*index = l == 1 ? x[0] : (size_t)x[0] << 8 | x[1];
		if (der(v, n, &pos, &t, &x, &l) && t == 0x80 && l && l <= 2)
			*length = l == 1 ? x[0] : (size_t)x[0] << 8 | x[1];
	}
	return true;
}

static size_t read_path(const uint8_t *v, size_t n, uint8_t *out, size_t size)
{
	const uint8_t *fids;
	size_t len, index, length, got;

	if (!path_of(v, n, &fids, &len, &index, &length))
		return 0;
	got = read_ef(fids, len, out, size);
	if (index != (size_t)-1 && length != (size_t)-1) {
		if (index > got || length > got - index)
			return 0;
		memmove(out, out + index, length);
		got = length;
	}
	return got;
}

/* the rules of an ACCF for the target (7.1.7, table 7-4, table G-2) */
static bool add_conditions(const uint8_t *target, size_t target_len, const uint8_t *d, size_t n)
{
	size_t pos = 0, q, s, k;
	unsigned int t, u, w, x;
	const uint8_t *v, *uv, *wv, *xv;
	size_t vl, ul, wl, xl;
	bool any = false;

	while (der(d, n, &pos, &t, &v, &vl)) {
		struct arf_rule *r;
		bool apdu = false, nfc = false;

		if (t != 0x30 || n_arf >= ARF_RULES)
			return false;
		r = &arf[n_arf++];
		any = true;
		memcpy(r->ref, target, target_len);
		r->ref_len = target_len;
		r->ref[r->ref_len++] = 0xC1;
		r->ref[r->ref_len++] = 0;
		r->apdu[0] = 0x01;
		r->apdu_len = 1;
		r->nfc = 0x01;
		for (q = 0; der(v, vl, &q, &u, &uv, &ul);) {
			if (u == 0x04 && (ul == 20 || ul == 32)) {
				r->ref[r->ref_len - 1] = (uint8_t)ul;
				memcpy(r->ref + r->ref_len, uv, ul);
				r->ref_len += ul;
				continue;
			}
			if (u != 0xA0)
				return false;
			for (s = 0; der(uv, ul, &s, &w, &wv, &wl);) {
				k = 0;
				if (!der(wv, wl, &k, &x, &xv, &xl))
					return false;
				if (w == 0xA1 && x == 0x80 && xl == 1) {
					nfc = true;
					r->nfc = xv[0] ? 0x01 : 0x00;
				} else if (w == 0xA0 && x == 0x80 && xl == 1) {
					apdu = true;
					r->apdu[0] = xv[0] ? 0x01 : 0x00;
					r->apdu_len = 1;
				} else if (w == 0xA0 && x == 0xA1) {
					size_t z = 0, yl;
					unsigned int y;
					const uint8_t *yv;

					apdu = true;
					r->apdu_len = 0;
					while (der(xv, xl, &z, &y, &yv, &yl)) {
						if (y != 0x04 || yl != 8 || r->apdu_len + 8 > sizeof(r->apdu))
							return false;
						memcpy(r->apdu + r->apdu_len, yv, 8);
						r->apdu_len += 8;
					}
				} else {
					return false;
				}
			}
		}
		if (nfc && !apdu) {
			r->apdu[0] = 0x00;
			r->apdu_len = 1;
		}
		if (!nfc)
			r->nfc = r->apdu_len == 1 && r->apdu[0] == 0x00 ? 0x00 : 0x01;
	}
	if (!any) {
		struct arf_rule *r;

		/* an empty ACCF: no device application */
		if (n_arf >= ARF_RULES)
			return false;
		r = &arf[n_arf++];
		memcpy(r->ref, target, target_len);
		r->ref_len = target_len;
		r->ref[r->ref_len++] = 0xC1;
		r->ref[r->ref_len++] = 0;
		r->apdu[0] = 0x00;
		r->apdu_len = 1;
		r->nfc = 0x00;
	}
	return true;
}

/* the ARF: 1 read, 0 none, -1 a wrong coding */
static int read_arf(void)
{
	static uint8_t odf[ARF_FILE], dodf[ARF_FILE], acmf[ARF_FILE], acrf[ARF_FILE], accf[ARF_FILE];
	size_t n_odf, n_dodf, n_acmf = 0, n_acrf, n_accf, pos, q, s;
	const uint8_t *v, *uv, *wv, *xv;
	size_t vl, ul, wl, xl;
	unsigned int t, u, w, x;
	bool found = false;

	n_arf = 0;
	if (!find_df())
		return 0;
	n_odf = read_ef((const uint8_t *)"\x50\x31", 2, odf, sizeof(odf));
	for (pos = 0; !found && der(odf, n_odf, &pos, &t, &v, &vl);) {
		if (t != 0xA7)
			continue;
		q = 0;
		if (!der(v, vl, &q, &u, &uv, &ul) || u != 0x30)
			return -1;
		n_dodf = read_path(uv, ul, dodf, sizeof(dodf));
		for (q = 0; !found && der(dodf, n_dodf, &q, &u, &uv, &ul);) {
			if (u != 0xA1)
				continue;
			for (s = 0; !found && der(uv, ul, &s, &w, &wv, &wl);) {
				size_t k = 0;

				if (w != 0xA1)
					continue;
				if (wl && wv[0] == 0x30) {
					if (!der(wv, wl, &k, &x, &xv, &xl))
						break;
					wv = xv;
					wl = xl;
					k = 0;
				}
				if (!der(wv, wl, &k, &x, &xv, &xl) || x != 0x06 || xl != 10 ||
				    memcmp(xv, "\x2A\x86\x48\x86\xFC\x6B\x81\x48\x01\x01", 10))
					break;
				if (!der(wv, wl, &k, &x, &xv, &xl) || x != 0x30)
					return -1;
				n_acmf = read_path(xv, xl, acmf, sizeof(acmf));
				found = true;
			}
		}
	}
	if (!found)
		return 0;
	pos = 0;
	if (!der(acmf, n_acmf, &pos, &t, &v, &vl) || t != 0x30)
		return -1;
	q = 0;
	if (!der(v, vl, &q, &u, &uv, &ul) || u != 0x04 || ul != 8 || !der(v, vl, &q, &u, &uv, &ul) || u != 0x30)
		return -1;
	n_acrf = read_path(uv, ul, acrf, sizeof(acrf));
	if (!n_acrf)
		return -1;
	for (pos = 0; der(acrf, n_acrf, &pos, &t, &v, &vl);) {
		uint8_t target[18];
		size_t target_len;

		q = 0;
		if (t != 0x30 || !der(v, vl, &q, &u, &uv, &ul))
			return -1;
		if (u == 0xA0) {
			s = 0;
			if (!der(uv, ul, &s, &w, &wv, &wl) || w != 0x04 || wl < 5 || wl > 16)
				return -1;
			target[0] = 0x4F;
			target[1] = (uint8_t)wl;
			memcpy(target + 2, wv, wl);
			target_len = 2 + wl;
		} else if ((u == 0x81 || u == 0x82) && !ul) {
			target[0] = u == 0x81 ? 0xC0 : 0x4F;
			target[1] = 0;
			target_len = 2;
		} else {
			return -1;
		}
		if (!der(v, vl, &q, &u, &uv, &ul) || u != 0x30)
			return -1;
		n_accf = read_path(uv, ul, accf, sizeof(accf));
		if (!add_conditions(target, target_len, accf, n_accf))
			return -1;
	}
	return 1;
}

/* the AR-DO of the rule of the REF-DO ref in the answer of [All], NULL if
 * none */
static const uint8_t *answer_ar(const uint8_t *p, size_t n, const uint8_t *ref, size_t ref_len, size_t *ar_len)
{
	size_t pos = 0, q;
	unsigned int t, u;
	const uint8_t *v, *uv;
	size_t vl, ul;

	while (der(p, n, &pos, &t, &v, &vl)) {
		q = 0;
		if (t != 0xE2 || !der(v, vl, &q, &u, &uv, &ul) || u != 0xE1)
			continue;
		if (ul != ref_len || memcmp(uv, ref, ref_len))
			continue;
		if (!der(v, vl, &q, &u, &uv, &ul) || u != 0xE3)
			return NULL;
		*ar_len = ul;
		return uv;
	}
	return NULL;
}

/* the answer is at least as strict as the rule of the ARF */
static bool as_strict(const struct arf_rule *r, const uint8_t *ar, size_t n)
{
	const uint8_t *d0, *d1;
	size_t l0, l1, i, j;

	d0 = tlv_find(ar, n, 0xD0, &l0);
	d1 = tlv_find(ar, n, 0xD1, &l1);
	if (r->apdu_len == 1 && r->apdu[0] == 0x00 && !(d0 && l0 == 1 && d0[0] == 0x00))
		return false;
	if (r->apdu_len > 1) {
		if (!d0 || l0 == 0 || (l0 == 1 && d0[0] != 0x00))
			return false;
		for (i = 0; l0 > 1 && i < r->apdu_len; i += 8) {
			for (j = 0; j < l0 && memcmp(d0 + j, r->apdu + i, 8); j += 8)
				;
			if (j >= l0)
				return false;
		}
	}
	if (r->nfc == 0x00 && !(d1 && l1 == 1 && d1[0] == 0x00))
		return false;
	return true;
}

void t_aram_arf(void)
{
	static uint8_t all[4096];
	size_t total = 0, h = 0, i, found = 0, ar_len;
	const uint8_t *ar;
	uint8_t ch;
	uint16_t sw;
	int rc;

	rc = read_arf();
	select_mf();
	if (rc == 0)
		skip("no access rule files");
	CHECK(rc > 0);
	REQUIRE(rc > 0);
	note("%zu rules in the ARF", n_arf);

	REQUIRE(tx("0070 0000 01") == 0x9000 && rsp_len == 1);
	ch = rsp[0];
	REQUIRE(tx("%02XA4 0400 09 " ARA_M " 00", cla(ch, false)) == 0x9000);
	sw = read_all(ch, all, sizeof(all), &h, &total);
	CHECK_SW(tx("0070 80%02X", ch), 0x9000);
	if (sw != 0x9000)
		total = 0;
	for (i = 0; i < n_arf; i++) {
		ar = answer_ar(all + h, total, arf[i].ref, arf[i].ref_len, &ar_len);
		if (!ar)
			continue;
		found++;
		CHECK(as_strict(&arf[i], ar, ar_len));
	}
	if (!found) {
		/* reading the ARF is the issuer's choice (2.3) */
		note("the ARA-M does not answer with the rules of the ARF");
		return;
	}
	CHECK(found == n_arf);
	note("all %zu in GET DATA [All]", found);
}
