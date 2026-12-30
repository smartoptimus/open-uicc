/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * 3GPP TS 31.122 (USIM conformance test specification), the procedures a
 * card in a reader can run, for a card with the feature usim:
 *
 * - c31122_efs: 7.1 procedure 1 and 8.3 procedure 2. Every EF of TS 31.102
 *   clause 4 under ADF.USIM and its DFs with fixed file IDs (c31122_efs.h):
 *   the mandatory ones there, EF.IMSI if and only if service 130 (SUPI
 *   type other than IMSI) is not available, EF.SUPI_NAI if and only if it
 *   is (TS 31.102 4.2.2, 4.4.11.10; a mandatory EF in a DF that is not
 *   there counts as missing); of each EF that is
 *   there the file ID, the structure, the size or the record length, the
 *   SFI, a reference to EF.ARR ('8B') and the access conditions of READ and
 *   UPDATE in the record it names;
 * - c31122_ps_do: 7.2, the usage qualifiers in the PS template DO of the
 *   USIM are '00' or '08';
 * - c31122_authenticate (t_aka.c): 7.3.1 and 7.3.2.1;
 * - c31122_gsm_session: 8.1.1, class 'A0' after the USIM ('6E00');
 * - c31122_voltage: 8.2.2, the voltage classes in the ATR;
 * - c31122_clock: 8.2.3, the minimum application clock frequency;
 * - c31122_mf_files: 8.4.1, EF.ARR under the MF, the entries of 3GPP
 *   applications in EF.DIR with a label and no path.
 *
 * 7.3.3 (GET IDENTITY) is test suci; 8.2.1 (PPS) is outside the reach of a
 * reader driver.
 */

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "test.h"

enum ac {
	AC_ALW,
	AC_PIN,
	AC_PIN2,
	AC_ADM,
	/* PIN or PIN2, PIN or ADM: either is right */
	AC_PIN_PIN2,
	AC_PIN_ADM,
};

#define SFI_NONE 0xFF
#define SFI_ANY 0xFE

struct ef {
	uint16_t df;
	uint16_t fid;
	const char *name;
	char structure;
	bool mandatory;
	uint8_t sfi;
	uint16_t min_size;
	uint16_t rec_len;
	bool rec_exact;
	enum ac read, update;
};

static const struct ef efs[] = {
#include "c31122_efs.h"
};

/* An EF that shall be present when services are available */
struct ef_service {
	uint16_t df;
	uint16_t fid;
	char table;
	bool any;
	uint8_t n;
	uint8_t services[4];
};

static const struct ef_service ef_services[] = {
#include "c31122_services.h"
};

#define USIM_AID "A0000000871002"

/* A check that names the EF it failed for */
static void ef_failed(const struct ef *ef, int line, const char *what)
{
	char msg[160];

	snprintf(msg, sizeof(msg), "EF.%s %04X/%04X: %s", ef->name, ef->df, ef->fid, what);
	check_failed(__FILE__, line, msg);
}
#define CHECK_EF(ef, c)                                \
	do {                                           \
		if (!(c))                              \
			ef_failed((ef), __LINE__, #c); \
	} while (0)

/* The FCP template of a SELECT response: its objects, or NULL */
static const uint8_t *fcp(size_t *len)
{
	if (rsp_len < 2 || rsp[0] != 0x62 || (size_t)rsp[1] + 2 > rsp_len)
		return NULL;
	*len = rsp[1];
	return rsp + 2;
}

/* SELECT by path from the MF through the current application ('7FFF', TS
 * 102 221 8.4.2): the DF (if any) and the file */
static uint16_t select_in_usim(uint16_t df, uint16_t fid)
{
	if (df)
		return tx("00A4 0804 06 7FFF%04X%04X 00", df, fid);
	return tx("00A4 0804 04 7FFF%04X 00", fid);
}

/* ------------------------------------------------- access rules (EF.ARR) */

/* Kinds of security condition (TS 102 221 9.2.4, 9.5.1) */
#define K_ALW 0x01
#define K_NEV 0x02
#define K_PIN 0x04
#define K_PIN2 0x08
#define K_ADM 0x10
#define K_OTHER 0x20

static unsigned int key_kind(uint8_t ref)
{
	/* global PINs and the universal PIN; local PINs; ADM */
	if ((ref >= 0x01 && ref <= 0x08) || ref == 0x11)
		return K_PIN;
	if (ref >= 0x81 && ref <= 0x88)
		return K_PIN2;
	if ((ref >= 0x0A && ref <= 0x0E) || (ref >= 0x8A && ref <= 0x8E))
		return K_ADM;
	return K_OTHER;
}

static unsigned int sc_kinds(const uint8_t *p, size_t n, bool and);

/* One SC_DO: always, never, a key reference, OR or AND of others */
static unsigned int sc_kind(uint8_t tag, const uint8_t *v, size_t n)
{
	const uint8_t *ref;
	size_t rn;

	switch (tag) {
	case 0x90:
		return K_ALW;
	case 0x97:
		return K_NEV;
	case 0xA4:
		ref = tlv_find(v, n, 0x83, &rn);
		return ref && rn == 1 ? key_kind(ref[0]) : K_OTHER;
	case 0xA0:
		return sc_kinds(v, n, false);
	case 0xAF:
		return sc_kinds(v, n, true);
	default:
		return K_OTHER;
	}
}

/* The kinds of a list of SC_DOs; of an AND the strongest one */
static unsigned int sc_kinds(const uint8_t *p, size_t n, bool and)
{
	unsigned int k = 0;
	size_t pos = 0;

	while (pos + 2 <= n && pos + 2u + p[pos + 1] <= n) {
		k |= sc_kind(p[pos], p + pos + 2, p[pos + 1]);
		pos += 2u + p[pos + 1];
	}
	if (and) {
		static const unsigned int order[] = { K_NEV, K_OTHER, K_ADM, K_PIN2, K_PIN, K_ALW };
		size_t i;

		for (i = 0; i < sizeof(order) / sizeof(order[0]); i++)
			if (k & order[i])
				return order[i];
	}
	return k;
}

/* The kinds of the access mode bit am (b1 READ, b2 UPDATE of an EF) in a
 * record of EF.ARR: the SC_DOs after each AM_DO '80' that has the bit; none
 * is never */
static unsigned int arr_kinds(const uint8_t *r, size_t n, uint8_t am)
{
	unsigned int k = 0;
	bool active = false;
	size_t pos = 0;

	while (pos + 2 <= n && r[pos] != 0xFF && pos + 2u + r[pos + 1] <= n) {
		const uint8_t *v = r + pos + 2;
		size_t vn = r[pos + 1];

		if (r[pos] == 0x80)
			active = vn >= 1 && !(v[0] & 0x80) && (v[0] & am);
		else if (r[pos] == 0x84)
			active = false;
		else if (active)
			k |= sc_kind(r[pos], v, vn);
		pos += 2 + vn;
	}
	return k ? k : K_NEV;
}

static bool ac_ok(enum ac want, unsigned int k)
{
	switch (want) {
	case AC_ALW:
		return k == K_ALW;
	case AC_PIN:
		return (k & K_PIN) && !(k & K_ALW);
	case AC_PIN2:
		return (k & K_PIN2) && !(k & K_ALW);
	case AC_PIN_PIN2:
		return (k & (K_PIN | K_PIN2)) && !(k & K_ALW);
	case AC_ADM:
		return !(k & (K_ALW | K_PIN | K_PIN2));
	case AC_PIN_ADM:
		return !(k & K_ALW);
	}
	return false;
}

static const char *kinds_str(unsigned int k)
{
	static char s[48];

	snprintf(s, sizeof(s), "%s%s%s%s%s%s", k & K_ALW ? "ALW " : "", k & K_NEV ? "NEV " : "",
		 k & K_PIN ? "PIN " : "", k & K_PIN2 ? "PIN2 " : "", k & K_ADM ? "ADM " : "",
		 k & K_OTHER ? "other " : "");
	return s;
}

/* Records of EF.ARR read so far */
static struct arr_rec {
	uint16_t df, fid;
	uint8_t rec;
	uint8_t data[96];
	size_t len;
} arr_cache[24];
static size_t arr_cached;

/* Record rec of the EF.ARR fid that a file in the DF df names: in df, then
 * in the ADF, then under the MF (TS 102 221 9.2.4); NULL if not read */
static const struct arr_rec *arr_record(uint16_t df, uint16_t fid, uint8_t rec)
{
	struct arr_rec *a;
	size_t i;
	int where;

	for (i = 0; i < arr_cached; i++)
		if (arr_cache[i].df == df && arr_cache[i].fid == fid && arr_cache[i].rec == rec)
			return &arr_cache[i];
	if (arr_cached == sizeof(arr_cache) / sizeof(arr_cache[0]))
		arr_cached = 0;
	for (where = df ? 0 : 1; where < 3; where++) {
		uint16_t sw = where == 0 ? select_in_usim(df, fid) :
			      where == 1 ? select_in_usim(0, fid) :
					   tx("00A4 0804 02 %04X 00", fid);

		if (sw == 0x9000)
			break;
	}
	if (where == 3 || tx("00B2 %02X04 00", rec) != 0x9000)
		return NULL;
	a = &arr_cache[arr_cached++];
	a->df = df;
	a->fid = fid;
	a->rec = rec;
	a->len = rsp_len < sizeof(a->data) ? rsp_len : sizeof(a->data);
	memcpy(a->data, rsp, a->len);
	return a;
}

/* ------------------------------------------------------------ the tests */

/* Service n of EF.UST */
static bool ust_has(const uint8_t *ust, size_t len, unsigned int n)
{
	return (n - 1) / 8 < len && (ust[(n - 1) / 8] & (1u << ((n - 1) % 8)));
}

static void check_ef(const struct ef *ef)
{
	const uint8_t *f, *v, *d82, *s80;
	size_t n, vn, d82n, s80n, size = 0, i;
	uint8_t d, arr_rec = 0;
	uint16_t arr_fid = 0;
	unsigned int k;

	REQUIRE((f = fcp(&n)) != NULL);
	/* CR3 */
	v = tlv_find(f, n, 0x83, &vn);
	CHECK_EF(ef, v && vn == 2 && (v[0] << 8 | v[1]) == ef->fid);
	/* CR4: an EF of the structure of the table */
	d82 = tlv_find(f, n, 0x82, &d82n);
	REQUIRE(d82 && d82n >= 2);
	d = d82[0] & 0xBF;
	CHECK_EF(ef, d != 0x38);
	switch (ef->structure) {
	case 'T':
		CHECK_EF(ef, d == 0x01);
		break;
	case 'L':
		CHECK_EF(ef, d == 0x02);
		break;
	case 'C':
		CHECK_EF(ef, d == 0x06);
		break;
	case 'B':
		CHECK_EF(ef, d == 0x39);
		break;
	}
	/* CR5: the size ('80'), the record length (bytes 3 and 4 of '82') */
	s80 = tlv_find(f, n, 0x80, &s80n);
	for (i = 0; s80 && i < s80n; i++)
		size = size << 8 | s80[i];
	if (ef->structure == 'T') {
		CHECK_EF(ef, s80 && size >= ef->min_size);
	} else if (ef->structure == 'L' || ef->structure == 'C') {
		size_t rl = d82n >= 4 ? (size_t)(d82[2] << 8 | d82[3]) : 0;

		CHECK_EF(ef, rl > 0);
		CHECK_EF(ef, ef->rec_exact ? rl == ef->rec_len : rl >= ef->rec_len);
		CHECK_EF(ef, s80 && rl && size % rl == 0);
	}
	/* CR6, CR7, CR9: the SFI ('88', b8..b4) */
	v = tlv_find(f, n, 0x88, &vn);
	if (ef->sfi == SFI_NONE)
		CHECK_EF(ef, v && vn == 0);
	else if (ef->sfi == SFI_ANY)
		CHECK_EF(ef, !v || vn <= 1);
	else if (ef->sfi == (ef->fid & 0x1F))
		CHECK_EF(ef, !v || (vn == 1 && v[0] == ef->sfi << 3));
	else
		CHECK_EF(ef, v && vn == 1 && v[0] == ef->sfi << 3);

	/* 8.3 CR1: a reference to EF.ARR; with SEIDs, the record of SEID '00'
	 * (or the first) */
	v = tlv_find(f, n, 0x8B, &vn);
	CHECK_EF(ef, v != NULL);
	if (!v)
		return;
	if (vn == 3) {
		arr_fid = (uint16_t)(v[0] << 8 | v[1]);
		arr_rec = v[2];
	} else if (vn >= 4 && vn % 2 == 0) {
		arr_fid = (uint16_t)(v[0] << 8 | v[1]);
		arr_rec = v[3];
		for (i = 2; i + 1 < vn; i += 2)
			if (v[i] == 0x00)
				arr_rec = v[i + 1];
		note("EF.%s: access rules by SEID", ef->name);
	}
	CHECK_EF(ef, arr_fid != 0);
	if (!arr_fid)
		return;

	/* CR8: READ and UPDATE */
	const struct arr_rec *a = arr_record(ef->df, arr_fid, arr_rec);

	CHECK_EF(ef, a != NULL);
	if (!a)
		return;
	k = arr_kinds(a->data, a->len, 0x01);
	if (!ac_ok(ef->read, k))
		note("EF.%s READ: %s", ef->name, kinds_str(k));
	CHECK_EF(ef, ac_ok(ef->read, k));
	k = arr_kinds(a->data, a->len, 0x02);
	if (!ac_ok(ef->update, k))
		note("EF.%s UPDATE: %s", ef->name, kinds_str(k));
	CHECK_EF(ef, ac_ok(ef->update, k));
}

/* The body of a service table EF (df/fid) when the service of the table is
 * available; its length, 0 without */
static size_t read_table(bool available, uint16_t df, uint16_t fid, uint8_t *out, size_t max)
{
	size_t n;

	if (!available || select_in_usim(df, fid) != 0x9000 || tx("00B0 0000 00") != 0x9000)
		return 0;
	n = rsp_len < max ? rsp_len : max;
	memcpy(out, rsp, n);
	return n;
}

/* Whether services that are available make the EF mandatory (TS 31.102
 * clause 4: "If service n°X is "available", this file shall be present") */
static bool service_needs(const struct ef *ef, const uint8_t *ust, size_t ust_len, const uint8_t *pst, size_t pst_len,
			  const uint8_t *pst5, size_t pst5_len)
{
	for (size_t i = 0; i < sizeof(ef_services) / sizeof(ef_services[0]); i++) {
		const struct ef_service *r = &ef_services[i];
		unsigned int have = 0;

		if (r->df != ef->df || r->fid != ef->fid)
			continue;
		for (unsigned int k = 0; k < r->n; k++)
			have += r->table == 'U' ? ust_has(ust, ust_len, r->services[k]) :
				r->table == 'P' ? ust_has(pst, pst_len, r->services[k]) :
						  ust_has(ust, ust_len, 139) && ust_has(pst5, pst5_len, r->services[k]);
		return r->any ? have > 0 : have == r->n;
	}
	return false;
}

void t_c31122_efs(void)
{
	uint8_t ust[32], pst[16], pst5[16];
	size_t ust_len, pst_len, pst5_len, i, there = 0;
	bool supi_nai;
	uint16_t df_missing = 0xFFFF;

	arr_cached = 0;
	REQUIRE(tx("00A4 0404 07 " USIM_AID " 00") == 0x9000);
	verify_pin1();
	REQUIRE(select_in_usim(0, 0x6F38) == 0x9000);
	REQUIRE(tx("00B0 0000 00") == 0x9000 && rsp_len > 0);
	ust_len = rsp_len < sizeof(ust) ? rsp_len : sizeof(ust);
	memcpy(ust, rsp, ust_len);
	supi_nai = ust_has(ust, ust_len, 130);
	note("service 130 (SUPI type other than IMSI) %savailable", supi_nai ? "" : "not ");
	/* the ProSe Service Table (service 101) and the 5G ProSe Service Table
	 * (service 139), for the EFs they make mandatory */
	pst_len = read_table(ust_has(ust, ust_len, 101), 0x5F90, 0x4F10, pst, sizeof(pst));
	pst5_len = read_table(ust_has(ust, ust_len, 139), 0x5FF0, 0x4F01, pst5, sizeof(pst5));

	for (i = 0; i < sizeof(efs) / sizeof(efs[0]); i++) {
		const struct ef *ef = &efs[i];
		bool must = ef->mandatory || (ef->fid == 0x6F07 && !ef->df && !supi_nai) ||
			    (ef->fid == 0x4F09 && ef->df == 0x5FC0 && supi_nai) ||
			    service_needs(ef, ust, ust_len, pst, pst_len, pst5, pst5_len);
		bool must_not = (ef->fid == 0x6F07 && !ef->df && supi_nai) ||
				(ef->fid == 0x4F09 && ef->df == 0x5FC0 && !supi_nai);
		uint16_t sw;

		/* a DF that is not there: none of its EFs, so none of them may be
		 * mandatory (CR2) */
		if (ef->df && ef->df == df_missing) {
			CHECK_EF(ef, !must);
			continue;
		}
		if (ef->df && select_in_usim(0, ef->df) != 0x9000) {
			note("no DF %04X", ef->df);
			df_missing = ef->df;
			CHECK_EF(ef, !must);
			continue;
		}
		sw = select_in_usim(ef->df, ef->fid);
		if (sw == 0x6A82) {
			/* CR2, CR11, CR12 */
			CHECK_EF(ef, !must);
			continue;
		}
		CHECK_EF(ef, sw == 0x9000);
		if (sw != 0x9000)
			continue;
		there++;
		/* CR11, CR12 */
		CHECK_EF(ef, !must_not);
		check_ef(ef);
	}
	note("%zu EFs of TS 31.102 clause 4 there", there);
}

/* 7.2 CR3: the usage qualifiers in the PS template DO 'C6' of the USIM */
void t_c31122_ps_do(void)
{
	const uint8_t *f, *c6;
	size_t n, cn, pos;
	uint8_t uq = 0xFF;
	bool universal = false;

	REQUIRE(tx("00A4 0404 07 " USIM_AID " 00") == 0x9000);
	REQUIRE((f = fcp(&n)) != NULL);
	c6 = tlv_find(f, n, 0xC6, &cn);
	REQUIRE(c6 && cn >= 2 && c6[0] == 0x90);
	for (pos = 2u + c6[1]; pos + 2 <= cn && pos + 2u + c6[pos + 1] <= cn; pos += 2u + c6[pos + 1]) {
		if (c6[pos] == 0x95 && c6[pos + 1] == 1) {
			uq = c6[pos + 2];
			CHECK(uq == 0x00 || uq == 0x08);
		} else if (c6[pos] == 0x83 && c6[pos + 1] == 1) {
			if (c6[pos + 2] == 0x11) {
				universal = true;
				CHECK(uq == 0x00 || uq == 0x08);
			}
			uq = 0xFF;
		}
	}
	note("universal PIN %slisted", universal ? "" : "not ");
}

/* 8.1.1: no GSM session once the USIM is active (TS 31.101 4.1) */
void t_c31122_gsm_session(void)
{
	select_usim();
	CHECK_SW(tx("A0F2 0000 16"), 0x6E00);
	CHECK_SW(tx("80F2 0000 00"), 0x9000);
}

/* 8.2.2: the class indicator of the first TA after T=15 in the ATR is '03'
 * (A and B), '06' (B and C) or '07' (A, B and C) */
void t_c31122_voltage(void)
{
	uint8_t atr[40], y, ta = 0;
	size_t len = sizeof(atr), pos = 2;
	bool after15 = false, found = false;

	REQUIRE(card_reset(the_card, atr, &len) == 0);
	REQUIRE(len >= 2);
	y = atr[1] >> 4;
	while (y && !found) {
		if (y & 1) {
			REQUIRE(pos < len);
			ta = atr[pos];
			if (after15)
				found = true;
		}
		pos += (size_t)((y & 1) + ((y >> 1) & 1) + ((y >> 2) & 1));
		if (found || !(y & 8))
			break;
		REQUIRE(pos < len);
		if (!after15 && (atr[pos] & 0x0F) == 0x0F)
			after15 = true;
		y = atr[pos] >> 4;
		pos++;
	}
	CHECK(found);
	if (found) {
		note("class indicator %02X", ta & 0x3F);
		CHECK((ta & 0x3F) == 0x03 || (ta & 0x3F) == 0x06 || (ta & 0x3F) == 0x07);
	}
}

/* 8.2.3: minimum application clock frequency ('A5' '82') at most 3 MHz */
void t_c31122_clock(void)
{
	const uint8_t *f, *a5, *clk;
	size_t n, an, cn;

	REQUIRE(tx("00A4 0404 07 " USIM_AID " 00") == 0x9000);
	REQUIRE((f = fcp(&n)) != NULL);
	if (!(a5 = tlv_find(f, n, 0xA5, &an)) || !(clk = tlv_find(a5, an, 0x82, &cn)))
		skip("no minimum application clock frequency");
	CHECK(cn == 1 && clk[0] <= 0x1E);
}

/* 8.4.1: EF.ARR under the MF; the entries of 3GPP applications (RID
 * 'A000000087', TS 101 220) in EF.DIR have a label '50' and no path '51' */
void t_c31122_mf_files(void)
{
	static const uint8_t rid[] = { 0xA0, 0x00, 0x00, 0x00, 0x87 };
	const uint8_t *app, *aid;
	size_t n, an, apps = 0;
	int rec;

	select_mf();
	CHECK_SW(tx("00A4 0004 02 2F06 00"), 0x9000);
	select_mf();
	REQUIRE(tx("00A4 0004 02 2F00 00") == 0x9000);
	for (rec = 1; rec < 255; rec++) {
		if (tx("00B2 %02X04 00", rec) != 0x9000)
			break;
		if (!(app = tlv_find(rsp, rsp_len, 0x61, &n)) || !(aid = tlv_find(app, n, 0x4F, &an)) ||
		    an < sizeof(rid) || memcmp(aid, rid, sizeof(rid)))
			continue;
		apps++;
		CHECK(tlv_find(app, n, 0x50, &an) != NULL);
		CHECK(tlv_find(app, n, 0x51, &an) == NULL);
	}
	note("%zu 3GPP applications in EF.DIR", apps);
	CHECK(apps > 0);
}
