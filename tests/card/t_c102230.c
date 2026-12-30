/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * ETSI TS 102 230-2 (UICC-Terminal interface; Physical, electrical and
 * logical test specification; Part 2: UICC features): the test procedures
 * of its clause 6 on the logical level that a card in a reader can run,
 * with the USIM as the NAA (4.5.2.1).
 *
 * Where the procedures take the generic files of 4.5.2.2 (EFTRANS_1 '6F0A',
 * EFLF_1 '6F0B', EFLF_2 '6F0C', EFCYCLIC '6F0D', EFTRANS_2 '6F0E', DFSUBDIR
 * '5FFA' with EFSUBTRANS '4FFA', EFSUBLF '4FFB' and EFSUBCYC '4FFC',
 * EFBER-TLV_1 '6F0F', EFBER-TLV_2 '6F10', in ADF.USIM), the card has them
 * from its personalization (4.5.2.2.1, profile/examples/ts102230.apdu) and
 * the tests write the contents they need; a card without them where ADM
 * may create files gets them by CREATE FILE for the test (the access rules
 * of 4.5.2.2 in expanded format, with DELETE FILE for ADM) and deleted
 * after; else the test is skipped. The generic files have no SFI
 * (4.5.2.2.1): where a procedure needs an EF with an SFI, it takes that of
 * the USIM the procedure names (EF.IMSI, EF.LOCI, EF.ECC, EF.CCP2), saves
 * its contents and writes them back at the end; without such an EF that
 * part does not apply.
 *
 * - c102230_transparent, _linear_fixed, _cyclic: 6.6.3.2.2 to 6.6.3.2.4;
 * - c102230_select_fid, _select_path, _sfi: 6.6.5.1 to 6.6.5.3;
 * - c102230_select_aid: 6.6.6.1.1 and 6.6.6.1.2 (procedure 1);
 * - c102230_lchan_basic, _lchan_open: 6.6.8.2 and 6.6.8.3;
 * - c102230_status_words, _status_pin: 6.8.3.1 (the second the steps that
 *   block and unblock PIN1);
 * - c102230_status: 6.9.1.2;
 * - c102230_read_binary, _update_binary: 6.9.1.3 and 6.9.1.4;
 * - c102230_read_record, _update_record: 6.9.1.5 and 6.9.1.6;
 * - c102230_search_record: 6.9.1.7 (procedures 1 to 3);
 * - c102230_increase: 6.9.1.8;
 * - c102230_deactivate, _activate: 6.9.1.14 and 6.9.1.15;
 * - c102230_challenge: 6.9.1.18;
 * - c102230_retrieve_data, _set_data, _ber_tlv: 6.9.2.1 to 6.9.2.3.
 *
 * Out of reach of a test through a reader: the physical and electrical
 * tests (6.2 to 6.5), the transmission protocol tests, the procedure 4 of
 * 6.9.1.7 (T=1 only). PIN commands are the tests pin.
 */

#include <stdio.h>
#include <string.h>
#include "test.h"

/* access rules, AM_DO with SC_DO: READ PIN1, UPDATE PIN1, DEACTIVATE,
 * ACTIVATE and DELETE FILE ADM; for the cyclic EFs UPDATE PIN2 and
 * INCREASE PIN1; for the DF DELETE FILE (self, child), ACTIVATE,
 * DEACTIVATE, CREATE EF and DF with ADM */
#define SC_PIN1 "A406830101950108"
#define SC_PIN2 "A406830181950108"
#define SC_ADM "A40683010A950108"
#define SA_RW "800103" SC_PIN1 "800158" SC_ADM
#define SA_CYC "800101" SC_PIN1 "800102" SC_PIN2 "840132" SC_PIN1 "800158" SC_ADM
#define SA_DF "80015F" SC_ADM

#define USIM_AID "A0000000871002"

static const char *const lf1[4] = {
	"A0A1A2B0B1B2A0A1A2A0A1A2FFA0A1A2A3A4A5A6",
	"B0B1B2A0A1A2A0A1A2B0B1B2FFB0B1B2B3B4B5B6",
	"B0B1B2A0A1A2B0B1B2A0A1A2FFC0C1C2C3C4C5C6",
	"A0A1A2B0B1B2B0B1B2B0B1B2FFD0D1D2D3D4D5D6",
};
static const char *const lf2[4] = {
	"A0A1A2B0B1B2A0A1A2A0",
	"B0B1B2A0A1A2A0A1A2B0",
	"B0B1B2A0A1A2B0B1B2A0",
	"A0A1A2B0B1B2B0B1B2B0",
};

static bool pin1_on;
/* the test files were made by the test and are deleted after it */
static bool made_here;
static void done(void);

/* ------------------------------------------------------------- helpers */

static void reset(void)
{
	uint8_t atr[40];
	size_t len = sizeof(atr);

	REQUIRE(card_reset(the_card, atr, &len) == 0);
}

/* Reset the UICC, select and activate the USIM */
static void start(void)
{
	reset();
	select_usim();
	pin1_on = pin_state(0x01) != 0;
}

static bool same(const char *hex)
{
	uint8_t want[256];
	size_t n = hex2bin(want, sizeof(want), hex);

	return rsp_len == n && !memcmp(rsp, want, n);
}

/* T=1: the response data as Le asks for them; T=0 does not send Le with
 * data (case 4), so the card gives all of them: want comes first */
static bool same_le(const char *hex)
{
	uint8_t want[256];
	size_t n = hex2bin(want, sizeof(want), hex);

	if (!strcmp(card_protocol(the_card), "T=1"))
		return rsp_len == n && !memcmp(rsp, want, n);
	return rsp_len >= n && !memcmp(rsp, want, n);
}

static bool same_bin(const uint8_t *d, size_t n)
{
	return rsp_len == n && !memcmp(rsp, d, n);
}

/* n bytes of b in hex */
static const char *rep(uint8_t b, unsigned int n)
{
	static char buf[4][2 * 255 + 1];
	static unsigned int k;
	char *s = buf[k++ % 4];

	if (n > 255)
		n = 255;
	for (unsigned int i = 0; i < n; i++)
		sprintf(s + 2 * i, "%02X", b);
	s[2 * n] = 0;
	return s;
}

static bool rsp_all(uint8_t b, unsigned int n)
{
	if (rsp_len != n)
		return false;
	for (size_t i = 0; i < n; i++)
		if (rsp[i] != b)
			return false;
	return true;
}

/* a TLV of the FCP in rsp */
static const uint8_t *fcp_tag(uint8_t tag, size_t *n)
{
	size_t dummy;

	if (rsp_len < 2 || rsp[0] != 0x62)
		return NULL;
	return tlv_find(rsp + 2, rsp_len - 2, tag, n ? n : &dummy);
}

static uint16_t fcp_fid(void)
{
	size_t n;
	const uint8_t *v = fcp_tag(0x83, &n);

	return v && n == 2 ? (uint16_t)(v[0] << 8 | v[1]) : 0;
}

/* the value of a TLV of the FCP as a number, -1 when not there */
static long fcp_u(uint8_t tag)
{
	size_t n;
	const uint8_t *v = fcp_tag(tag, &n);
	long x = 0;

	if (!v)
		return -1;
	for (size_t i = 0; i < n && i < 4; i++)
		x = x << 8 | v[i];
	return x;
}

/* record length and number of records from '82' */
static void fcp_records(unsigned int *len, unsigned int *n)
{
	size_t vn;
	const uint8_t *v = fcp_tag(0x82, &vn);

	REQUIRE(v && vn == 5);
	*len = (unsigned int)(v[2] << 8 | v[3]);
	*n = v[4];
}

/* the LCSI in the FCP: activated 1, deactivated 0, else -1 */
static int fcp_activated(void)
{
	size_t n;
	const uint8_t *v = fcp_tag(0x8A, &n);

	if (!v || n != 1 || (v[0] & 0xFC) != 0x04)
		return -1;
	return v[0] & 0x01;
}

static uint16_t sel(uint16_t fid)
{
	return tx("00A4 0004 02 %04X 00", fid);
}

static void verify_pin2(void)
{
	uint8_t cmd[13] = { 0x00, 0x20, 0x00, 0x81, 0x08 };

	if (pin_state(0x81) == 0)
		return;
	memcpy(cmd + 5, conf.pin2, 8);
	REQUIRE(tx_bin(cmd, sizeof(cmd)) == 0x9000);
}

/* '6982' for an access condition PIN1, when PIN1 is enabled */
static void check_pin_needed(uint16_t sw, int line)
{
	if (pin1_on)
		CHECK_SW_(sw, 0x6982, __FILE__, line);
	else
		CHECK(sw == 0x9000 || sw == 0x6982);
}
#define PIN_NEEDED(sw) check_pin_needed((sw), __LINE__)

/* --------------------------------------------------------- test files */

static void delete_files(void)
{
	uint16_t sw;

	select_usim();
	sw = sel(0x5FFA);
	if (sw == 0x9000 || sw == 0x6283) {
		tx("00E4 0000 02 4FFA");
		tx("00E4 0000 02 4FFB");
		tx("00E4 0000 02 4FFC");
		select_usim();
		tx("00E4 0000 02 5FFA");
	}
	select_usim();
	for (uint16_t f = 0x6F0A; f <= 0x6F0E; f++)
		tx("00E4 0000 02 %04X", f);
}

/* How many of the test files of 4.5.2.2 the card has */
static unsigned int files_present(void)
{
	static const uint16_t ef[] = { 0x6F0A, 0x6F0B, 0x6F0C, 0x6F0D, 0x6F0E };
	unsigned int n = 0;

	select_usim();
	for (unsigned int i = 0; i < sizeof(ef) / sizeof(ef[0]); i++)
		n += sel(ef[i]) != 0x6A82;
	select_usim();
	if (sel(0x5FFA) != 0x6A82) {
		n++;
		n += sel(0x4FFA) != 0x6A82;
		n += sel(0x4FFB) != 0x6A82;
		n += sel(0x4FFC) != 0x6A82;
	}
	return n;
}

/* CREATE FILE with the content of the FCP in hex (spaces allowed) */
static uint16_t create(const char *fcp)
{
	char hex[300];
	size_t n = 0;

	for (const char *c = fcp; *c && n + 1 < sizeof(hex); c++)
		if (*c != ' ')
			hex[n++] = *c;
	hex[n] = 0;
	return tx("00E0 0000 %02X 62%02X %s", (unsigned int)(n / 2 + 2), (unsigned int)(n / 2), hex);
}

static void created(uint16_t sw)
{
	if (sw == 0x6982 || sw == 0x6A80 || sw == 0x6D00)
		skip("no CREATE FILE of the test files in ADF.USIM with ADM");
	REQUIRE(sw == 0x9000);
}

/* an EF: '41' transparent (size), '42' linear fixed or '46' cyclic
 * (records of len), no SFI */
static void create_ef(uint16_t fid, uint8_t type, unsigned int len, unsigned int records)
{
	const char *sa = type == 0x46 ? SA_CYC : SA_RW;
	char fcp[300];

	if (type == 0x41)
		snprintf(fcp, sizeof(fcp), "8202 4121 8302 %04X 8A01 05 AB%02X %s 8002 %04X 8800", fid,
			 (unsigned int)(strlen(sa) / 2), sa, len);
	else
		snprintf(fcp, sizeof(fcp), "8205 %02X 21 %04X %02X 8302 %04X 8A01 05 AB%02X %s 8002 %04X 8800", type,
			 len, records, fid, (unsigned int)(strlen(sa) / 2), sa, len * records);
	created(create(fcp));
}

/* the records of the current cyclic EF, record 1 the last one written */
static void write_cyclic(const char *const *recs, unsigned int n)
{
	for (unsigned int i = n; i > 0; i--)
		REQUIRE(tx("00DC 0003 %02X %s", (unsigned int)strlen(recs[i - 1]) / 2, recs[i - 1]) == 0x9000);
}

static void write_records(const char *const *recs, unsigned int n)
{
	for (unsigned int i = 0; i < n; i++)
		REQUIRE(tx("00DC %02X04 %02X %s", i + 1, (unsigned int)strlen(recs[i]) / 2, recs[i]) == 0x9000);
}

/* A saved EF of the USIM (in its DF df, or 0), written back by restore() */
struct saved {
	uint16_t df, fid;
	bool transparent, cyclic;
	unsigned int len, n;
	uint8_t data[8][256];
};

/* the test files of 4.5.2.2: those the card had are put back after a test */
static const struct {
	uint16_t df, fid;
} test_files[] = {
	{ 0, 0x6F0A }, { 0, 0x6F0B },	   { 0, 0x6F0C },      { 0, 0x6F0D },
	{ 0, 0x6F0E }, { 0x5FFA, 0x4FFA }, { 0x5FFA, 0x4FFB }, { 0x5FFA, 0x4FFC },
};
static struct saved kept[8];
static unsigned int files_kept;

static uint16_t sel_saved(const struct saved *s)
{
	select_usim();
	if (s->df && sel(s->df) != 0x9000)
		return 0x6A82;
	return sel(s->fid);
}

static bool save_in(struct saved *s, uint16_t df, uint16_t fid)
{
	unsigned int type;

	s->df = df;
	s->fid = fid;
	select_usim();
	verify_pin1();
	verify_pin2();
	if (sel_saved(s) != 0x9000)
		return false;
	{
		size_t dn;
		const uint8_t *d = fcp_tag(0x82, &dn);

		/* the file descriptor byte: '41' transparent, '42' linear
		 * fixed, '46' cyclic */
		if (!d || !dn)
			return false;
		type = d[0] & 0x07;
	}
	s->transparent = type == 1;
	s->cyclic = type == 6;
	if (s->transparent) {
		s->len = (unsigned int)fcp_u(0x80);
		s->n = 1;
		if (s->len < 1 || s->len > 255 || tx("00B0 0000 %02X", s->len) != 0x9000 || rsp_len != s->len)
			return false;
		memcpy(s->data[0], rsp, s->len);
		REQUIRE(sel_saved(s) == 0x9000);
		return true;
	}
	fcp_records(&s->len, &s->n);
	if (s->n > 8 || s->len < 1 || s->len > 255)
		return false;
	for (unsigned int i = 0; i < s->n; i++) {
		if (tx("00B2 %02X04 %02X", i + 1, s->len) != 0x9000 || rsp_len != s->len)
			return false;
		memcpy(s->data[i], rsp, s->len);
	}
	REQUIRE(sel_saved(s) == 0x9000);
	return true;
}

static bool save(struct saved *s, uint16_t fid)
{
	return save_in(s, 0, fid);
}

/* the records of a cyclic EF go back in PREVIOUS mode from the oldest, so
 * that record 1 is again the last one written */
static void restore(const struct saved *s)
{
	uint8_t cmd[5 + 255];

	start();
	verify_pin1();
	verify_pin2();
	if (!CHECK_SW(sel_saved(s), 0x9000))
		return;
	for (unsigned int i = 0; i < s->n; i++) {
		unsigned int r = s->cyclic ? s->n - 1 - i : i;

		cmd[0] = 0x00;
		cmd[1] = s->transparent ? 0xD6 : 0xDC;
		cmd[2] = (uint8_t)(s->transparent || s->cyclic ? 0 : r + 1);
		cmd[3] = (uint8_t)(s->transparent ? 0 : s->cyclic ? 0x03 : 0x04);
		cmd[4] = (uint8_t)s->len;
		memcpy(cmd + 5, s->data[r], s->len);
		CHECK_SW(tx_bin(cmd, 5 + s->len), 0x9000);
	}
}

/* The required application files of 4.5.2.2 with their suggested
 * contents; PIN1 and PIN2 verified after */
static void make_files(void)
{
	static const char *const cyc[4] = { "000001", "000002", "000003", "000004" };
	static const char *const sublf[3] = { "A0A1A2A3A4A5A6A7A8A9", "B0B1B2B3B4B5B6B7B8B9", "C0C1C2C3C4C5C6C7C8C9" };
	static const char *const subcyc[3] = { "0001", "0002", "0003" };

	unsigned int present;

	start();
	/* all of them (put back after the test), or none (made and deleted
	 * by it); a card with only some of them is not changed */
	present = files_present();
	if (present && present != 9)
		skip("the card has only some of the test files of 4.5.2.2");
	made_here = !present;
	/* the files go after the test however it ends: deleted when made
	 * here, else their contents back */
	files_kept = 0;
	at_end(done);
	if (!made_here) {
		for (unsigned int i = 0; i < sizeof(test_files) / sizeof(test_files[0]); i++) {
			if (!save_in(&kept[i], test_files[i].df, test_files[i].fid))
				skip("test files that cannot be read back whole to be put back");
			files_kept = i + 1;
		}
	} else {
		verify_adm();
		select_usim();
		create_ef(0x6F0A, 0x41, 11, 0);
		create_ef(0x6F0B, 0x42, 20, 4);
		create_ef(0x6F0C, 0x42, 10, 4);
		create_ef(0x6F0D, 0x46, 3, 4);
		create_ef(0x6F0E, 0x41, 9, 0);
		created(create("8202 7821 8302 5FFA 8A01 05 AB0B " SA_DF));
		create_ef(0x4FFA, 0x41, 6, 0);
		create_ef(0x4FFB, 0x42, 10, 3);
		create_ef(0x4FFC, 0x46, 2, 3);
	}
	select_usim();
	verify_pin1();
	verify_pin2();
	REQUIRE(tx("00A4 0904 04 5FFA 4FFA 00") == 0x9000 && tx("00D6 0000 06 0A0B0C0D0E0F") == 0x9000);
	REQUIRE(sel(0x4FFB) == 0x9000);
	write_records(sublf, 3);
	REQUIRE(sel(0x4FFC) == 0x9000);
	write_cyclic(subcyc, 3);
	select_usim();
	REQUIRE(sel(0x6F0A) == 0x9000 && tx("00D6 0000 0B A1A2A3A4A5A6A7A8A90000") == 0x9000);
	REQUIRE(sel(0x6F0E) == 0x9000 && tx("00D6 0000 09 000102030405060708") == 0x9000);
	REQUIRE(sel(0x6F0B) == 0x9000);
	write_records(lf1, 4);
	REQUIRE(sel(0x6F0C) == 0x9000);
	write_records(lf2, 4);
	REQUIRE(sel(0x6F0D) == 0x9000);
	write_cyclic(cyc, 4);
}

/* After a reset: delete the test files when the test made them, else put
 * back their contents of before; once, at the end of the test or by
 * at_end() */
static void done(void)
{
	unsigned int n = files_kept;

	at_end(NULL);
	files_kept = 0;
	start();
	for (unsigned int i = 0; i < n; i++)
		restore(&kept[i]);
	if (!made_here)
		return;
	made_here = false;
	verify_adm();
	delete_files();
}

/* ------------------------------------------------- 6.6.3 EF structures */

/* 6.6.3.2.2: READ BINARY of the size of the FCP, from offset 1, and one
 * byte too many from offset 1 */
void t_c102230_transparent(void)
{
	unsigned int size;
	uint16_t sw;

	make_files();
	start();
	REQUIRE(sel(0x6F0A) == 0x9000);
	size = (unsigned int)fcp_u(0x80);
	REQUIRE(size == 11);
	verify_pin1();
	CHECK_SW(tx("00B0 0000 %02X", size), 0x9000);
	CHECK(rsp_len == size);
	CHECK_SW(tx("00B0 0001 %02X", size - 1), 0x9000);
	CHECK(rsp_len == size - 1);
	/* T=1 (step 10b): Le - 1 bytes and '6282'; T=0 (step 10a): the
	 * procedure bytes '6C Le-1', or a warning or an error but not '9000',
	 * seen in the TPDU itself */
	if (!strcmp(card_protocol(the_card), "T=1")) {
		CHECK_SW(tx("00B0 0001 %02X", size), 0x6282);
		CHECK(rsp_len == size - 1);
	} else {
		uint8_t tpdu[5] = { 0x00, 0xB0, 0x00, 0x01, (uint8_t)size }, out[300];
		size_t n = card_tpdu(the_card, tpdu, sizeof(tpdu), out, sizeof(out));

		REQUIRE(n >= 2);
		sw = (uint16_t)(out[n - 2] << 8 | out[n - 1]);
		if ((sw >> 8) == 0x6C)
			CHECK((sw & 0xFF) == size - 1);
		else
			CHECK(sw != 0x9000 && (sw >> 8) >= 0x62 && (sw >> 8) <= 0x6F && (sw >> 8) != 0x66);
		/* the procedure bytes and the status come without data */
		CHECK(n == 2);
	}
	done();
}

/* 6.6.3.2.3: the file size is the record length times the number of
 * records; ABSOLUTE 1, NEXT up to the last record, NEXT after it */
void t_c102230_linear_fixed(void)
{
	unsigned int len, n;

	make_files();
	start();
	verify_pin1();
	REQUIRE(sel(0x6F0C) == 0x9000);
	fcp_records(&len, &n);
	CHECK(fcp_u(0x80) == (long)(len * n));
	REQUIRE(n == 4);
	CHECK_SW(tx("00B2 0104 %02X", len), 0x9000);
	CHECK(same(lf2[0]));
	for (unsigned int i = 1; i <= n; i++) {
		CHECK_SW(tx("00B2 0002 %02X", len), 0x9000);
		CHECK(rsp_len == len && same(lf2[i - 1]));
	}
	CHECK(tx("00B2 0002 %02X", len) != 0x9000);
	done();
}

/* 6.6.3.2.4: NEXT and PREVIOUS go round; UPDATE RECORD in PREVIOUS mode
 * makes the oldest record record 1; ABSOLUTE, CURRENT and NEXT are not
 * allowed for UPDATE RECORD */
void t_c102230_cyclic(void)
{
	unsigned int len, n;

	make_files();
	start();
	verify_pin1();
	verify_pin2();
	REQUIRE(sel(0x6F0D) == 0x9000);
	fcp_records(&len, &n);
	REQUIRE(len == 3 && n == 4);
	CHECK_SW(tx("00B2 0002 03"), 0x9000);
	CHECK(same("000001"));
	CHECK_SW(tx("00B2 0003 03"), 0x9000);
	CHECK(same("000004"));
	CHECK_SW(tx("00B2 0002 03"), 0x9000);
	CHECK(same("000001"));
	CHECK_SW(tx("00B2 0003 03"), 0x9000);
	CHECK(same("000004"));
	CHECK_SW(tx("00DC 0003 03 FFFFFF"), 0x9000);
	CHECK_SW(tx("00B2 0104 03"), 0x9000);
	CHECK(same("FFFFFF"));
	CHECK_SW(tx("00B2 0003 03"), 0x9000);
	CHECK(same("000003"));
	CHECK(tx("00DC 0104 03 FFFFFF") != 0x9000);
	CHECK(tx("00DC 0004 03 FFFFFF") != 0x9000);
	CHECK(tx("00DC 0002 03 FFFFFF") != 0x9000);
	done();
}

/* ------------------------------------------------- 6.6.5 file selection */

/* the files of TS 102 221 figure 8.4 that 6.6.5.1 and 6.6.5.2 use: their
 * path from the MF and their file ID */
struct f84 {
	const char *name;
	const char *path; /* NULL: the MF */
	uint16_t fid;
	bool there;
};

enum { MF, ADF1, DF1, DF4, EF1, EF2, EF3, EF5, EFDIR, N84 };

static struct f84 files84[N84] = {
	[MF] = { "MF", NULL, 0x3F00, true },
	[ADF1] = { "ADF1", "7FFF", 0x7FFF, true },
	[DF1] = { "DF.TELECOM", "7F10", 0x7F10, true },
	[DF4] = { "DF.PHONEBOOK", "7FFF5F3A", 0x5F3A, true },
	[EF1] = { "EF.ICCID", "2FE2", 0x2FE2, true },
	[EF2] = { "EF.ADN", "7F106F3A", 0x6F3A, true },
	[EF3] = { "EF.AD", "7FFF6FAD", 0x6FAD, true },
	[EF5] = { "EF.PBR", "7FFF5F3A4F30", 0x4F30, true },
	[EFDIR] = { "EF.DIR", "2F00", 0x2F00, true },
};

static uint16_t sel_path(int f)
{
	const char *p = files84[f].path;

	if (!p)
		return sel(0x3F00);
	return tx("00A4 0804 %02X %s 00", (unsigned int)strlen(p) / 2, p);
}

/* which of the files the card has (notes 1 to 3 of 6.6.5.1: another EF of
 * DF.TELECOM for EF.ADN) */
static void find84(void)
{
	select_usim();
	for (int f = 0; f < N84; f++)
		files84[f].there = sel_path(f) == 0x9000;
	if (!files84[EF2].there) {
		files84[EF2].path = "7F106F06";
		files84[EF2].fid = 0x6F06;
		files84[EF2].name = "EF.ARR of DF.TELECOM";
		files84[EF2].there = sel_path(EF2) == 0x9000;
	}
	for (int f = 0; f < N84; f++)
		if (!files84[f].there)
			note("%s not there, its lines left out", files84[f].name);
}

/* 6.6.5.1: STATUS after selecting the ADF, READ BINARY without a current
 * EF, then each line of TS 102 221 table 8.1 for the files the card has */
void t_c102230_select_fid(void)
{
	static const int rows[][6] = {
		{ MF, ADF1, DF1, EF1, EFDIR, -1 }, { DF1, MF, ADF1, EF2, -1 },	      { ADF1, MF, DF4, EF3, -1 },
		{ DF4, MF, ADF1, EF5, -1 },	   { EF1, MF, ADF1, DF1, EFDIR, -1 }, { EF2, MF, ADF1, DF1, -1 },
		{ EF3, MF, ADF1, DF4, -1 },	   { EF5, MF, ADF1, DF4, -1 },
	};
	uint8_t aid[16];
	size_t aid_len = hex2bin(aid, sizeof(aid), USIM_AID), n;
	const uint8_t *v;

	start();
	CHECK_SW(tx("80F2 0000 00"), 0x9000);
	v = fcp_tag(0x84, &n);
	CHECK(v && n >= aid_len && !memcmp(v, aid, aid_len));
	CHECK_SW(tx("00B0 0000 01"), 0x6986);
	CHECK_SW(sel(0x6FAD), 0x9000);
	CHECK(fcp_fid() == 0x6FAD);
	CHECK_SW(tx("80F2 0000 00"), 0x9000);
	v = fcp_tag(0x84, &n);
	CHECK(v && n >= aid_len && !memcmp(v, aid, aid_len));
	find84();
	for (size_t r = 0; r < sizeof(rows) / sizeof(rows[0]); r++) {
		int last = rows[r][0];

		if (!files84[last].there)
			continue;
		for (int k = 1; k < 6 && rows[r][k] >= 0; k++) {
			int f = rows[r][k];

			if (!files84[f].there)
				continue;
			REQUIRE(sel_path(last) == 0x9000);
			if (!CHECK_SW(sel(files84[f].fid), 0x9000))
				note("from %s to %s", files84[last].name, files84[f].name);
		}
	}
}

/* 6.6.5.2: the paths of TS 102 221 table 8.2 for the files the card has,
 * from the MF and from the current DF */
void t_c102230_select_path(void)
{
	static const int from_mf[] = { EF1, EFDIR, DF1, EF2, DF4, EF5, EF3 };
	static const int from_df[][2] = { { DF1, EF2 }, { DF4, EF5 } };

	start();
	find84();
	for (size_t i = 0; i < sizeof(from_mf) / sizeof(from_mf[0]); i++) {
		int f = from_mf[i];

		if (!files84[f].there)
			continue;
		REQUIRE(sel_path(ADF1) == 0x9000);
		if (!CHECK_SW(sel_path(f), 0x9000))
			note("path %s", files84[f].path);
		CHECK(fcp_fid() == files84[f].fid);
	}
	for (size_t i = 0; i < sizeof(from_df) / sizeof(from_df[0]); i++) {
		int df = from_df[i][0], f = from_df[i][1];

		if (!files84[df].there || !files84[f].there)
			continue;
		REQUIRE(sel_path(df) == 0x9000);
		CHECK_SW(tx("00A4 0904 02 %04X 00", files84[f].fid), 0x9000);
		CHECK(fcp_fid() == files84[f].fid);
	}
}

/* 6.6.5.3: the SFI '07' of EF.IMSI in '88' */
void t_c102230_sfi(void)
{
	start();
	CHECK_SW(sel(0x6F07), 0x9000);
	CHECK(fcp_u(0x88) == 0x07 << 3);
}

/* ---------------------------------------------- 6.6.6 application select */

/* 6.6.6.1.1: the AIDs of EF.DIR, at most 16 bytes and each once, select
 * each ADF; 6.6.6.1.2 procedure 1: the partial DF name with "last
 * occurrence" */
void t_c102230_select_aid(void)
{
	uint8_t aids[16][16], usim[16];
	size_t lens[16], n = 0, vn, ul = hex2bin(usim, sizeof(usim), USIM_AID);
	const uint8_t *v;

	reset();
	REQUIRE(sel(0x2F00) == 0x9000);
	while (n < 16 && tx("00B2 0002 00") == 0x9000) {
		const uint8_t *a;
		size_t an;

		if (rsp_len < 2 || rsp[0] != 0x61)
			continue;
		a = tlv_find(rsp + 2, rsp_len - 2, 0x4F, &an);
		REQUIRE(a);
		CHECK(an <= 16);
		if (an > 16)
			continue;
		for (size_t i = 0; i < n; i++)
			CHECK(lens[i] != an || memcmp(aids[i], a, an));
		memcpy(aids[n], a, an);
		lens[n++] = an;
	}
	CHECK(n > 0);
	for (size_t i = 0; i < n; i++) {
		char hex[33];

		for (size_t j = 0; j < lens[i]; j++)
			sprintf(hex + 2 * j, "%02X", aids[i][j]);
		reset();
		CHECK_SW(tx("00A4 0404 %02X %s 00", (unsigned int)lens[i], hex), 0x9000);
		if (rsp_len && rsp[0] != 0x62) {
			note("%s is not an ADF", hex);
			continue;
		}
		v = fcp_tag(0x82, &vn);
		CHECK(v && vn >= 1 && (v[0] == 0x38 || v[0] == 0x78));
		v = fcp_tag(0x84, &vn);
		CHECK(v && vn == lens[i] && !memcmp(v, aids[i], vn));
	}
	reset();
	select_usim();
	reset();
	if (tx("00A4 0405 05 A000000087 00") == 0x9000) {
		v = fcp_tag(0x84, &vn);
		CHECK(v && vn >= ul && !memcmp(v, usim, ul));
	} else {
		note("no selection by partial DF name with \"last occurrence\"");
	}
}

/* ------------------------------------------------ 6.6.8 logical channels */

static uint8_t cla_of(uint8_t base, unsigned int ch)
{
	return (uint8_t)(ch < 4 ? (base | ch) : (base | 0x40 | (ch - 4)));
}

/* 6.6.8.2: channel 0 cannot be closed, STATUS on closed channels fails,
 * channels open one by one up to the last, then no more; closed again;
 * a reset closes them */
void t_c102230_lchan_basic(void)
{
	unsigned int open[20], n = 0, a, b;

	reset();
	CHECK(tx("0070 8000") != 0x9000);
	CHECK_SW(tx("80F2 0000 00"), 0x9000);
	for (unsigned int ch = 1; ch <= 3; ch++)
		CHECK(tx("%02XF2 0000 00", cla_of(0x80, ch)) != 0x9000);
	while (n < 19) {
		if (tx("0070 0000 01") != 0x9000)
			break;
		REQUIRE(rsp_len == 1);
		open[n] = rsp[0];
		CHECK_SW(tx("%02XF2 0000 00", cla_of(0x80, open[n])), 0x9000);
		n++;
	}
	CHECK(n == conf.lchans);
	CHECK(tx("0070 0000 01") != 0x9000);
	for (unsigned int i = 0; i < n; i++) {
		CHECK_SW(tx("%02X70 80%02X", cla_of(0x00, open[i]), open[i]), 0x9000);
		CHECK(tx("%02XF2 0000 00", cla_of(0x80, open[i])) != 0x9000);
	}
	/* procedure 2 */
	if (conf.lchans < 2)
		return;
	reset();
	REQUIRE(tx("0070 0000 01") == 0x9000 && rsp_len == 1);
	a = rsp[0];
	CHECK_SW(tx("%02XF2 0000 00", cla_of(0x80, a)), 0x9000);
	REQUIRE(tx("%02X70 0000 01", cla_of(0x00, a)) == 0x9000 && rsp_len == 1);
	b = rsp[0];
	CHECK_SW(tx("%02XF2 0000 00", cla_of(0x80, b)), 0x9000);
	reset();
	CHECK(tx("%02XF2 0000 00", cla_of(0x80, a)) != 0x9000);
}

/* 6.6.8.3: a channel opened from the basic channel starts at the MF, with
 * no EF and no application */
void t_c102230_lchan_open(void)
{
	unsigned int a;

	start();
	REQUIRE(sel(0x7F10) == 0x9000);
	if (sel(0x6F06) != 0x9000) {
		note("no EF.ARR in DF.TELECOM: EF.ADN");
		REQUIRE(sel(0x6F3A) == 0x9000);
	}
	CHECK_SW(tx("80F2 0000 00"), 0x9000);
	CHECK(fcp_fid() == 0x7F10);
	REQUIRE(tx("0070 0000 01") == 0x9000 && rsp_len == 1);
	a = rsp[0];
	CHECK_SW(tx("%02XF2 0000 00", cla_of(0x80, a)), 0x9000);
	CHECK(fcp_fid() == 0x3F00);
	CHECK(tx("%02XB2 0104 00", cla_of(0x00, a)) != 0x9000);
	CHECK(tx("%02XA4 0004 02 7FFF 00", cla_of(0x00, a)) != 0x9000);
	CHECK_SW(tx("0070 80%02X", a), 0x9000);
}

/* ------------------------------------------------ 6.8.3 status words */

/* 6.8.3.1 without the steps that block the PIN (c102230_status_pin) */
void t_c102230_status_words(void)
{
	uint16_t sw;

	start();
	verify_pin1();
	CHECK_SW(tx("00B0 0000 01"), 0x6986);
	/* EF.IMSI, 9 bytes: an offset of 15 */
	REQUIRE(sel(0x6F07) == 0x9000);
	sw = tx("00B0 000F 01");
	CHECK(sw == 0x6B00 || sw == 0x6A86);
	/* EF.ECC: PREVIOUS reads the last record, NEXT after it */
	REQUIRE(sel(0x6FB7) == 0x9000);
	CHECK_SW(tx("00B2 0003 00"), 0x9000);
	CHECK_SW(tx("00B2 0002 00"), 0x6A83);
	CHECK_SW(tx("00B0 0000 01"), 0x6981);
	sw = tx("00A4 0004 01 6F");
	CHECK(sw == 0x6700 || sw == 0x6A87);
	sw = tx("00B2 0001 00");
	CHECK(sw == 0x6B00 || sw == 0x6A86);
	CHECK_SW(tx("006F 0000 00"), 0x6D00);
	CHECK_SW(tx("00C0 0000 00"), 0x6F00);
	CHECK_SW(tx("30C0 0000 00"), 0x6E00);
	sw = tx("81F2 0000 00");
	CHECK(sw == 0x6881 || sw == 0x6E00);
	sw = tx("84F2 0000 02");
	CHECK(sw == 0x6882 || sw == 0x6E00);
	reset();
	CHECK_SW(tx("00A4 0004 02 1234"), 0x6A82);
	REQUIRE(sel(0x2FE2) == 0x9000);
	CHECK_SW(tx("00D6 0000 02 0000"), 0x6982);
}

/* VERIFY PIN1 with a wrong value */
static uint16_t verify_wrong(void)
{
	uint8_t cmd[13] = { 0x00, 0x20, 0x00, 0x01, 0x08 };

	memcpy(cmd + 5, conf.pin1, 8);
	cmd[5] = cmd[5] == '9' ? '8' : '9';
	return tx_bin(cmd, sizeof(cmd));
}

/* 6.8.3.1 steps 18 to 26: the tries left in '63CX', '6983' when blocked,
 * UNBLOCK PIN */
void t_c102230_status_pin(void)
{
	uint8_t cmd[21] = { 0x00, 0x2C, 0x00, 0x01, 0x10 };
	unsigned int left;
	uint16_t sw;

	start();
	if (!pin1_on)
		skip("PIN1 disabled");
	verify_pin1();
	sw = verify_wrong();
	REQUIRE((sw & 0xFFF0) == 0x63C0);
	left = sw & 0x0F;
	CHECK(left == 2);
	while (left > 0) {
		CHECK_SW(verify_wrong(), 0x63C0 | (left - 1));
		left--;
	}
	CHECK_SW(verify_wrong(), 0x6983);
	memcpy(cmd + 5, conf.puk1, 8);
	memcpy(cmd + 13, conf.pin1, 8);
	CHECK_SW(tx_bin(cmd, sizeof(cmd)), 0x9000);
}

/* ------------------------------------------------ 6.9.1 generic commands */

/* the FCP of a DF in STATUS: '82' of a DF, '83' (fid) or '84' (aid), for
 * the MF 'A5' with '80', '8A', 'C6' with '90', one of '8C', 'AB', '8B' */
static void check_df_fcp(uint16_t fid, const char *aid_hex)
{
	const uint8_t *v;
	size_t n;
	int forms;

	v = fcp_tag(0x82, &n);
	CHECK(v && n >= 1 && (v[0] == 0x38 || v[0] == 0x78));
	if (fid)
		CHECK(fcp_fid() == fid);
	if (aid_hex) {
		uint8_t aid[16];
		size_t al = hex2bin(aid, sizeof(aid), aid_hex);

		v = fcp_tag(0x84, &n);
		CHECK(v && n >= al && !memcmp(v, aid, al));
	}
	if (fid == 0x3F00) {
		v = fcp_tag(0xA5, &n);
		CHECK(v && tlv_find(v, n, 0x80, &n));
	}
	CHECK(fcp_tag(0x8A, NULL) != NULL);
	v = fcp_tag(0xC6, &n);
	CHECK(v && tlv_find(v, n, 0x90, &n));
	forms = !!fcp_tag(0x8C, NULL) + !!fcp_tag(0xAB, NULL) + !!fcp_tag(0x8B, NULL);
	CHECK(forms == 1);
}

/* 6.9.1.2: STATUS in the MF, DF.TELECOM, the ADF and DFSUBDIR, with the
 * FCP, the DF name of the application or no data */
void t_c102230_status(void)
{
	uint8_t aid[16];
	size_t al = hex2bin(aid, sizeof(aid), USIM_AID);

	make_files();
	reset();
	CHECK_SW(tx("80F2 0000 00"), 0x9000);
	check_df_fcp(0x3F00, NULL);
	REQUIRE(sel(0x7F10) == 0x9000);
	CHECK_SW(tx("80F2 0000 00"), 0x9000);
	check_df_fcp(0x7F10, NULL);
	CHECK(tx("80F2 0001 00") != 0x9000 || rsp_len == 0);
	select_usim();
	CHECK_SW(tx("80F2 0000 00"), 0x9000);
	check_df_fcp(0, USIM_AID);
	REQUIRE(sel(0x5FFA) == 0x9000);
	CHECK_SW(tx("80F2 0000 00"), 0x9000);
	check_df_fcp(0x5FFA, NULL);
	CHECK_SW(tx("80F2 0001 00"), 0x9000);
	CHECK(rsp_len >= 2 + al && rsp[0] == 0x84 && !memcmp(rsp + 2, aid, al));
	CHECK_SW(tx("80F2 000C 00"), 0x9000);
	CHECK(rsp_len == 0);
	REQUIRE(tx("00A4 0804 02 7F10 00") == 0x9000);
	CHECK_SW(tx("80F2 0000 00"), 0x9000);
	check_df_fcp(0x7F10, NULL);
	CHECK_SW(tx("80F2 0001 00"), 0x9000);
	CHECK(rsp_len >= 2 + al && rsp[0] == 0x84 && !memcmp(rsp + 2, aid, al));
	done();
}

#define LOCI 0x6F7E
#define LOCI_SFI 0x0B

/* EF.LOCI (SFI '0B', 11 bytes) with 'A1 .. A9 00 00', saved first */
static void loci_init(struct saved *s)
{
	start();
	if (!save(s, LOCI) || !s->transparent || s->len != 11 || fcp_u(0x88) != LOCI_SFI << 3)
		skip("no EF.LOCI of 11 bytes with SFI '0B'");
	REQUIRE(tx("00D6 0000 0B A1A2A3A4A5A6A7A8A90000") == 0x9000);
}

/* 6.9.1.3: READ BINARY with and without the PIN, at an offset, by SFI;
 * on a linear fixed EF */
void t_c102230_read_binary(void)
{
	struct saved s;

	loci_init(&s);
	start();
	REQUIRE(sel(LOCI) == 0x9000);
	PIN_NEEDED(tx("00B0 0000 0B"));
	verify_pin1();
	CHECK_SW(tx("00B0 0000 0B"), 0x9000);
	CHECK(same("A1A2A3A4A5A6A7A8A90000"));
	CHECK_SW(tx("00B0 0000 01"), 0x9000);
	CHECK(same("A1"));
	CHECK_SW(tx("00B0 0001 0A"), 0x9000);
	CHECK(same("A2A3A4A5A6A7A8A90000"));
	REQUIRE(sel(0x6FAD) == 0x9000);
	CHECK_SW(tx("00B0 %02X00 0B", 0x80 | LOCI_SFI), 0x9000);
	CHECK(same("A1A2A3A4A5A6A7A8A90000"));
	REQUIRE(sel(0x3F00) == 0x9000);
	REQUIRE(sel(0x2F00) == 0x9000);
	CHECK_SW(tx("00B0 0000 01"), 0x6981);
	restore(&s);
}

/* 6.9.1.4: UPDATE BINARY with and without the PIN, at offsets, by SFI;
 * on a linear fixed EF (EFLF_1) */
void t_c102230_update_binary(void)
{
	struct saved s;

	make_files();
	loci_init(&s);
	start();
	REQUIRE(sel(LOCI) == 0x9000);
	PIN_NEEDED(tx("00D6 0000 0B FFFFFFFFFFFFFFFFFF0000"));
	verify_pin1();
	CHECK_SW(tx("00B0 0000 0B"), 0x9000);
	CHECK(same("A1A2A3A4A5A6A7A8A90000"));
	CHECK_SW(tx("00D6 0000 0B FFFFFFFFFFFFFFFFFF0000"), 0x9000);
	CHECK_SW(tx("00B0 0000 0B"), 0x9000);
	CHECK(same("FFFFFFFFFFFFFFFFFF0000"));
	CHECK_SW(tx("00D6 0000 01 E4"), 0x9000);
	CHECK_SW(tx("00B0 0000 0B"), 0x9000);
	CHECK(same("E4FFFFFFFFFFFFFFFF0000"));
	CHECK_SW(tx("00D6 0001 01 E5"), 0x9000);
	CHECK_SW(tx("00B0 0000 0B"), 0x9000);
	CHECK(same("E4E5FFFFFFFFFFFFFF0000"));
	REQUIRE(sel(0x6FAD) == 0x9000);
	CHECK_SW(tx("00D6 %02X00 01 D1", 0x80 | LOCI_SFI), 0x9000);
	CHECK_SW(tx("00B0 0000 0B"), 0x9000);
	CHECK(same("D1E5FFFFFFFFFFFFFF0000"));
	REQUIRE(sel(0x6F0B) == 0x9000);
	CHECK_SW(tx("00D6 0000 01 D2"), 0x6981);
	CHECK_SW(tx("00D6 %02X00 0B A1A2A3A4A5A6A7A8A90000", 0x80 | LOCI_SFI), 0x9000);
	restore(&s);
	done();
}

/* EFLF_1 with the records of 6.9.1.5.2 */
#define R1 "101112131415161718191A1B1C1D1EFFFFFFFFFF"
#define R2 "202122232425262728292A2B2C2D2EFFFFFFFFFF"
#define R3 "E0E1E2E3E4E5E6E7E8E9EAEBECEDEEFFFFFFFFFF"
#define R4 "F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFFFFFFFFFF"

/* 6.9.1.5: READ RECORD in the modes CURRENT and ABSOLUTE (procedure 1),
 * NEXT and PREVIOUS (2), by SFI (3, with EF.ECC, SFI '01') */
void t_c102230_read_record(void)
{
	static const char *const recs[4] = { R1, R2, R3, R4 };
	uint8_t first[256];
	size_t first_len;

	make_files();
	REQUIRE(sel(0x6F0B) == 0x9000);
	write_records(recs, 4);
	/* procedure 1 */
	start();
	REQUIRE(sel(0x6F0B) == 0x9000);
	PIN_NEEDED(tx("00B2 0104 14"));
	verify_pin1();
	CHECK_SW(tx("00B2 0104 14"), 0x9000);
	CHECK(same(R1));
	REQUIRE(sel(0x6F0B) == 0x9000);
	CHECK_SW(tx("00B2 0002 14"), 0x9000);
	CHECK(same(R1));
	CHECK_SW(tx("00B2 0204 14"), 0x9000);
	CHECK(same(R2));
	CHECK_SW(tx("00B2 0004 14"), 0x9000);
	CHECK(same(R1));
	CHECK_SW(tx("00B2 0002 14"), 0x9000);
	CHECK(same(R2));
	CHECK_SW(tx("00B2 0404 14"), 0x9000);
	CHECK(same(R4));
	CHECK_SW(tx("00B2 0504 14"), 0x6A83);
	CHECK_SW(tx("00B2 0004 14"), 0x9000);
	CHECK(same(R2));
	REQUIRE(sel(0x6F0D) == 0x9000);
	CHECK_SW(tx("00B2 0002 03"), 0x9000);
	CHECK(same("000001"));
	CHECK_SW(tx("00B2 0004 03"), 0x9000);
	CHECK(same("000001"));
	CHECK_SW(tx("00B2 0304 03"), 0x9000);
	CHECK(same("000003"));
	CHECK_SW(tx("00B2 0504 03"), 0x6A83);
	CHECK_SW(tx("00B2 0004 03"), 0x9000);
	CHECK(same("000001"));
	/* procedure 2 */
	start();
	REQUIRE(sel(0x6F0B) == 0x9000);
	verify_pin1();
	CHECK_SW(tx("00B2 0002 14"), 0x9000);
	CHECK(same(R1));
	CHECK_SW(tx("00B2 0004 14"), 0x9000);
	CHECK(same(R1));
	CHECK_SW(tx("00B2 0002 14"), 0x9000);
	CHECK(same(R2));
	CHECK_SW(tx("00B2 0004 14"), 0x9000);
	CHECK(same(R2));
	REQUIRE(sel(0x6F0B) == 0x9000);
	CHECK_SW(tx("00B2 0003 14"), 0x9000);
	CHECK(same(R4));
	CHECK_SW(tx("00B2 0002 14"), 0x6A83);
	CHECK_SW(tx("00B2 0004 14"), 0x9000);
	CHECK(same(R4));
	CHECK_SW(tx("00B2 0003 14"), 0x9000);
	CHECK(same(R3));
	REQUIRE(sel(0x6F0B) == 0x9000);
	CHECK_SW(tx("00B2 0002 14"), 0x9000);
	CHECK(same(R1));
	CHECK_SW(tx("00B2 0003 14"), 0x6A83);
	CHECK_SW(tx("00B2 0004 14"), 0x9000);
	CHECK(same(R1));
	REQUIRE(sel(0x6F0D) == 0x9000);
	CHECK_SW(tx("00B2 0003 03"), 0x9000);
	CHECK(same("000004"));
	CHECK_SW(tx("00B2 0004 03"), 0x9000);
	CHECK(same("000004"));
	CHECK_SW(tx("00B2 0002 03"), 0x9000);
	CHECK(same("000001"));
	CHECK_SW(tx("00B2 0003 03"), 0x9000);
	CHECK(same("000004"));
	/* procedure 3 */
	start();
	verify_pin1();
	if (sel(0x6FB7) != 0x9000 || fcp_u(0x88) != 0x01 << 3 || tx("00B2 0104 00") != 0x9000) {
		note("no EF.ECC with SFI '01': procedure 3 not applicable");
		done();
		return;
	}
	first_len = rsp_len;
	memcpy(first, rsp, rsp_len);
	select_usim();
	CHECK_SW(tx("00B2 010C 00"), 0x9000);
	CHECK(same_bin(first, first_len));
	CHECK_SW(tx("00B2 0004 00"), 0x6A83);
	CHECK_SW(tx("00B2 0002 00"), 0x9000);
	CHECK(same_bin(first, first_len));
	done();
}

/* 6.9.1.6: UPDATE RECORD in the modes CURRENT and ABSOLUTE (procedure 1),
 * NEXT and PREVIOUS (2), by SFI (3, with EF.CCP2, SFI '16') */
void t_c102230_update_record(void)
{
	struct saved s;

	make_files();
	/* procedure 1 */
	start();
	REQUIRE(sel(0x6F0B) == 0x9000);
	PIN_NEEDED(tx("00DC 0104 14 %s", rep(0xC1, 20)));
	verify_pin1();
	CHECK_SW(tx("00DC 0104 14 %s", rep(0xC2, 20)), 0x9000);
	CHECK_SW(tx("00B2 0104 14"), 0x9000);
	CHECK(rsp_all(0xC2, 20));
	REQUIRE(sel(0x6F0B) == 0x9000);
	CHECK_SW(tx("00DC 0002 14 %s", rep(0xFF, 20)), 0x9000);
	CHECK_SW(tx("00B2 0104 14"), 0x9000);
	CHECK(rsp_all(0xFF, 20));
	CHECK_SW(tx("00DC 0204 14 %s", rep(0xC3, 20)), 0x9000);
	CHECK_SW(tx("00B2 0204 14"), 0x9000);
	CHECK(rsp_all(0xC3, 20));
	CHECK_SW(tx("00DC 0004 14 %s", rep(0xC4, 20)), 0x9000);
	CHECK_SW(tx("00B2 0104 14"), 0x9000);
	CHECK(rsp_all(0xC4, 20));
	CHECK_SW(tx("00DC 0002 14 %s", rep(0xC5, 20)), 0x9000);
	CHECK_SW(tx("00B2 0204 14"), 0x9000);
	CHECK(rsp_all(0xC5, 20));
	CHECK_SW(tx("00DC 0404 14 %s", rep(0xC6, 20)), 0x9000);
	CHECK_SW(tx("00B2 0404 14"), 0x9000);
	CHECK(rsp_all(0xC6, 20));
	CHECK_SW(tx("00DC 0504 14 %s", rep(0xC7, 20)), 0x6A83);
	CHECK_SW(tx("00DC 0004 14 %s", rep(0xC8, 20)), 0x9000);
	CHECK_SW(tx("00B2 0204 14"), 0x9000);
	CHECK(rsp_all(0xC8, 20));
	REQUIRE(sel(0x6F0D) == 0x9000);
	verify_pin2();
	CHECK(tx("00DC 0004 03 %s", rep(0xC9, 3)) != 0x9000);
	CHECK(tx("00DC 0304 03 %s", rep(0xCA, 3)) != 0x9000);
	CHECK(tx("00DC 0002 03 %s", rep(0xCB, 3)) != 0x9000);
	CHECK_SW(tx("00DC 0003 03 %s", rep(0xCC, 3)), 0x9000);
	CHECK_SW(tx("00B2 0104 03"), 0x9000);
	CHECK(rsp_all(0xCC, 3));
	CHECK_SW(tx("00DC 0003 03 000001"), 0x9000);
	/* procedure 2 */
	start();
	REQUIRE(sel(0x6F0B) == 0x9000);
	verify_pin1();
	CHECK_SW(tx("00DC 0002 14 %s", rep(0xC2, 20)), 0x9000);
	CHECK_SW(tx("00B2 0104 14"), 0x9000);
	CHECK(rsp_all(0xC2, 20));
	CHECK_SW(tx("00DC 0004 14 %s", rep(0xC3, 20)), 0x9000);
	CHECK_SW(tx("00B2 0104 14"), 0x9000);
	CHECK(rsp_all(0xC3, 20));
	CHECK_SW(tx("00DC 0002 14 %s", rep(0xC4, 20)), 0x9000);
	CHECK_SW(tx("00B2 0204 14"), 0x9000);
	CHECK(rsp_all(0xC4, 20));
	CHECK_SW(tx("00DC 0004 14 %s", rep(0xC5, 20)), 0x9000);
	CHECK_SW(tx("00B2 0204 14"), 0x9000);
	CHECK(rsp_all(0xC5, 20));
	REQUIRE(sel(0x6F0B) == 0x9000);
	CHECK_SW(tx("00DC 0003 14 %s", rep(0xC6, 20)), 0x9000);
	CHECK_SW(tx("00B2 0404 14"), 0x9000);
	CHECK(rsp_all(0xC6, 20));
	CHECK_SW(tx("00DC 0002 14 %s", rep(0xC7, 20)), 0x6A83);
	CHECK_SW(tx("00DC 0004 14 %s", rep(0xC8, 20)), 0x9000);
	CHECK_SW(tx("00B2 0404 14"), 0x9000);
	CHECK(rsp_all(0xC8, 20));
	CHECK_SW(tx("00DC 0003 14 %s", rep(0xC9, 20)), 0x9000);
	CHECK_SW(tx("00B2 0304 14"), 0x9000);
	CHECK(rsp_all(0xC9, 20));
	REQUIRE(sel(0x6F0B) == 0x9000);
	CHECK_SW(tx("00DC 0002 14 %s", rep(0xCA, 20)), 0x9000);
	CHECK_SW(tx("00DC 0003 14 %s", rep(0xCB, 20)), 0x6A83);
	CHECK_SW(tx("00DC 0004 14 %s", rep(0xCC, 20)), 0x9000);
	CHECK_SW(tx("00B2 0104 14"), 0x9000);
	CHECK(rsp_all(0xCC, 20));
	/* procedure 3 */
	start();
	if (!save(&s, 0x6F4F) || s.transparent || fcp_u(0x88) != 0x16 << 3) {
		note("no EF.CCP2 with SFI '16': procedure 3 not applicable");
		done();
		return;
	}
	start();
	verify_pin1();
	CHECK_SW(tx("00DC 01%02X %02X %s", 0x16 << 3 | 4, s.len, rep(0xC0, s.len)), 0x9000);
	CHECK(tx("00B2 0004 %02X", s.len) != 0x9000);
	CHECK_SW(tx("00B2 0002 %02X", s.len), 0x9000);
	CHECK(rsp_all(0xC0, s.len));
	restore(&s);
	done();
}

/* SEARCH RECORD on the current EF or by SFI: P1, P2 and the data */
static uint16_t search(unsigned int p1, unsigned int p2, const char *data, unsigned int le)
{
	return tx("00A2 %02X%02X %02X %s %02X", p1, p2, (unsigned int)strlen(data) / 2, data, le);
}

/* enhanced search: the search indication (mode, then offset or value) */
static uint16_t esearch(unsigned int p1, unsigned int ind, unsigned int b2, const char *pat, unsigned int le)
{
	char data[64];

	snprintf(data, sizeof(data), "%02X%02X%s", ind, b2, pat);
	return search(p1, 0x06, data, le);
}

static void not_found(uint16_t sw)
{
	CHECK(sw == 0x9000 || sw == 0x6282);
	CHECK(rsp_len == 0);
}

/* 6.9.1.7: simple search (procedure 1), enhanced search (2), by SFI (3,
 * EF.CCP2 with SFI '16') */
void t_c102230_search_record(void)
{
	static const char *const ccp2[2] = { "21F2FF5445535400", "FFFFFFFFFFFFFF00" };
	struct saved s;

	make_files();
	/* procedure 1, EFLF_1 */
	start();
	REQUIRE(sel(0x6F0B) == 0x9000);
	PIN_NEEDED(search(0x01, 0x04, "A0A1A2B0", 0));
	verify_pin1();
	CHECK_SW(search(0x01, 0x04, "A0A1A2B0", 0), 0x9000);
	CHECK(same_le("01020304"));
	CHECK_SW(search(0x02, 0x05, "A0A1A2B0", 2), 0x9000);
	CHECK(same_le("0201"));
	CHECK_SW(tx("00B2 0004 14"), 0x9000);
	CHECK(same(lf1[1]));
	not_found(search(0x01, 0x04, "A0A2A3A4", 0));
	CHECK_SW(tx("00B2 0004 14"), 0x9000);
	CHECK(same(lf1[1]));
	REQUIRE(sel(0x6F0B) == 0x9000);
	CHECK(search(0x00, 0x04, "A0A1A2B0", 0) != 0x9000);
	CHECK_SW(tx("00B2 0002 14"), 0x9000);
	CHECK_SW(search(0x00, 0x04, "A0A1A2B0", 4), 0x9000);
	CHECK(same_le("01020304"));
	REQUIRE(sel(0x6F0B) == 0x9000);
	CHECK(search(0x00, 0x05, "A0A1A2B0", 0) != 0x9000);
	CHECK_SW(tx("00B2 0003 14"), 0x9000);
	CHECK_SW(search(0x00, 0x05, "A0A1A2B0", 4), 0x9000);
	CHECK(same_le("04030201"));
	/* procedure 2 */
	start();
	REQUIRE(sel(0x6F0B) == 0x9000);
	verify_pin1();
	/* 6.9.1.7.4 step 6 gives '02 03', but record 1 of EFLF_1 (4.5.2.2.3) has 'A0 A1 A2'
	 * at offset 6, after offset 3: by TS 102 221 11.1.7 it matches too */
	CHECK_SW(esearch(0x01, 0x04, 0x03, "A0A1A2", 2), 0x9000);
	CHECK(same_le("0102"));
	CHECK_SW(esearch(0x02, 0x05, 0x03, "A0A1A2B0", 1), 0x9000);
	CHECK(same_le("02"));
	CHECK_SW(esearch(0x00, 0x06, 0x07, "A1A2", 1), 0x9000);
	CHECK(same_le("03"));
	CHECK(esearch(0x01, 0x06, 0x07, "A1A2", 0) != 0x9000);
	CHECK(esearch(0x04, 0x07, 0x07, "A1A2", 0) != 0x9000);
	CHECK_SW(esearch(0x00, 0x07, 0x07, "B1B2", 1), 0x9000);
	CHECK(same_le("02"));
	CHECK_SW(esearch(0x03, 0x0C, 0xB0, "B1B2A0", 1), 0x9000);
	CHECK(same_le("03"));
	CHECK_SW(esearch(0x02, 0x0D, 0xB0, "B1B2A0", 2), 0x9000);
	CHECK(same_le("0201"));
	CHECK_SW(esearch(0x00, 0x0E, 0xA2, "B0B1", 2), 0x9000);
	CHECK(same_le("0304"));
	CHECK_SW(esearch(0x00, 0x0F, 0xA2, "B0B1", 2), 0x9000);
	CHECK(same_le("0201"));
	not_found(esearch(0x00, 0x0E, 0xFF, "FFB0", 0));
	REQUIRE(sel(0x6F0B) == 0x9000);
	CHECK(esearch(0x00, 0x04, 0x00, "A0A1A2", 0) != 0x9000);
	CHECK_SW(esearch(0x00, 0x06, 0x00, "A0A1A2", 4), 0x9000);
	CHECK(same_le("01020304"));
	CHECK_SW(esearch(0x00, 0x06, 0x00, "A0A1A2", 3), 0x9000);
	CHECK(same_le("020304"));
	REQUIRE(sel(0x6F0B) == 0x9000);
	CHECK(esearch(0x00, 0x05, 0x00, "A0A1A2", 0) != 0x9000);
	CHECK_SW(esearch(0x00, 0x07, 0x00, "A0A1A2", 4), 0x9000);
	CHECK(same_le("04030201"));
	CHECK_SW(esearch(0x00, 0x07, 0x00, "A0A1A2", 3), 0x9000);
	CHECK(same_le("030201"));
	CHECK(esearch(0x01, 0x06, 0x00, "A0A1A2", 0) != 0x9000);
	CHECK(esearch(0x01, 0x07, 0x00, "A0A1A2", 0) != 0x9000);
	not_found(esearch(0x01, 0x04, 0x03, "A0A2A3A4", 0));
	CHECK_SW(tx("00B2 0004 14"), 0x9000);
	CHECK(same(lf1[2]));
	/* procedure 3 */
	start();
	if (!save(&s, 0x6F4F) || s.transparent || s.n < 2 || s.len != 8 || fcp_u(0x88) != 0x16 << 3) {
		note("no EF.CCP2 with SFI '16' and records of 8 bytes: procedure 3 not applicable");
		done();
		return;
	}
	write_records(ccp2, 2);
	start();
	verify_pin1();
	CHECK_SW(search(0x01, 0x16 << 3 | 0x04, "21F2FF", 1), 0x9000);
	CHECK(same_le("01"));
	not_found(search(0x01, 0x16 << 3 | 0x04, "22F2FF", 0));
	CHECK_SW(tx("00B2 0002 08"), 0x9000);
	CHECK(same(ccp2[0]));
	restore(&s);
	done();
}

/* 6.9.1.8: INCREASE with and without the PIN, the new value and the
 * amount, over the maximum; on a cyclic EF with records of another length
 * (EFSUBCYC) */
void t_c102230_increase(void)
{
	static const char *const ones[4] = { "000001", "000001", "000001", "000001" };

	make_files();
	write_cyclic(ones, 4);
	start();
	REQUIRE(sel(0x6F0D) == 0x9000);
	PIN_NEEDED(tx("8032 0000 03 000002 00"));
	verify_pin1();
	CHECK_SW(tx("8032 0000 03 000003 00"), 0x9000);
	CHECK(same("000004000003"));
	CHECK_SW(tx("8032 0000 03 010200 00"), 0x9000);
	CHECK(same("010204010200"));
	CHECK_SW(tx("00B2 0104 03"), 0x9000);
	CHECK(same("010204"));
	CHECK_SW(tx("8032 0000 03 FF0000 00"), 0x9850);
	CHECK_SW(tx("8032 0000 03 00FFFD 00"), 0x9000);
	CHECK(same("02020100FFFD"));
	REQUIRE(tx("00A4 0904 04 5FFA 4FFC 00") == 0x9000);
	CHECK(tx("8032 0000 03 010200 00") != 0x9000);
	done();
}

/* SELECT EFLF_1: the SW and the LCSI */
static void check_lcsi(uint16_t want_sw, int activated)
{
	CHECK_SW(sel(0x6F0B), want_sw);
	CHECK(fcp_activated() == activated);
}

/* 6.9.1.14: DEACTIVATE FILE by file ID without and with ADM, by path from
 * the MF, by path from the current DF, of the current EF */
void t_c102230_deactivate(void)
{
	make_files();
	start();
	CHECK_SW(tx("0004 0000 02 6F0B"), 0x6982);
	verify_pin1();
	CHECK_SW(tx("00B2 0104 14"), 0x6986);
	start();
	verify_adm();
	check_lcsi(0x9000, 1);
	select_usim();
	CHECK_SW(tx("0004 0000 02 6F0B"), 0x9000);
	verify_pin1();
	CHECK(tx("00DC 0104 14 %s", rep(0x11, 20)) != 0x9000);
	check_lcsi(0x6283, 0);
	CHECK(tx("00DC 0104 14 %s", rep(0x11, 20)) != 0x9000);
	CHECK_SW(tx("0044 0000 02 6F0B"), 0x9000);
	start();
	verify_adm();
	CHECK_SW(tx("0004 0800 04 7FFF 6F0B"), 0x9000);
	check_lcsi(0x6283, 0);
	CHECK_SW(tx("0044 0000 02 6F0B"), 0x9000);
	start();
	verify_adm();
	CHECK_SW(tx("0004 0900 02 6F0B"), 0x9000);
	check_lcsi(0x6283, 0);
	CHECK_SW(tx("0044 0000 02 6F0B"), 0x9000);
	start();
	verify_adm();
	REQUIRE(sel(0x6F0B) == 0x9000);
	CHECK_SW(tx("0004 0000"), 0x9000);
	check_lcsi(0x6283, 0);
	CHECK_SW(tx("0044 0000 02 6F0B"), 0x9000);
	done();
}

/* 6.9.1.15: ACTIVATE FILE by file ID without and with ADM, by path from
 * the MF, by path from the current DF, of the current EF */
void t_c102230_activate(void)
{
	make_files();
	start();
	verify_adm();
	REQUIRE(sel(0x6F0B) == 0x9000);
	CHECK_SW(tx("0004 0000"), 0x9000);
	start();
	CHECK_SW(tx("0044 0000 02 6F0B"), 0x6982);
	verify_pin1();
	CHECK_SW(tx("00B2 0104 14"), 0x6986);
	start();
	verify_adm();
	check_lcsi(0x6283, 0);
	select_usim();
	CHECK_SW(tx("0044 0000 02 6F0B"), 0x9000);
	verify_pin1();
	CHECK_SW(tx("00B2 0104 14"), 0x9000);
	check_lcsi(0x9000, 1);
	CHECK_SW(tx("0004 0000"), 0x9000);
	start();
	verify_adm();
	CHECK_SW(tx("0044 0800 04 7FFF 6F0B"), 0x9000);
	check_lcsi(0x9000, 1);
	CHECK_SW(tx("0004 0000"), 0x9000);
	start();
	verify_adm();
	CHECK_SW(tx("0044 0900 02 6F0B"), 0x9000);
	check_lcsi(0x9000, 1);
	CHECK_SW(tx("0004 0000"), 0x9000);
	start();
	verify_adm();
	REQUIRE(sel(0x6F0B) == 0x6283);
	CHECK_SW(tx("0044 0000"), 0x9000);
	check_lcsi(0x9000, 1);
	done();
}

/* 6.9.1.18: 100 GET CHALLENGE of 8 bytes, none the same */
void t_c102230_challenge(void)
{
	static uint8_t seen[100][8];
	size_t lens[100];
	uint16_t sw;

	start();
	sw = tx("0084 0000 08");
	if (sw == 0x6D00 || sw == 0x6E00)
		skip("no GET CHALLENGE: the tests do not apply");
	for (int i = 0; i < 100; i++) {
		if (i)
			sw = tx("0084 0000 08");
		CHECK_SW(sw, 0x9000);
		REQUIRE(rsp_len <= 8);
		lens[i] = rsp_len;
		memcpy(seen[i], rsp, rsp_len);
		for (int j = 0; j < i; j++)
			CHECK(lens[j] != lens[i] || memcmp(seen[j], seen[i], lens[i]));
	}
}

/* ------------------------------------------- 6.9.2 BER-TLV structure EFs */

#define BER 0x6F0F
#define BER_INFO 0x6F10

/* a SET DATA block: P2 '80' first, '00' next, '40' retransmit */
static uint16_t set_block(unsigned int p2, const uint8_t *d, size_t n)
{
	uint8_t cmd[5 + 255] = { 0x80, 0xDB, 0x00, (uint8_t)p2, (uint8_t)n };

	memcpy(cmd + 5, d, n);
	return tx_bin(cmd, 5 + n);
}

/* SET DATA of a whole object in blocks; the SW of the last block */
static uint16_t set_object(const uint8_t *obj, size_t n)
{
	size_t pos = 0, k;
	uint16_t sw;

	do {
		k = n - pos > 255 ? 255 : n - pos;
		sw = set_block(pos ? 0x00 : 0x80, obj + pos, k);
		pos += k;
	} while (pos < n && sw == 0x63F1);
	return sw;
}

/* RETRIEVE DATA of a whole object (tag hex); the object in obj, the SW of
 * the first error or '9000' */
static uint16_t get_object(const char *tag, uint8_t *obj, size_t size, size_t *len)
{
	uint16_t sw = tx("80CB 0080 %02X %s 00", (unsigned int)strlen(tag) / 2, tag);

	*len = 0;
	while (sw == 0x9000 || sw == 0x62F1) {
		if (*len + rsp_len <= size) {
			memcpy(obj + *len, rsp, rsp_len);
			*len += rsp_len;
		}
		if (sw == 0x9000)
			break;
		sw = tx("80CB 0000 00");
	}
	return sw;
}

static void check_object(const char *tag, const uint8_t *want, size_t wn)
{
	uint8_t got[1500];
	size_t gn;
	bool ok;

	CHECK_SW(get_object(tag, got, sizeof(got), &gn), 0x9000);
	ok = gn == wn && !memcmp(got, want, wn);
	CHECK(ok);
	if (!ok)
		note("object %s", tag);
}

/* the object A2 with 1440 bytes of 4.5.2.2.11 */
static size_t a2_1440(uint8_t *obj)
{
	static const uint8_t part[16] = { 0x80, 0x0E, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 };

	obj[0] = 0xA2;
	obj[1] = 0x82;
	obj[2] = 0x05;
	obj[3] = 0xA0;
	for (int i = 0; i < 90; i++)
		memcpy(obj + 4 + 16 * i, part, 16);
	return 4 + 1440;
}

/* 'tag 82 02 0E 01 02 .. FA FB 01 02 .. FE FF 01 02 .. 13 14' */
static size_t obj_526(uint8_t *obj, uint8_t tag)
{
	size_t n = 0;

	obj[n++] = tag;
	obj[n++] = 0x82;
	obj[n++] = 0x02;
	obj[n++] = 0x0E;
	for (int i = 1; i <= 0xFB; i++)
		obj[n++] = (uint8_t)i;
	for (int i = 1; i <= 0xFF; i++)
		obj[n++] = (uint8_t)i;
	for (int i = 1; i <= 0x14; i++)
		obj[n++] = (uint8_t)i;
	return n;
}

/* delete the data objects of the current BER-TLV EF */
static void ber_clear(void)
{
	uint8_t list[256];
	size_t n, pos = 0;

	REQUIRE(tx("80CB 0080 01 5C 00") == 0x9000 && rsp_len >= 2 && rsp[0] == 0x5C && rsp[1] < 0x80);
	n = rsp[1];
	memcpy(list, rsp + 2, n);
	while (pos < n) {
		size_t tl = 1;

		if ((list[pos] & 0x1F) == 0x1F)
			while (pos + tl < n && (list[pos + tl++] & 0x80))
				;
		REQUIRE(set_block(0x80, list + pos, tl) == 0x9000);
		pos += tl;
	}
}

static bool ber_made_here;
static void ber_done(void);

/* The data objects of a BER-TLV EF the card had, put back by ber_done() */
static struct {
	uint16_t fid;
	size_t len;
	uint8_t objs[2100];
} ber_kept[2];
static unsigned int ber_files_kept;

static bool ber_save(unsigned int k, uint16_t fid)
{
	uint8_t list[128];
	size_t n, pos = 0, len;
	char tag[8];

	ber_kept[k].fid = fid;
	ber_kept[k].len = 0;
	if (sel(fid) != 0x9000 || tx("80CB 0080 01 5C 00") != 0x9000 || rsp_len < 2 || rsp[0] != 0x5C ||
	    rsp[1] >= 0x80 || rsp[1] > rsp_len - 2)
		return false;
	n = rsp[1];
	memcpy(list, rsp + 2, n);
	while (pos < n) {
		size_t tl = 1;

		if ((list[pos] & 0x1F) == 0x1F)
			while (pos + tl < n && (list[pos + tl++] & 0x80))
				;
		if (tl > 3)
			return false;
		for (size_t i = 0; i < tl; i++)
			sprintf(tag + 2 * i, "%02X", list[pos + i]);
		if (get_object(tag, ber_kept[k].objs + ber_kept[k].len, sizeof(ber_kept[k].objs) - ber_kept[k].len,
			       &len) != 0x9000 ||
		    !len)
			return false;
		ber_kept[k].len += len;
		pos += tl;
	}
	return true;
}

/* the length of the BER-TLV object at d (n bytes), 0 if it is not one */
static size_t ber_len(const uint8_t *d, size_t n)
{
	size_t p = 1, l;

	if (n && (d[0] & 0x1F) == 0x1F)
		while (p < n && (d[p++] & 0x80))
			;
	if (p >= n)
		return 0;
	if (d[p] < 0x80) {
		l = d[p++];
	} else if (d[p] == 0x81 && p + 1 < n) {
		l = d[p + 1];
		p += 2;
	} else if (d[p] == 0x82 && p + 2 < n) {
		l = (size_t)d[p + 1] << 8 | d[p + 2];
		p += 3;
	} else {
		return 0;
	}
	return l <= n - p ? p + l : 0;
}

static void ber_restore(unsigned int k)
{
	size_t pos = 0, l;

	start();
	verify_pin1();
	if (!CHECK_SW(sel(ber_kept[k].fid), 0x9000))
		return;
	ber_clear();
	while (pos < ber_kept[k].len && (l = ber_len(ber_kept[k].objs + pos, ber_kept[k].len - pos)) > 0) {
		CHECK_SW(set_object(ber_kept[k].objs + pos, l), 0x9000);
		pos += l;
	}
}

/* EFBER-TLV_1 with '81 02 01 02', A2 of 1440 bytes, '83 00', and an empty
 * EFBER-TLV_2; PIN1 verified, EFBER-TLV_1 selected */
static void ber_files(void)
{
	uint8_t obj[1500];

	unsigned int present;

	start();
	present = (sel(BER) != 0x6A82) + (sel(BER_INFO) != 0x6A82);
	if (present == 1)
		skip("the card has only one of the BER-TLV test files");
	ber_made_here = !present;
	ber_files_kept = 0;
	at_end(ber_done);
	if (!ber_made_here) {
		verify_pin1();
		if (!ber_save(0, BER) || !ber_save(1, BER_INFO))
			skip("BER-TLV test files that cannot be read back whole to be put back");
		ber_files_kept = 2;
	} else {
		verify_adm();
		select_usim();
		if (create("8202 3921 8302 6F0F 8A01 05 AB16 " SA_RW " 8002 0800 8800") != 0x9000)
			skip("no BER-TLV EF in ADF.USIM");
		created(create("8202 3921 8302 6F10 8A01 05 AB16 " SA_RW " 8002 0100 8800"));
	}
	select_usim();
	verify_pin1();
	REQUIRE(sel(BER_INFO) == 0x9000);
	ber_clear();
	REQUIRE(sel(BER) == 0x9000);
	ber_clear();
	REQUIRE(tx("80DB 0080 04 81020102") == 0x9000);
	REQUIRE(set_object(obj, a2_1440(obj)) == 0x9000);
	REQUIRE(tx("80DB 0080 02 8300") == 0x9000);
}

/* After a reset: delete the BER-TLV test files when the test made them,
 * else put back their objects of before; once */
static void ber_done(void)
{
	unsigned int n = ber_files_kept;

	at_end(NULL);
	ber_files_kept = 0;
	start();
	for (unsigned int i = 0; i < n; i++)
		ber_restore(i);
	if (!ber_made_here)
		return;
	ber_made_here = false;
	verify_adm();
	tx("00E4 0000 02 %04X", BER);
	tx("00E4 0000 02 %04X", BER_INFO);
}

/* the commands of the tables of 6.9.2.1.1 (RETRIEVE DATA) and 6.9.2.2.1
 * (SET DATA) between the blocks of a transfer */
static void interleaved(int i, bool set)
{
	switch (i) {
	case 0:
		CHECK_SW(tx("80F2 0000 00"), 0x9000);
		break;
	case 1: {
		uint8_t cmd[13] = { 0x00, 0x20, 0x00, 0x01, 0x08 };

		memcpy(cmd + 5, conf.pin1, 8);
		CHECK_SW(tx_bin(cmd, sizeof(cmd)), 0x9000);
		break;
	}
	case 2:
		CHECK(tx("00A4 0004 02 2F34 00") != 0x9000);
		break;
	case 3:
		CHECK(tx("00B0 0000 01") != 0x9000);
		break;
	case 4:
		CHECK(tx("80CB 0080 01 86 00") != 0x9000);
		break;
	default:
		if (set)
			CHECK(tx("80DB 0080 04 85010102") != 0x9000);
		else
			CHECK(tx("80DB 0000 03 850101") != 0x9000);
		break;
	}
}

/* the rest of a RETRIEVE DATA transfer after the first block */
static uint16_t rest(uint8_t *got, size_t size, size_t *gn, uint16_t sw)
{
	while (sw == 0x62F1) {
		sw = tx("80CB 0000 00");
		if ((sw == 0x62F1 || sw == 0x9000) && *gn + rsp_len <= size) {
			memcpy(got + *gn, rsp, rsp_len);
			*gn += rsp_len;
		}
	}
	return sw;
}

/* 6.9.2.1: RETRIEVE DATA basic (procedure 1), with other commands between
 * the blocks and aborted (2), retransmitted (3) */
void t_c102230_retrieve_data(void)
{
	uint8_t want[1500], got[1500], last[256], prev[256];
	size_t wn = a2_1440(want), gn = 0, ln, pn;
	uint16_t sw;
	bool ok;

	ber_files();
	/* procedure 1 */
	start();
	REQUIRE(sel(BER) == 0x9000);
	PIN_NEEDED(tx("80CB 0080 01 81 00"));
	verify_pin1();
	CHECK_SW(tx("80CB 0080 01 81 00"), 0x9000);
	CHECK(same("81020102"));
	CHECK_SW(tx("80CB 0000 00"), 0x6A86);
	REQUIRE(sel(BER) == 0x9000);
	CHECK(tx("80CB 0000 00") != 0x9000);
	CHECK_SW(get_object("A2", got, sizeof(got), &gn), 0x9000);
	CHECK(gn == wn && !memcmp(got, want, wn));
	CHECK_SW(tx("80CB 0000 00"), 0x6A86);
	CHECK_SW(tx("80CB 0080 01 86 00"), 0x6A88);
	CHECK_SW(tx("80CB 0080 01 83 00"), 0x9000);
	CHECK(same("8300"));
	if (strcmp(card_protocol(the_card), "T=1")) {
		note("T=0: no Le with the data, steps 23 to 26 not applicable");
	} else {
		sw = tx("80CB 0080 01 A2 32");
		CHECK_SW(sw, 0x62F1);
		CHECK(rsp_len <= 50);
		gn = rsp_len;
		memcpy(got, rsp, rsp_len);
		while (sw == 0x62F1 && gn < wn) {
			size_t left = wn - gn;

			sw = tx("80CB 0000 %02X", (unsigned int)(left < 50 ? left : 50));
			CHECK(rsp_len <= 50);
			memcpy(got + gn, rsp, rsp_len);
			gn += rsp_len;
		}
		CHECK_SW(sw, 0x9000);
		CHECK(gn == wn && !memcmp(got, want, wn));
	}
	/* procedure 2, for each command of the table */
	for (int i = 0; i < 6; i++) {
		start();
		REQUIRE(sel(BER) == 0x9000);
		verify_pin1();
		CHECK_SW(tx("80CB 0080 01 A2 00"), 0x62F1);
		gn = rsp_len;
		memcpy(got, rsp, rsp_len);
		interleaved(i, false);
		CHECK_SW(tx("80CB 0000 00"), 0x62F1);
		memcpy(got + gn, rsp, rsp_len);
		gn += rsp_len;
		interleaved(i, false);
		sw = tx("80CB 0000 00");
		CHECK_SW(sw, 0x62F1);
		memcpy(got + gn, rsp, rsp_len);
		gn += rsp_len;
		CHECK_SW(rest(got, sizeof(got), &gn, sw), 0x9000);
		ok = gn == wn && !memcmp(got, want, wn);
		CHECK(ok);
		if (!ok)
			note("with command %d of the table", i);
	}
	CHECK_SW(tx("80CB 0080 01 A2 00"), 0x62F1);
	REQUIRE(sel(BER_INFO) == 0x9000);
	CHECK(tx("80CB 0000 00") != 0x9000);
	REQUIRE(sel(BER) == 0x9000);
	CHECK_SW(tx("80CB 0080 01 A2 00"), 0x62F1);
	CHECK(rsp_len >= 4 && !memcmp(rsp, want, 4));
	CHECK_SW(tx("80CB 0080 01 A2 00"), 0x62F1);
	CHECK(rsp_len >= 4 && !memcmp(rsp, want, 4));
	CHECK_SW(tx("80CB 0080 01 81 00"), 0x9000);
	CHECK(same("81020102"));
	CHECK_SW(tx("80CB 0080 01 A2 00"), 0x62F1);
	CHECK(rsp_len >= 4 && !memcmp(rsp, want, 4));
	CHECK_SW(tx("80DB 0080 04 81020304"), 0x9000);
	CHECK(tx("80CB 0000 00") != 0x9000);
	CHECK_SW(tx("80CB 0080 01 A2 00"), 0x62F1);
	CHECK_SW(tx("80DB 0080 05 A203010100"), 0x9000);
	CHECK(tx("80CB 0000 00") != 0x9000);
	/* procedure 3: "retransmit previous block" sends the block of the
	 * command before again */
	ber_done();
	ber_files();
	start();
	REQUIRE(sel(BER) == 0x9000);
	verify_pin1();
	CHECK_SW(tx("80CB 0080 01 81 00"), 0x9000);
	CHECK(same("81020102"));
	CHECK_SW(tx("80CB 0080 01 A2 00"), 0x62F1);
	CHECK_SW(tx("80CB 0000 00"), 0x62F1);
	pn = rsp_len;
	memcpy(prev, rsp, rsp_len);
	CHECK_SW(tx("80CB 0040 00"), 0x62F1);
	CHECK(same_bin(prev, pn));
	do {
		sw = tx("80CB 0000 00");
	} while (sw == 0x62F1);
	CHECK_SW(sw, 0x9000);
	ln = rsp_len;
	memcpy(last, rsp, rsp_len);
	CHECK_SW(tx("80CB 0040 00"), 0x9000);
	CHECK(same_bin(last, ln));
	ber_done();
}

/* 6.9.2.2: SET DATA basic (procedure 1), with other commands between the
 * blocks and aborted (2), retransmitted (3), the data split anywhere (4) */
void t_c102230_set_data(void)
{
	uint8_t big[600], b88[600];
	size_t bn = obj_526(big, 0xA2);
	uint16_t sw;

	obj_526(b88, 0x88);
	ber_files();
	/* procedure 1 */
	start();
	REQUIRE(sel(BER) == 0x9000);
	PIN_NEEDED(tx("80DB 0080 04 81020304"));
	verify_pin1();
	CHECK_SW(tx("80DB 0080 04 81020304"), 0x9000);
	CHECK_SW(tx("80DB 0000 04 81020506"), 0x6A86);
	check_object("81", (const uint8_t *)"\x81\x02\x03\x04", 4);
	CHECK_SW(tx("80DB 0080 04 87020506"), 0x9000);
	check_object("87", (const uint8_t *)"\x87\x02\x05\x06", 4);
	CHECK_SW(set_block(0x80, big, 255), 0x63F1);
	CHECK_SW(set_block(0x00, big + 255, 255), 0x63F1);
	CHECK_SW(set_block(0x00, big + 510, bn - 510), 0x9000);
	CHECK_SW(tx("80DB 0000 14 1112131415161718191A1B1C1D1E1F2021222324"), 0x6A86);
	check_object("A2", big, bn);
	CHECK_SW(set_block(0x80, b88, 255), 0x63F1);
	CHECK_SW(set_block(0x00, b88 + 255, 255), 0x63F1);
	CHECK_SW(set_block(0x00, b88 + 510, bn - 510), 0x9000);
	CHECK_SW(set_block(0x00, b88 + 510, bn - 510), 0x6A86);
	check_object("88", b88, bn);
	CHECK_SW(tx("80DB 0080 02 8100"), 0x9000);
	check_object("81", (const uint8_t *)"\x81\x00", 2);
	CHECK_SW(tx("80DB 0080 01 87"), 0x9000);
	CHECK_SW(tx("80CB 0080 01 87 00"), 0x6A88);
	CHECK_SW(tx("80DB 0080 01 87"), 0x9000);
	CHECK_SW(tx("80CB 0080 01 87 00"), 0x6A88);
	/* procedure 2, for each command of the table */
	for (int i = 0; i < 6; i++) {
		start();
		REQUIRE(sel(BER) == 0x9000);
		verify_pin1();
		CHECK_SW(set_block(0x80, big, 255), 0x63F1);
		interleaved(i, true);
		CHECK_SW(set_block(0x00, big + 255, 255), 0x63F1);
		interleaved(i, true);
		if (!CHECK_SW(set_block(0x00, big + 510, bn - 510), 0x9000))
			note("with command %d of the table", i);
		check_object("A2", big, bn);
	}
	CHECK_SW(tx("80DB 0080 04 A2020304"), 0x9000);
	CHECK_SW(set_block(0x80, big, 255), 0x63F1);
	CHECK_SW(sel(BER_INFO), 0x9000);
	CHECK(set_block(0x00, big + 255, 255) != 0x9000);
	CHECK_SW(sel(BER), 0x9000);
	CHECK_SW(tx("80CB 0080 01 A2 00"), 0x6A88);
	CHECK_SW(tx("80DB 0080 04 A2020304"), 0x9000);
	CHECK_SW(set_block(0x80, big, 255), 0x63F1);
	CHECK_SW(sel(BER), 0x9000);
	CHECK(set_block(0x00, big + 255, 255) != 0x9000);
	CHECK_SW(sel(BER), 0x9000);
	CHECK_SW(tx("80CB 0080 01 A2 00"), 0x6A88);
	CHECK_SW(tx("80DB 0080 04 A2020304"), 0x9000);
	CHECK_SW(set_block(0x80, big, 255), 0x63F1);
	CHECK_SW(tx("80CB 0080 01 A2 00"), 0x6A88);
	CHECK_SW(tx("80DB 0080 04 A2020304"), 0x9000);
	CHECK_SW(set_block(0x80, big, 255), 0x63F1);
	sw = tx("80CB 0080 01 81 00");
	CHECK(sw == 0x9000 || sw == 0x62F1);
	CHECK_SW(tx("80CB 0080 01 A2 00"), 0x6A88);
	CHECK_SW(tx("80DB 0080 04 A2020304"), 0x9000);
	CHECK_SW(set_block(0x80, big, 255), 0x63F1);
	CHECK_SW(tx("80DB 0080 04 A2020304"), 0x9000);
	check_object("A2", (const uint8_t *)"\xA2\x02\x03\x04", 4);
	CHECK_SW(tx("80DB 0080 04 A2020304"), 0x9000);
	CHECK_SW(set_block(0x80, big, 255), 0x63F1);
	CHECK_SW(tx("80DB 0080 04 81020304"), 0x9000);
	CHECK_SW(tx("80CB 0080 01 A2 00"), 0x6A88);
	/* procedure 3 */
	start();
	REQUIRE(sel(BER) == 0x9000);
	verify_pin1();
	CHECK_SW(set_block(0x80, big, 255), 0x63F1);
	CHECK_SW(set_block(0x00, big + 255, 255), 0x63F1);
	CHECK_SW(set_block(0x40, big + 255, 255), 0x63F1);
	CHECK_SW(set_block(0x00, big + 510, bn - 510), 0x9000);
	CHECK_SW(set_block(0x40, big + 510, bn - 510), 0x9000);
	check_object("A2", big, bn);
	/* procedure 4 */
	start();
	REQUIRE(sel(BER) == 0x9000);
	verify_pin1();
	CHECK_SW(tx("80DB 0080 02 A202"), 0x63F1);
	CHECK_SW(tx("80DB 0000 01 03"), 0x63F1);
	CHECK_SW(tx("80DB 0000 01 04"), 0x9000);
	check_object("A2", (const uint8_t *)"\xA2\x02\x03\x04", 4);
	CHECK_SW(tx("80DB 0080 02 9F1F"), 0x9000);
	CHECK_SW(tx("80DB 0080 08 A202050601020304"), 0x6700);
	check_object("A2", (const uint8_t *)"\xA2\x02\x03\x04", 4);
	CHECK_SW(tx("80DB 0080 02 A202"), 0x63F1);
	CHECK_SW(tx("80DB 0000 04 05060708"), 0x6700);
	CHECK_SW(tx("80CB 0080 01 A2 00"), 0x6A88);
	ber_done();
}

/* the list of tags '5C' in rsp: each of want once, in any order */
static bool tag_list(const char *want_hex)
{
	uint8_t want[8];
	size_t n = hex2bin(want, sizeof(want), want_hex);

	if (rsp_len != 2 + n || rsp[0] != 0x5C || rsp[1] != n)
		return false;
	for (size_t i = 0; i < n; i++)
		if (!memchr(rsp + 2, want[i], n))
			return false;
	return true;
}

/* 6.9.2.3 procedure 3 steps 8 to 13: the largest object '91' that fits in
 * avail bytes, then one that is one byte too large */
static void fill_memory(unsigned long avail)
{
	static uint8_t obj[8192];
	size_t vl = 0, k = 0;

	if (avail >= 2 && avail <= 2 + 127)
		vl = avail - 2;
	else if (avail >= 3 + 128 && avail <= 3 + 255)
		vl = avail - 3;
	else if (avail >= 4 + 256 && avail <= 4 + 0xFFFF)
		vl = avail - 4;
	if (vl && vl <= sizeof(obj) - 4) {
		obj[k++] = 0x91;
		if (vl > 255) {
			obj[k++] = 0x82;
			obj[k++] = (uint8_t)(vl >> 8);
		} else if (vl > 127) {
			obj[k++] = 0x81;
		}
		obj[k++] = (uint8_t)vl;
		memset(obj + k, 0x5A, vl);
		CHECK_SW(set_object(obj, k + vl), 0x9000);
		CHECK_SW(tx("80DB 0080 01 91"), 0x9000);
	} else {
		note("%lu bytes of memory: steps 8 to 10 left out", avail);
	}
	REQUIRE(sel(BER) == 0x9000);
	if (avail + 1 >= 4 + 256 && avail + 1 <= 4 + 0xFFFF)
		CHECK_SW(tx("80DB 0080 04 9182%04lX", avail + 1 - 4), 0x6A84);
	else
		note("%lu bytes of memory: steps 12 and 13 left out", avail);
}

/* 6.9.2.3: the list of tags '5C' (procedure 1), the tags allowed and not
 * allowed (2), the file size in the FCP and the memory left (3) */
void t_c102230_ber_tlv(void)
{
	static const char *const good[] = { "80", "8F", "9E", "9F1F", "9F8100", "9F4F", "9FC340", "9F7F",   "9FFF7F",
					    "A0", "AF", "BE", "BF1F", "BF4F",	"BF7F", "BF8100", "BFC340", "BFFF7F" };
	static const char *const bad[] = { "01",       "40",   "C0",	 "9F00", "9F8000", "9F01",    "9F1E",
					   "9F818000", "BF00", "BF8000", "BF01", "BF1E",   "BF818000" };
	uint8_t obj[255];
	size_t n;
	const uint8_t *a5, *v;
	long size;

	ber_files();
	/* procedure 1 */
	start();
	REQUIRE(sel(BER) == 0x9000);
	verify_pin1();
	CHECK_SW(tx("80CB 0080 01 5C 00"), 0x9000);
	CHECK(tag_list("81A283"));
	CHECK_SW(tx("80DB 0080 04 81020304"), 0x9000);
	CHECK_SW(tx("80DB 0080 01 A2"), 0x9000);
	CHECK_SW(tx("80DB 0080 04 85020102"), 0x9000);
	obj[0] = 0x89;
	obj[1] = 0x82;
	obj[2] = 0x01;
	obj[3] = 0x00;
	for (int i = 1; i <= 0xFB; i++)
		obj[3 + i] = (uint8_t)i;
	CHECK_SW(set_block(0x80, obj, 255), 0x63F1);
	REQUIRE(sel(BER) == 0x9000);
	CHECK_SW(tx("80CB 0080 01 5C 00"), 0x9000);
	CHECK(tag_list("818385"));
	CHECK(tx("80DB 0080 04 5C020102") != 0x9000);
	/* procedure 2 */
	ber_done();
	ber_files();
	for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++)
		if (!CHECK_SW(tx("80CB 0080 %02X %s 00", (unsigned int)strlen(good[i]) / 2, good[i]), 0x6A88))
			note("tag %s", good[i]);
	for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
		char hex[16];
		uint8_t want[8];
		size_t wn;

		snprintf(hex, sizeof(hex), "%s020104", good[i]);
		wn = hex2bin(want, sizeof(want), hex);
		if (!CHECK_SW(tx("80DB 0080 %02X %s", (unsigned int)wn, hex), 0x9000))
			note("tag %s", good[i]);
		check_object(good[i], want, wn);
	}
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
		if (!CHECK_SW(tx("80CB 0080 %02X %s 00", (unsigned int)strlen(bad[i]) / 2, bad[i]), 0x6A80))
			note("tag %s", bad[i]);
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
		if (!CHECK_SW(tx("80DB 0080 %02X %s020304", (unsigned int)strlen(bad[i]) / 2 + 3, bad[i]), 0x6A80))
			note("tag %s", bad[i]);
	/* procedure 3 */
	ber_done();
	ber_files();
	start();
	REQUIRE(sel(BER) == 0x9000);
	CHECK(fcp_u(0x80) == 1450);
	verify_pin1();
	CHECK_SW(tx("80DB 0080 06 810403040506"), 0x9000);
	CHECK_SW(tx("80DB 0080 01 A2"), 0x9000);
	CHECK_SW(tx("80DB 0080 04 85020102"), 0x9000);
	REQUIRE(sel(BER) == 0x9000);
	size = fcp_u(0x80);
	CHECK(size == 12);
	a5 = fcp_tag(0xA5, &n);
	v = a5 ? tlv_find(a5, n, 0x83, &n) : NULL;
	if (v) {
		unsigned long avail = 0;

		for (size_t i = 0; i < n && i < 4; i++)
			avail = avail << 8 | v[i];
		fill_memory(avail);
	} else {
		note("no amount of available memory in the FCP: steps 8 to 13 not applicable");
	}
	ber_done();
}
