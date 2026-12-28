/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * File system internals below the commands:
 *
 * - access rules (src/softsim/uicc/access.c): a table of rules evaluated on
 *   an operational MF, for READ and UPDATE, with the PINs of the profile;
 * - loading a rule from EF.ARR: malformed records are not stored, so that
 *   access is refused, valid ones are stored as they are;
 * - a path that does not start at the MF is refused, also without assert();
 * - CREATE FILE's cleanup when the new file cannot be selected: the child
 *   goes, the parent and the path stay.
 *
 * Runs in a <name>.run directory with a copy of files/.
 */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/access.h"
#include "src/softsim/uicc/apdu.h"
#include "src/softsim/uicc/fs.h"
#include "src/softsim/uicc/uicc_lchan.h"

extern uint32_t ss_log_mask;

/* ------------------------------------------------------------ rules */

#define R SS_ACCESS_INTENTION_EF_READ
#define U SS_ACCESS_INTENTION_EF_UPDATE_ERASE

static const struct {
	const char *rule;
	enum ss_access_intention what;
	bool granted;
	const char *why;
} rules[] = {
	{ "800103 9000", R, true, "AM read+update, always" },
	{ "800103 9000", U, true, "AM read+update, always (update)" },
	{ "800102 9000", R, false, "AM update only: read not covered" },
	{ "800101 9700", R, false, "never" },
	/* AM_DOs that cover the command are an OR (TS 102 221 E.3.1) */
	{ "800101 9700 800101 9000", R, true, "never or a later always" },
	{ "800101 9700 800101 9700", R, false, "never or never" },
	{ "800102 9000 800101 9000", R, true, "a later AM covers read" },
	/* bare SC_DOs after one AM_DO: all must hold */
	{ "800101 9000 9000", R, true, "always and always" },
	{ "800101 9000 9700", R, false, "always and never" },
	/* templates */
	{ "800101 A004 9700 9000", R, true, "OR: never or always" },
	{ "800101 A004 9700 9700", R, false, "OR: never or never" },
	{ "800101 A002 9000", R, false, "OR with one condition" },
	{ "800101 AF04 9000 9700", R, false, "AND: always and never" },
	{ "800101 AF04 9000 9000", R, true, "AND: always and always" },
	{ "800101 A702 9700", R, true, "NOT never" },
	{ "800101 A702 9000", R, false, "NOT always" },
	{ "800101 A700", R, false, "empty NOT" },
	{ "800101 A008 AF04 9700 9000 9000", R, true, "OR of (AND never, always) and always" },
	{ "800101 AF0C AF08 AF04 9000 9000 9000 9000", R, true, "AND nested 3 deep" },
	{ "800101 AF10 AF0C AF08 AF04 9000 9000 9000 9000 9000", R, true, "AND nested 4 deep" },
	{ "800101 AF14 AF10 AF0C AF08 AF04 9000 9000 9000 9000 9000 9000", R, false, "AND nested 5 deep" },
	/* PIN conditions: ADM ('0A') is enabled and not verified, PIN1 ('01')
	 * is disabled in the profile (then its condition holds) */
	{ "800101 A406 83010A 950108", R, false, "ADM not verified" },
	{ "800101 A406 830101 950108", R, true, "PIN1 disabled" },
	{ "800101 A00A A406 83010A 950108 9000", R, true, "OR: ADM or always" },
	/* refused: unsupported or malformed */
	{ "800101 9E0101", R, false, "SC byte" },
	{ "800101 B400", R, false, "secure messaging template" },
	{ "800101 C000", R, false, "not a security condition" },
	{ "800101 A403 830101", R, false, "CRT without usage qualifier" },
	{ "800101 A406 8302000A 9501", R, false, "CRT with a 2 byte key reference" },
	{ "800101", R, false, "AM without SC" },
	{ "80020101 9000", R, false, "AM of 2 bytes" },
	{ "", R, false, "empty rule" },
	{ "FFFFFFFF", R, false, "padding only" },
};

/* An operational MF with the rule as its only element of the path */
static bool check_rule(const char *rule_hex, enum ss_access_intention what)
{
	struct ss_buf *fci = ss_buf_from_hexstr("62038A0105");
	struct ss_buf *rule = ss_buf_from_hexstr(rule_hex);
	struct ss_pin_state pins;
	struct ss_lchan lchan;
	struct ss_apdu apdu;
	struct ss_file mf;
	bool granted;

	/* no PIN verified */
	memset(&pins, 0, sizeof(pins));
	memset(&lchan, 0, sizeof(lchan));
	lchan.pin_state = &pins;
	memset(&apdu, 0, sizeof(apdu));
	memset(&mf, 0, sizeof(mf));
	ss_list_init(&lchan.fs_path);
	mf.fid = 0x3f00;
	mf.fci = fci;
	mf.access = rule;
	ss_list_put(&lchan.fs_path, &mf.list);
	apdu.lchan = &lchan;
	granted = ss_access_check_command(&apdu, what);
	ss_buf_free(rule);
	ss_buf_free(fci);
	return granted;
}

static void test_rules(void)
{
	size_t i;
	char hex[200];

	printf("== access rules\n");
	for (i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
		const char *s;
		size_t n = 0;
		bool granted;

		/* without the spaces */
		for (s = rules[i].rule; *s && n < sizeof(hex) - 1; s++)
			if (*s != ' ')
				hex[n++] = *s;
		hex[n] = 0;
		granted = check_rule(hex, rules[i].what);
		printf("%-45s %s\n", rules[i].why, granted ? "granted" : "refused");
		assert(granted == rules[i].granted);
	}
}

/* A path whose first file is not the MF: refused, whatever its LCSI */
static void test_not_mf(void)
{
	struct ss_buf *fci = ss_buf_from_hexstr("62038A0101");
	struct ss_lchan lchan;
	struct ss_apdu apdu;
	struct ss_file df;
	bool granted;

	memset(&lchan, 0, sizeof(lchan));
	memset(&apdu, 0, sizeof(apdu));
	memset(&df, 0, sizeof(df));
	ss_list_init(&lchan.fs_path);
	df.fid = 0x7f10;
	df.fci = fci;
	ss_list_put(&lchan.fs_path, &df.list);
	apdu.lchan = &lchan;
	granted = ss_access_check_command(&apdu, R);
	printf("== a path that starts at 7F10 (creation state): %s\n", granted ? "granted" : "refused");
	/* not assert(): this is what must hold in -DNDEBUG builds too */
	if (granted)
		exit(1);
	ss_buf_free(fci);
}

/* ------------------------------------------------------ rule loading */

static void put_text(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");

	assert(f);
	fputs(text, f);
	fclose(f);
}

/* A profile of its own: the MF refers to EF.ARR record 1; EF.ARR is linear
 * fixed with 2 records of 16 bytes */
static void test_populate(void)
{
	static const struct {
		const char *record;
		bool stored;
		const char *why;
	} recs[] = {
		{ "8001019000FFFFFFFFFFFFFFFFFFFFFF", true, "a rule and padding" },
		{ "800101A406830101950108FFFFFFFFFF", true, "a PIN rule" },
		{ "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", true, "padding only (refuses all)" },
		{ "8001019000FF9000FFFFFFFFFFFFFFFF", false, "data after padding" },
		{ "800101900080010190008007FFFFFFFF", false, "a length past the record" },
		{ "80010190009000900090009000900080", false, "a header cut at the end" },
	};
	size_t i;

	printf("== rules loaded from EF.ARR\n");
	mkdir("own", 0755);
	mkdir("own/3f00", 0755);
	put_text("own/3f00.def", "621B8202782183023F00A5098001F18701008801008A01058B032F0601");
	put_text("own/3f00/2f06.def", "621A8205422100100283022F068A01058B032F060180020020880130");
	ss_storage_set_path("own");
	for (i = 0; i < sizeof(recs) / sizeof(recs[0]); i++) {
		char content[80];
		struct ss_lchan lchan;
		struct ss_file *mf;

		snprintf(content, sizeof(content), "%.32sFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", recs[i].record);
		put_text("own/3f00/2f06", content);
		memset(&lchan, 0, sizeof(lchan));
		ss_fs_init(&lchan.fs_path);
		mf = ss_get_file_from_path(&lchan.fs_path);
		assert(mf);
		ss_access_populate(&lchan);
		printf("%-30s %s\n", recs[i].why, mf->access ? "stored" : "not stored");
		assert((mf->access != NULL) == recs[i].stored);
		/* stored as it is, padding included */
		if (mf->access)
			assert(mf->access->len == 16 && !strcasecmp(ss_hexdump(mf->access->data, 16), recs[i].record));
		ss_path_reset(&lchan.fs_path);
	}
	ss_storage_set_path("files");
}

/* --------------------------------------------- CREATE FILE cleanup */

static size_t depth(const struct ss_list *path)
{
	const struct ss_list *e;
	size_t n = 0;

	for (e = path->next; e != path; e = e->next)
		n++;
	return n;
}

/* hex with spaces to bytes */
static size_t unhex(uint8_t *out, size_t size, const char *hex)
{
	char compact[256];
	size_t n = 0;

	for (; *hex && n < sizeof(compact) - 1; hex++)
		if (*hex != ' ')
			compact[n++] = *hex;
	compact[n] = 0;
	return ss_binary_from_hexstr(out, size, compact);
}

/* CREATE with the objects of an FCP template; the '62' L is added here */
static int create(struct ss_list *path, const char *objects_hex)
{
	uint8_t fcp[64] = { 0x62 };
	size_t len = unhex(fcp + 2, sizeof(fcp) - 2, objects_hex);

	fcp[1] = (uint8_t)len;
	return ss_fs_create(path, fcp, len + 2);
}

/* Create a child, make its definition unreadable, select it (fails), then
 * remove it as ss_uicc_admin_cmd_create_file() does */
static void cleanup_case(struct ss_list *path, uint16_t fid, const char *fcp_hex, const char *def_name)
{
	char def_path[128];
	size_t d = depth(path);

	assert(create(path, fcp_hex) == 0);
	snprintf(def_path, sizeof(def_path), "files/3f00/7f42/%s", def_name);
	put_text(def_path, "00");
	assert(ss_fs_select(path, fid) < 0);
	/* the parent stays at the tip */
	assert(ss_get_file_from_path(path)->fid == 0x7f42 && depth(path) == d);
	assert(ss_fs_delete_child(path, fid) == 0);
	assert(ss_get_file_from_path(path)->fid == 0x7f42 && depth(path) == d);
	/* gone */
	assert(ss_fs_select(path, fid) < 0);
	assert(ss_get_file_from_path(path)->fid == 0x7f42);
	printf("%04X: created, not selectable, removed; parent kept\n", fid);
}

static void test_create_cleanup(void)
{
	struct ss_list path;

	printf("== CREATE FILE cleanup\n");
	ss_fs_init(&path);
	assert(create(&path, "82027821 83027F42 8A0105 8B032F060F") == 0);
	assert(ss_fs_select(&path, 0x7f42) == 0);
	cleanup_case(&path, 0x6f42, "82024121 83026F42 8A0105 8B032F0608 80020004", "6f42.def");
	cleanup_case(&path, 0x5f42, "82027821 83025F42 8A0105 8B032F060F", "5f42.def");
	/* the parent is still there, seen from the MF */
	assert(ss_fs_select(&path, 0x3f00) == 0);
	assert(ss_fs_select(&path, 0x7f42) == 0);
	assert(ss_fs_select(&path, 0x3f00) == 0);
	assert(ss_fs_delete_child(&path, 0x7f42) == 0);
	ss_path_reset(&path);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = getenv("FS_UNIT_LOG") ? UINT32_MAX : 0;
	test_rules();
	test_not_mf();
	test_populate();
	test_create_cleanup();
	printf("done\n");
	return 0;
}
