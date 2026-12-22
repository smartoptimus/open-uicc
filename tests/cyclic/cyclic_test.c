/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Cyclic EFs (ETSI TS 102 221 8.2.2.3), UPDATE RECORD in PREVIOUS mode,
 * INCREASE (11.1.8) and access rules with an AM_DO carrying a command header.
 */

#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/fs.h"

extern uint32_t ss_log_mask;

/* Cyclic EF, shareable, 5 records of 3 bytes. ARR record (7 or 8) is patched in. */
#define CYCLIC_FCP(fid, arr_rec) "6200820546210003058302" fid "8a01058b036f06" arr_rec "8002000f"

/* EF.ARR records in ADF.USIM (record length 40) */
#define ARR_INCREASE_PIN1                                                    \
	"800101a406830101950108800102a406830101950108840132a406830101950108" \
	"ffffffffffffff"
#define ARR_INCREASE_ADM1                                                    \
	"800101a406830101950108800102a406830101950108840132a40683010a950108" \
	"ffffffffffffff"
#define ARR_INCREASE_MALFORMED                                                 \
	"800101a406830101950108800102a40683010195010884023200a406830101950108" \
	"ffffffffffff"

static void provision(void)
{
	struct ss_list path;
	uint8_t buf[128];
	size_t len;

	ss_fs_init(&path);
	assert(ss_fs_select(&path, 0x7ff0) == 0);

	assert(ss_fs_select(&path, 0x6f06) == 0);
	len = ss_binary_from_hexstr(buf, sizeof(buf), ARR_INCREASE_PIN1);
	assert(len == 40 && ss_fs_write_file_record(&path, 7, buf, len) == 0);
	len = ss_binary_from_hexstr(buf, sizeof(buf), ARR_INCREASE_ADM1);
	assert(len == 40 && ss_fs_write_file_record(&path, 8, buf, len) == 0);
	len = ss_binary_from_hexstr(buf, sizeof(buf), ARR_INCREASE_MALFORMED);
	assert(len == 40 && ss_fs_write_file_record(&path, 9, buf, len) == 0);
	assert(ss_fs_select_parent(&path) == 0);

	len = ss_binary_from_hexstr(buf, sizeof(buf), CYCLIC_FCP("6f39", "07"));
	buf[1] = len - 2;
	assert(ss_fs_create(&path, buf, len) == 0);
	len = ss_binary_from_hexstr(buf, sizeof(buf), CYCLIC_FCP("6f3a", "08"));
	buf[1] = len - 2;
	assert(ss_fs_create(&path, buf, len) == 0);
	len = ss_binary_from_hexstr(buf, sizeof(buf), CYCLIC_FCP("6f3b", "09"));
	buf[1] = len - 2;
	assert(ss_fs_create(&path, buf, len) == 0);

	ss_path_reset(&path);
}

/* Send an APDU, print and check the response. exp_rsp is the response data
 * without SW, or NULL to skip that check. */
static void expect(struct ss_context *ctx, const char *name, const char *hex, const char *exp_rsp, uint16_t exp_sw)
{
	uint8_t cmd[300], resp[300], exp[300];
	size_t cmd_len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);
	size_t resp_len = ss_application_apdu_transact(ctx, resp, sizeof(resp), cmd, &cmd_len);
	uint16_t sw;

	assert(resp_len >= 2);
	sw = (resp[resp_len - 2] << 8) | resp[resp_len - 1];
	printf("%s: %s\n", name, ss_hexdump(resp, resp_len));
	assert(sw == exp_sw);
	if (exp_rsp) {
		size_t exp_len = ss_binary_from_hexstr(exp, sizeof(exp), exp_rsp);
		assert(resp_len - 2 == exp_len);
		assert(memcmp(resp, exp, exp_len) == 0);
	}
}

int main(void)
{
	struct ss_context *ctx;

	/* unbuffered, so the output up to a failing assert() is kept */
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	provision();
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	expect(ctx, "SELECT ADF.USIM", "00a4040410a0000000871002ffffffff8907090000", NULL, 0x9000);
	expect(ctx, "SELECT cyclic EF 6F39", "00a40004026f39", NULL, 0x9000);

	/* UPDATE RECORD: only PREVIOUS mode is allowed on a cyclic file */
	expect(ctx, "UPDATE RECORD absolute", "00dc010403000010", "", 0x6a86);
	expect(ctx, "UPDATE RECORD next", "00dc000203000010", "", 0x6a86);
	expect(ctx, "UPDATE RECORD previous, wrong length", "00dc00030400001000", "", 0x6700);
	expect(ctx, "UPDATE RECORD previous", "00dc000303000010", "", 0x9000);
	expect(ctx, "READ RECORD current (record 1)", "00b2000403", "000010", 0x9000);
	expect(ctx, "READ RECORD 2", "00b2020403", "ffffff", 0x9000);

	/* INCREASE adds to record 1 and stores the result as the new record 1 */
	expect(ctx, "INCREASE by 05", "803200000105", "00001505", 0x9000);
	expect(ctx, "INCREASE by 0100", "80320000020100", "0001150100", 0x9000);
	expect(ctx, "READ RECORD 1", "00b2010403", "000115", 0x9000);
	expect(ctx, "READ RECORD 2", "00b2020403", "000015", 0x9000);
	expect(ctx, "READ RECORD 3", "00b2030403", "000010", 0x9000);
	expect(ctx, "READ RECORD 4", "00b2040403", "ffffff", 0x9000);

	/* The oldest record falls out once all five are in use */
	expect(ctx, "UPDATE RECORD previous aaaaaa", "00dc000303aaaaaa", "", 0x9000);
	expect(ctx, "UPDATE RECORD previous bbbbbb", "00dc000303bbbbbb", "", 0x9000);
	expect(ctx, "UPDATE RECORD previous cccccc", "00dc000303cccccc", "", 0x9000);
	expect(ctx, "READ RECORD 5 (oldest)", "00b2050403", "000015", 0x9000);
	expect(ctx, "READ RECORD 1 (newest)", "00b2010403", "cccccc", 0x9000);

	/* NEXT wraps around from the last record to the first one */
	expect(ctx, "READ RECORD next (2)", "00b2000203", "bbbbbb", 0x9000);
	expect(ctx, "READ RECORD previous (1)", "00b2000303", "cccccc", 0x9000);
	expect(ctx, "READ RECORD previous (wraps to 5)", "00b2000303", "000015", 0x9000);
	expect(ctx, "READ RECORD next (wraps to 1)", "00b2000203", "cccccc", 0x9000);

	/* SEARCH RECORD sets the record pointer to the first match */
	expect(ctx, "SEARCH RECORD forward from 1 for 0001", "00a20104020001", "04", 0x9000);
	expect(ctx, "READ RECORD current (4)", "00b2000403", "000115", 0x9000);

	/* Overflow is refused and leaves the file alone */
	expect(ctx, "UPDATE RECORD previous fffffe", "00dc000303fffffe", "", 0x9000);
	expect(ctx, "INCREASE by 02 (overflow)", "803200000102", "", 0x9850);
	expect(ctx, "INCREASE by 01 (reaches ffffff)", "803200000101", "ffffff01", 0x9000);
	expect(ctx, "READ RECORD 2", "00b2020403", "fffffe", 0x9000);

	/* Parameter and length checks */
	expect(ctx, "INCREASE longer than the record", "803200000400000001", "", 0x6700);
	expect(ctx, "INCREASE with P2 != 00", "803200010101", "", 0x6b00);
	expect(ctx, "INCREASE with CLA 00", "003200000101", "", 0x6d00);

	/* INCREASE needs a cyclic file */
	expect(ctx, "SELECT linear fixed EF.SMSP", "00a40004026f42", NULL, 0x9000);
	expect(ctx, "INCREASE on a linear fixed file", "803200000101", "", 0x6981);

	/* Access rule '84 01 32' requiring ADM1 */
	expect(ctx, "SELECT cyclic EF 6F3A", "00a40004026f3a", NULL, 0x9000);
	expect(ctx, "UPDATE RECORD previous", "00dc000303000001", "", 0x9000);
	expect(ctx, "INCREASE without ADM1", "803200000101", "", 0x6982);
	expect(ctx, "VERIFY ADM1", "0020000a0831323334ffffffff", "", 0x9000);
	expect(ctx, "INCREASE with ADM1", "803200000101", "00000201", 0x9000);

	/* A malformed command header AM_DO rejects the whole rule */
	expect(ctx, "SELECT cyclic EF 6F3B", "00a40004026f3b", NULL, 0x9000);
	expect(ctx, "INCREASE with malformed AM_DO", "803200000101", "", 0x6982);

	/* INCREASE by SFI: SFI 4 is not allocated in ADF.USIM, SFI 24 is a linear fixed EF */
	expect(ctx, "INCREASE by unallocated SFI", "803284000101", "", 0x6986);
	expect(ctx, "INCREASE by SFI of a non cyclic file", "803298000101", "", 0x6981);

	ss_free_ctx(ctx);
	return 0;
}
