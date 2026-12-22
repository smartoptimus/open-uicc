/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * DEACTIVATE FILE / ACTIVATE FILE (ETSI TS 102 221 11.1.14, 11.1.15) and the
 * handling of deactivated files: SELECT warns with '6283', every other
 * command on the file, or on a file below a deactivated DF, gets '6984'.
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

/* EF.ARR record 10 in ADF.USIM: READ always; UPDATE, DEACTIVATE and
 * ACTIVATE ('1A') with ADM1. 16 bytes plus padding to the record length 40. */
#define ARR_REC10                \
	"8001019000"             \
	"80011aa40683010a950108" \
	"ffffffffffffffffffffffffffffffffffffffffffffffff"

/* Transparent EF 6F3C (4 bytes), DF 5F3C and EF 4F01 inside it, all with ARR record 10 */
#define EF_6F3C_FCP    \
	"620082024121" \
	"83026f3c"     \
	"8a0105"       \
	"8b036f060a"   \
	"80020004"
#define DF_5F3C_FCP    \
	"620082027821" \
	"83025f3c"     \
	"8a0105"       \
	"8b036f060a"
#define EF_4F01_FCP    \
	"620082024121" \
	"83024f01"     \
	"8a0105"       \
	"8b036f060a"   \
	"80020004"

static void create(struct ss_list *path, const char *hex)
{
	uint8_t buf[64];
	size_t len = ss_binary_from_hexstr(buf, sizeof(buf), hex);

	buf[1] = len - 2;
	assert(ss_fs_create(path, buf, len) == 0);
}

static void provision(void)
{
	struct ss_list path;
	uint8_t buf[64];
	size_t len;

	ss_fs_init(&path);
	assert(ss_fs_select(&path, 0x7ff0) == 0);
	assert(ss_fs_select(&path, 0x6f06) == 0);
	len = ss_binary_from_hexstr(buf, sizeof(buf), ARR_REC10);
	assert(len == 40 && ss_fs_write_file_record(&path, 10, buf, len) == 0);
	assert(ss_fs_select_parent(&path) == 0);

	create(&path, EF_6F3C_FCP);
	create(&path, DF_5F3C_FCP);
	assert(ss_fs_select(&path, 0x5f3c) == 0);
	create(&path, EF_4F01_FCP);
	ss_path_reset(&path);
}

static uint16_t send(struct ss_context *ctx, bool t0, const char *hex, uint8_t *resp, size_t *resp_len)
{
	uint8_t cmd[300];
	size_t cmd_len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);

	*resp_len = t0 ? ss_transact(ctx, resp, 300, cmd, &cmd_len) :
			 ss_application_apdu_transact(ctx, resp, 300, cmd, &cmd_len);
	assert(*resp_len >= 2);
	return (resp[*resp_len - 2] << 8) | resp[*resp_len - 1];
}

/* exp_rsp: expected response data without SW, NULL to skip that check. On
 * SELECT, exp_lcsi checks the LCSI ('8A 01 xx') in the returned FCP. */
static void expect_x(struct ss_context *ctx, bool t0, const char *name, const char *hex, const char *exp_rsp,
		     int exp_lcsi, uint16_t exp_sw)
{
	uint8_t resp[300], exp[300];
	size_t resp_len;
	uint16_t sw = send(ctx, t0, hex, resp, &resp_len);

	printf("%s: %s\n", name, ss_hexdump(resp, resp_len));
	assert(sw == exp_sw);
	if (exp_rsp) {
		size_t exp_len = ss_binary_from_hexstr(exp, sizeof(exp), exp_rsp);
		assert(resp_len - 2 == exp_len && memcmp(resp, exp, exp_len) == 0);
	}
	if (exp_lcsi >= 0) {
		const uint8_t needle[3] = { 0x8a, 0x01, (uint8_t)exp_lcsi };
		bool found = false;
		size_t i;

		for (i = 0; i + 3 <= resp_len - 2; i++)
			found |= memcmp(&resp[i], needle, 3) == 0;
		assert(found);
	}
}

#define expect(ctx, name, hex, exp_rsp, exp_sw) expect_x(ctx, false, name, hex, exp_rsp, -1, exp_sw)
#define expect_select(ctx, name, hex, lcsi, exp_sw) expect_x(ctx, false, name, hex, NULL, lcsi, exp_sw)

#define SELECT_USIM "00a4040410a0000000871002ffffffff8907090000"
#define VERIFY_ADM1 "0020000a0831323334ffffffff"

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

	expect(ctx, "SELECT ADF.USIM", SELECT_USIM, NULL, 0x9000);
	expect_select(ctx, "SELECT EF 6F3C", "00a40004026f3c", 0x05, 0x9000);
	expect(ctx, "READ BINARY", "00b0000004", "ffffffff", 0x9000);

	/* DEACTIVATE FILE of the current EF (P1 = P2 = '00', no data) */
	expect(ctx, "DEACTIVATE without ADM1", "00040000", "", 0x6982);
	expect(ctx, "VERIFY ADM1", VERIFY_ADM1, "", 0x9000);
	expect(ctx, "DEACTIVATE current EF", "00040000", "", 0x9000);
	expect(ctx, "READ BINARY on deactivated EF", "00b0000004", "", 0x6984);
	expect(ctx, "UPDATE BINARY on deactivated EF", "00d600000400000000", "", 0x6984);

	/* SELECT still works and warns; the FCP shows LCSI '04' */
	expect_select(ctx, "SELECT deactivated EF", "00a40004026f3c", 0x04, 0x6283);
	expect_x(ctx, true, "SELECT deactivated EF (T=0)", "00a40004026f3c", "", -1, 0x6283);
	expect_x(ctx, true, "GET RESPONSE after 6283 (T=0)", "00c0000016", NULL, 0x04, 0x9000);

	/* The state is persistent */
	ss_reset(ctx);
	expect(ctx, "SELECT ADF.USIM after reset", SELECT_USIM, NULL, 0x9000);
	expect_select(ctx, "SELECT deactivated EF after reset", "00a40004026f3c", 0x04, 0x6283);

	/* ACTIVATE FILE by file ID; on failure the current file is unchanged */
	expect(ctx, "ACTIVATE without ADM1", "00440000026f3c", "", 0x6982);
	expect(ctx, "ACTIVATE unknown file", "00440000026f99", "", 0x6a82);
	expect(ctx, "VERIFY ADM1", VERIFY_ADM1, "", 0x9000);
	expect(ctx, "ACTIVATE by file ID", "00440000026f3c", "", 0x9000);
	expect(ctx, "READ BINARY on activated EF", "00b0000004", "ffffffff", 0x9000);
	expect_select(ctx, "SELECT activated EF", "00a40004026f3c", 0x05, 0x9000);

	/* A deactivated DF blocks the files below it */
	expect(ctx, "DEACTIVATE DF by path from MF", "00040800047ff05f3c", "", 0x9000);
	expect_select(ctx, "SELECT deactivated DF", "00a40004025f3c", 0x04, 0x6283);
	expect_select(ctx, "SELECT EF below deactivated DF", "00a40004024f01", 0x05, 0x9000);
	expect(ctx, "READ BINARY below deactivated DF", "00b0000004", "", 0x6984);
	expect(ctx, "SELECT ADF.USIM", SELECT_USIM, NULL, 0x9000);
	expect(ctx, "ACTIVATE DF by path from current DF", "00440900025f3c", "", 0x9000);
	expect_select(ctx, "SELECT EF below activated DF", "00a40004024f01", 0x05, 0x9000);
	expect(ctx, "READ BINARY below activated DF", "00b0000004", "ffffffff", 0x9000);

	/* Parameter checks */
	expect(ctx, "DEACTIVATE with P2 != 00", "00040001", "", 0x6b00);
	expect(ctx, "DEACTIVATE with P1 = 04", "00040400", "", 0x6b00);
	expect(ctx, "DEACTIVATE with a 1 byte file ID", "000400000101", "", 0x6700);
	expect(ctx, "SELECT ADF.USIM", SELECT_USIM, NULL, 0x9000);
	expect(ctx, "DEACTIVATE current EF while a DF is current", "00040000", "", 0x6986);

	ss_free_ctx(ctx);
	return 0;
}
