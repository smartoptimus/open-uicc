/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Logical channels: MANAGE CHANNEL (ETSI TS 102 221 11.1.17), per channel
 * state (current file, active ADF, record pointer, pending GET RESPONSE),
 * PIN security status shared by all channels (9.4) and the CLA coding of
 * channels 0-3 and 4-19 (tables 10.3 and 10.4a).
 *
 * The output does not depend on SS_LCHAN_MAX, so the same golden file serves
 * builds with more channels; the parts that need more than 4 channels only
 * run there and print nothing.
 */

#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/context.h"
#include "src/softsim/uicc/fs.h"

extern uint32_t ss_log_mask;

#define SELECT_USIM_BODY "a4040410a0000000871002ffffffff8907090000"

/* EF.ARR record 10 in ADF.USIM: READ always; UPDATE, DEACTIVATE and
 * ACTIVATE with ADM1. Transparent EF 6F3C (4 bytes) referencing it. */
#define ARR_REC10                \
	"8001019000"             \
	"80011aa40683010a950108" \
	"ffffffffffffffffffffffffffffffffffffffffffffffff"
#define EF_6F3C_FCP    \
	"620082024121" \
	"83026f3c"     \
	"8a0105"       \
	"8b036f060a"   \
	"80020004"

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
	len = ss_binary_from_hexstr(buf, sizeof(buf), EF_6F3C_FCP);
	buf[1] = len - 2;
	assert(ss_fs_create(&path, buf, len) == 0);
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

/* exp_rsp: expected response data without SW, NULL to skip that check */
static void check(struct ss_context *ctx, bool t0, bool quiet, const char *name, const char *hex, const char *exp_rsp,
		  uint16_t exp_sw)
{
	uint8_t resp[300], exp[300];
	size_t resp_len;
	uint16_t sw = send(ctx, t0, hex, resp, &resp_len);

	if (!quiet)
		printf("%s: %s\n", name, ss_hexdump(resp, resp_len));
	assert(sw == exp_sw);
	if (exp_rsp) {
		size_t exp_len = ss_binary_from_hexstr(exp, sizeof(exp), exp_rsp);
		assert(resp_len - 2 == exp_len && memcmp(resp, exp, exp_len) == 0);
	}
}

#define expect(ctx, name, hex, exp_rsp, exp_sw) check(ctx, false, false, name, hex, exp_rsp, exp_sw)
#define expect_t0(ctx, name, hex, exp_rsp, exp_sw) check(ctx, true, false, name, hex, exp_rsp, exp_sw)
#define expect_quiet(ctx, hex, exp_rsp, exp_sw) check(ctx, false, true, NULL, hex, exp_rsp, exp_sw)

/* Open channels from the basic channel until none is left; returns how many were opened. */
static unsigned int open_all(struct ss_context *ctx)
{
	uint8_t resp[300];
	size_t resp_len;
	unsigned int n = 0;

	while (send(ctx, false, "0070000001", resp, &resp_len) == 0x9000) {
		assert(resp_len == 3 && resp[0] == n + 1);
		n++;
	}
	assert(resp[resp_len - 2] == 0x6a && resp[resp_len - 1] == 0x81);
	return n;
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

	/* Opening and closing */
	expect(ctx, "MANAGE CHANNEL open", "0070000001", "01", 0x9000);
	expect(ctx, "MANAGE CHANNEL open", "0070000001", "02", 0x9000);
	expect(ctx, "MANAGE CHANNEL open with Le 00", "0070000000", "03", 0x9000);
	expect(ctx, "MANAGE CHANNEL close 2", "00708002", "", 0x9000);
	expect(ctx, "MANAGE CHANNEL open reuses 2", "0070000001", "02", 0x9000);
	expect(ctx, "MANAGE CHANNEL close basic channel", "00708000", "", 0x6a86);
	expect(ctx, "MANAGE CHANNEL close 20", "00708014", "", 0x6a86);
	expect(ctx, "MANAGE CHANNEL open with P2 != 00", "0070000101", "", 0x6a86);
	expect(ctx, "MANAGE CHANNEL with P1 = 40", "00704000", "", 0x6a86);
	expect(ctx, "MANAGE CHANNEL close 3 through itself", "03708003", "", 0x9000);
	expect(ctx, "STATUS on closed channel 3", "03f2000000", "", 0x6881);
	expect(ctx, "MANAGE CHANNEL close 3 again", "00708003", "", 0x6881);
	expect(ctx, "MANAGE CHANNEL close 1", "00708001", "", 0x9000);
	expect(ctx, "MANAGE CHANNEL close 2", "00708002", "", 0x9000);
	expect(ctx, "SELECT on channel 5 (CLA 41), not open", "41a40004022fe2", "", 0x6881);
	expect(ctx, "SELECT on channel 1 with secure messaging", "05a40004022fe2", "", 0x6882);

	/* All channels the configuration allows can be opened */
	assert(open_all(ctx) == SS_LCHAN_MAX - 1);
	printf("all logical channels opened\n");
	ss_reset(ctx);
	expect(ctx, "SELECT on channel 1 after reset", "01a40004022fe2", "", 0x6881);

	/* Each channel has its own current file */
	expect(ctx, "MANAGE CHANNEL open", "0070000001", "01", 0x9000);
	expect(ctx, "SELECT EF.ICCID on channel 1", "01a40004022fe2", NULL, 0x9000);
	expect(ctx, "SELECT EF.PL on channel 0", "00a40004022f05", NULL, 0x9000);
	expect(ctx, "READ BINARY on channel 1", "01b000000a", "00112233445566778899", 0x9000);
	expect(ctx, "READ BINARY on channel 0", "00b000000a", "ffffffffffffffffffff", 0x9000);

	/* Each channel has its own active ADF; opened from the basic channel
	 * a channel starts at the MF with no ADF */
	expect(ctx, "SELECT ADF.USIM on channel 1", "01" SELECT_USIM_BODY, NULL, 0x9000);
	expect(ctx, "SELECT EF.IMSI on channel 1", "01a40004026f07", NULL, 0x9000);
	expect(ctx, "SELECT EF.IMSI on channel 0", "00a40004026f07", "", 0x6a82);
	expect(ctx, "MANAGE CHANNEL open from channel 0", "0070000001", "02", 0x9000);
	expect(ctx, "SELECT current application on channel 2", "02a40004027fff", "", 0x6a82);

	/* Opened from another channel, a channel inherits its current DF and
	 * active ADF, but no current EF */
	expect(ctx, "MANAGE CHANNEL open from channel 1", "0170000001", "03", 0x9000);
	expect(ctx, "READ BINARY on channel 3 (no EF)", "03b0000009", "", 0x6986);
	expect(ctx, "SELECT EF.IMSI on channel 3", "03a40004026f07", NULL, 0x9000);
	expect(ctx, "READ BINARY on channel 3", "03b0000009", "080910100000000010", 0x9000);
	expect(ctx, "SELECT current application on channel 3", "03a40004027fff", NULL, 0x9000);

	/* Each channel has its own record pointer */
	expect(ctx, "SELECT EF.SMSP on channel 1", "01a40004026f42", NULL, 0x9000);
	expect(ctx, "SELECT EF.SMSP on channel 3", "03a40004026f42", NULL, 0x9000);
	expect_quiet(ctx, "01b2000234", NULL, 0x9000);
	expect(ctx, "READ RECORD next on channel 1 (record 2)", "01b2000234", NULL, 0x9000);
	expect(ctx, "READ RECORD next on channel 1 (past the end)", "01b2000234", "", 0x6a83);
	expect(ctx, "READ RECORD next on channel 3 (record 1)", "03b2000234", NULL, 0x9000);

	/* A pending GET RESPONSE belongs to its channel and is lost when another
	 * channel is used first */
	expect_t0(ctx, "SELECT EF.ICCID by path on channel 1 (T=0)", "01a40804022fe2", "", 0x6119);
	expect_t0(ctx, "GET RESPONSE on channel 0 (T=0)", "00c0000019", "", 0x6f00);
	expect_t0(ctx, "GET RESPONSE on channel 1 after channel 0 (T=0)", "01c0000019", "", 0x6f00);
	expect_t0(ctx, "SELECT EF.ICCID by path on channel 1 (T=0)", "01a40804022fe2", "", 0x6119);
	expect_t0(ctx, "GET RESPONSE on channel 1 (T=0)", "01c0000019", NULL, 0x9000);

	/* The PIN security status is shared by all channels */
	expect(ctx, "ENABLE PIN1", "002800010831323334ffffffff", "", 0x9000);
	ss_reset(ctx);
	expect(ctx, "MANAGE CHANNEL open", "0070000001", "01", 0x9000);
	expect(ctx, "MANAGE CHANNEL open", "0070000001", "02", 0x9000);
	expect(ctx, "SELECT ADF.USIM on channel 1", "01" SELECT_USIM_BODY, NULL, 0x9000);
	expect(ctx, "SELECT EF.IMSI on channel 1", "01a40004026f07", NULL, 0x9000);
	expect(ctx, "READ BINARY on channel 1, PIN1 not verified", "01b0000009", "", 0x6982);
	expect(ctx, "VERIFY PIN1 on channel 2", "022000010831323334ffffffff", "", 0x9000);
	expect(ctx, "READ BINARY on channel 1, PIN1 verified on channel 2", "01b0000009", "080910100000000010", 0x9000);
	expect(ctx, "DISABLE PIN1 on channel 0", "002600010831323334ffffffff", "", 0x9000);

	/* DEACTIVATE FILE on one channel is seen by another channel that has the
	 * file selected */
	expect(ctx, "SELECT ADF.USIM on channel 2", "02" SELECT_USIM_BODY, NULL, 0x9000);
	expect(ctx, "SELECT EF 6F3C on channel 2", "02a40004026f3c", NULL, 0x9000);
	expect(ctx, "SELECT EF 6F3C on channel 1", "01a40004026f3c", NULL, 0x9000);
	expect(ctx, "VERIFY ADM1 on channel 0", "0020000a0831323334ffffffff", "", 0x9000);
	expect(ctx, "DEACTIVATE EF 6F3C on channel 1", "01040000", "", 0x9000);
	expect(ctx, "READ BINARY on channel 2", "02b0000004", "", 0x6984);
	expect(ctx, "ACTIVATE EF 6F3C on channel 2", "02440000026f3c", "", 0x9000);
	expect(ctx, "READ BINARY on channel 1", "01b0000004", "ffffffff", 0x9000);
	expect(ctx, "MANAGE CHANNEL close 2", "00708002", "", 0x9000);

	/* Further interindustry CLA ('4X') for channels 4 to 19 */
#if SS_LCHAN_MAX > 4
	ss_reset(ctx);
	assert(open_all(ctx) == SS_LCHAN_MAX - 1);
	expect_quiet(ctx, "40a40004022fe2", NULL, 0x9000);
	expect_quiet(ctx, "40b000000a", "00112233445566778899", 0x9000);
	expect_quiet(ctx, "60b000000a", "", 0x6882);
	expect_quiet(ctx, "c0f2000000", NULL, 0x9000);
	expect_quiet(ctx, "40708004", "", 0x9000);
	expect_quiet(ctx, "40b000000a", "", 0x6881);
#if SS_LCHAN_MAX == 20
	expect_quiet(ctx, "4fa40004022fe2", NULL, 0x9000);
	expect_quiet(ctx, "00708013", "", 0x9000);
	expect_quiet(ctx, "4fa40004022fe2", "", 0x6881);
#endif
#endif

	ss_free_ctx(ctx);
	return 0;
}
