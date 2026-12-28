/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * BER-TLV structured EFs (ETSI TS 102 221 8.2.2.4) with RETRIEVE DATA and
 * SET DATA (11.3): single and multi block transfers, the tag list (the TLV
 * '5C', also in blocks), replacing
 * and deleting objects, free space, retransmission, aborted transfers, other
 * channels, SFI referencing and the T=0 exchange.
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
#include "src/softsim/uicc/sfi.h"

extern uint32_t ss_log_mask;

/* EF.ARR record 7 in ADF.USIM: READ always, UPDATE with PIN1 (disabled) */
#define ARR_REC7                 \
	"8001019000"             \
	"800102a406830101950108" \
	"ffffffffffffffffffffffffffffffffffffffffffffffff"

/* BER-TLV EFs, shareable, 64 bytes. 6F3D has SFI 5 and ARR record 7; 6F3E
 * uses ARR record 3, which has no UPDATE rule. */
#define BTLV_6F3D_FCP  \
	"620082027921" \
	"83026f3d"     \
	"8a0105"       \
	"8b036f0607"   \
	"80020040"     \
	"880128"
#define BTLV_6F3E_FCP  \
	"620082027921" \
	"83026f3e"     \
	"8a0105"       \
	"8b036f0603"   \
	"80020040"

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
	len = ss_binary_from_hexstr(buf, sizeof(buf), ARR_REC7);
	assert(len == 40 && ss_fs_write_file_record(&path, 7, buf, len) == 0);
	assert(ss_fs_select_parent(&path) == 0);

	create(&path, BTLV_6F3D_FCP);
	assert(ss_fs_select(&path, 0x6f3d) == 0);
	assert(ss_sfi_update(&path) == 0);
	assert(ss_fs_select_parent(&path) == 0);
	create(&path, BTLV_6F3E_FCP);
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
static void check(struct ss_context *ctx, bool t0, const char *name, const char *hex, const char *exp_rsp,
		  uint16_t exp_sw)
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
}

#define expect(ctx, name, hex, exp_rsp, exp_sw) check(ctx, false, name, hex, exp_rsp, exp_sw)
#define expect_t0(ctx, name, hex, exp_rsp, exp_sw) check(ctx, true, name, hex, exp_rsp, exp_sw)

#define SELECT_USIM "00a4040410a0000000871002ffffffff8907090000"
#define A1_PART1 "00112233445566778899"
#define A1_PART2 "aabbccddeeff00112233445566778899aabbccdd"
#define A1_PART3 "eeff00112233445566778899aabbccddeeff"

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
	expect(ctx, "SELECT BER-TLV EF 6F3D", "00a40004026f3d", NULL, 0x9000);
	expect(ctx, "READ BINARY on BER-TLV EF", "00b0000004", "", 0x6981);

	/* Empty file */
	expect(ctx, "RETRIEVE DATA tag list (empty)", "80cb0080015c00", "5c00", 0x9000);
	expect(ctx, "RETRIEVE DATA 80 (missing)", "80cb0080018000", "", 0x6a88);

	/* Single block SET DATA and RETRIEVE DATA */
	expect(ctx, "SET DATA 80", "80db0080058003010203", "", 0x9000);
	expect(ctx, "SET DATA 9F20", "80db0080059f2002aabb", "", 0x9000);
	expect(ctx, "RETRIEVE DATA 80", "80cb0080018000", "8003010203", 0x9000);
	expect(ctx, "RETRIEVE DATA 9F20", "80cb0080029f2000", "9f2002aabb", 0x9000);
	expect(ctx, "RETRIEVE DATA tag list", "80cb0080015c00", "5c03809f20", 0x9000);

	/* Replacing an object; a non-minimal length is stored minimal */
	expect(ctx, "SET DATA 80 replaced (length 81 04)", "80db0080078081040a0b0c0d", "", 0x9000);
	expect(ctx, "RETRIEVE DATA 80", "80cb0080018000", "80040a0b0c0d", 0x9000);
	expect(ctx, "RETRIEVE DATA tag list", "80cb0080015c00", "5c039f2080", 0x9000);

	/* A zero length object is not a deletion */
	expect(ctx, "SET DATA 83 with length 0", "80db0080028300", "", 0x9000);
	expect(ctx, "RETRIEVE DATA 83", "80cb0080018300", "8300", 0x9000);

	/* Multi block SET DATA of a 48 byte constructed object */
	expect(ctx, "SET DATA A1 first block (10 of 48)", "80db00800ca130" A1_PART1, "", 0x63f1);
	expect(ctx, "MANAGE CHANNEL open", "0070000001", "01", 0x9000);
	expect(ctx, "SELECT ADF.USIM on channel 1", "01a4040410a0000000871002ffffffff8907090000", NULL, 0x9000);
	expect(ctx, "SELECT 6F3D on channel 1", "01a40004026f3d", NULL, 0x9000);
	expect(ctx, "RETRIEVE DATA A1 on channel 1 (busy)", "81cb008001a100", "", 0x6985);
	expect(ctx, "RETRIEVE DATA 80 on channel 1", "81cb0080018000", "80040a0b0c0d", 0x9000);
	expect(ctx, "SET DATA A1 next block (20)", "80db000014" A1_PART2, "", 0x63f1);
	expect(ctx, "SET DATA A1 retransmit previous block", "80db004014" A1_PART2, "", 0x63f1);
	expect(ctx, "SET DATA A1 next block, too long (30)", "80db00001e" A1_PART2 A1_PART1, "", 0x6700);
	expect(ctx, "SET DATA A1 retransmit after an error", "80db004012" A1_PART3, "", 0x6985);
	expect(ctx, "SET DATA A1 last block (18)", "80db000012" A1_PART3, "", 0x9000);
	expect(ctx, "SET DATA A1 next block after completion", "80db000001ff", "", 0x6a86);

	/* Multi block RETRIEVE DATA with Le 16: 2 + 48 bytes */
	expect(ctx, "RETRIEVE DATA A1 first block", "80cb008001a110",
	       "a130"
	       "00112233445566778899aabbccdd",
	       0x62f1);
	expect(ctx, "RETRIEVE DATA A1 next block", "80cb000010", "eeff00112233445566778899aabbccdd", 0x62f1);
	expect(ctx, "RETRIEVE DATA A1 next block", "80cb000010", "eeff00112233445566778899aabbccdd", 0x62f1);
	expect(ctx, "RETRIEVE DATA A1 retransmit", "80cb004010", "eeff00112233445566778899aabbccdd", 0x62f1);
	expect(ctx, "RETRIEVE DATA A1 last block", "80cb000010", "eeff", 0x9000);
	expect(ctx, "RETRIEVE DATA A1 retransmit last block", "80cb004010", "eeff", 0x9000);
	expect(ctx, "RETRIEVE DATA A1 after the last block", "80cb000010", "", 0x6a86);
	expect(ctx, "RETRIEVE DATA A1 on channel 1", "81cb008001a100", NULL, 0x9000);

	/* Free space: 5 + 6 + 2 + 50 = 63 of 64 bytes are used */
	expect(ctx, "SET DATA 81 (no space)", "80db00800481020102", "", 0x6a84);
	expect(ctx, "RETRIEVE DATA tag list (unchanged)", "80cb0080015c00", "5c059f208083a1", 0x9000);
	expect(ctx, "SET DATA 9F20 tag only (delete)", "80db0080029f20", "", 0x9000);
	expect(ctx, "SET DATA 9F20 tag only (missing, not an error)", "80db0080029f20", "", 0x9000);
	expect(ctx, "SET DATA 81", "80db00800481020102", "", 0x9000);
	expect(ctx, "RETRIEVE DATA tag list", "80cb0080015c00", "5c048083a181", 0x9000);
	/* the tag list TLV in two blocks */
	expect(ctx, "RETRIEVE DATA tag list, first block", "80cb0080015c03", "5c0480", 0x62f1);
	expect(ctx, "RETRIEVE DATA tag list, next block", "80cb000000", "83a181", 0x9000);

	/* An unfinished SET DATA is aborted by SELECT and its object removed */
	expect(ctx, "SET DATA 83 replaced, first block (1 of 2)", "80db0080038302aa", "", 0x63f1);
	expect(ctx, "SELECT 6F3D", "00a40004026f3d", NULL, 0x9000);
	expect(ctx, "SET DATA next block after SELECT", "80db000001bb", "", 0x6a86);
	expect(ctx, "RETRIEVE DATA tag list", "80cb0080015c00", "5c0380a181", 0x9000);

	/* ... and by closing the channel */
	expect(ctx, "SET DATA 84 on channel 1, first block (1 of 2)", "81db0080038402aa", "", 0x63f1);
	expect(ctx, "MANAGE CHANNEL close 1", "00708001", "", 0x9000);
	expect(ctx, "RETRIEVE DATA tag list", "80cb0080015c00", "5c0380a181", 0x9000);

	/* Tags and parameters */
	expect(ctx, "SET DATA with tag 5F (not allowed)", "80db0080035f0100", "", 0x6a80);
	expect(ctx, "RETRIEVE DATA with tag 9F05 (not allowed)", "80cb0080029f0500", "", 0x6a80);
	expect(ctx, "RETRIEVE DATA with tag 01 (not allowed)", "80cb0080010100", "", 0x6a80);
	expect(ctx, "RETRIEVE DATA with P1 01", "80cb0180018000", "", 0x6b00);
	expect(ctx, "RETRIEVE DATA with P2 C0", "80cb00c00100", "", 0x6b00);
	expect(ctx, "RETRIEVE DATA without a tag", "80cb008000", "", 0x6700);

	/* SFI referencing selects the file */
	expect(ctx, "SELECT EF.IMSI", "00a40004026f07", NULL, 0x9000);
	expect(ctx, "RETRIEVE DATA 80 by SFI 5", "80cb0085018000", "80040a0b0c0d", 0x9000);
	expect(ctx, "RETRIEVE DATA 81 (6F3D is current now)", "80cb0080018100", "81020102", 0x9000);

	/* Access condition */
	expect(ctx, "SELECT BER-TLV EF 6F3E", "00a40004026f3e", NULL, 0x9000);
	expect(ctx, "SET DATA on 6F3E without UPDATE rule", "80db0080038001ff", "", 0x6982);

	/* T=0: the first block is case 4, the data comes with GET RESPONSE */
	expect(ctx, "SELECT BER-TLV EF 6F3D", "00a40004026f3d", NULL, 0x9000);
	expect_t0(ctx, "RETRIEVE DATA A1 (T=0)", "80cb008001a1", "", 0x6132);
	expect_t0(ctx, "GET RESPONSE (T=0)", "00c0000032", "a130" A1_PART1 A1_PART2 A1_PART3, 0x9000);

	ss_free_ctx(ctx);
	return 0;
}
