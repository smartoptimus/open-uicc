/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * MILENAGE with constants of the operator (3GPP TS 35.206 4.1) in
 * 3F00/A014: c1..c5 = '10..10', '11..11', ..., '14..14' and r1..r5 = 5,
 * 13, 40, 70, 99 bits (rotations that are no multiple of a byte too), with
 * the keys of the profile (K 0001..., OPc 1011...). The expected RES, CK
 * and IK come from another MILENAGE implementation (with AES of the Python
 * package 'cryptography'); the same AUTN with the constants of TS 35.206
 * gives a MAC failure. The file is provisioned here; the profile has none.
 */

#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/context.h"
#include "src/softsim/uicc/fs.h"

extern uint32_t ss_log_mask;

static struct ss_context *ctx;
static uint8_t rsp[300];
static size_t rsp_len;

static uint16_t send(const char *name, const char *hex)
{
	uint8_t cmd[300];
	char compact[700];
	size_t len = 0;
	uint16_t sw;

	for (; *hex && len + 1 < sizeof(compact); hex++) {
		if (*hex != ' ')
			compact[len++] = *hex;
	}
	compact[len] = 0;
	len = ss_binary_from_hexstr(cmd, sizeof(cmd), compact);
	rsp_len = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
	assert(rsp_len >= 2);
	rsp_len -= 2;
	sw = (uint16_t)(rsp[rsp_len] << 8 | rsp[rsp_len + 1]);
	printf("%s: %04x %s\n", name, sw, ss_hexdump(rsp, rsp_len));
	return sw;
}

int main(void)
{
	static const char auth[] = "0088008122 10 55555555555555555555555555555555 10 af3e0b7734d8800043a8bf252e8aff77";
	static const char want[] =
		"db08d524f443f0dd1d3f1053fe52f311ebb96e1018584e90d3a0bc10ff2d01000f324869591472469e59496b";
	uint8_t consts[85], fcp[] = { 0x62, 0x16, 0x82, 0x02, 0x41, 0x21, 0x83, 0x02, 0xa0, 0x14, 0x8a, 0x01,
				      0x05, 0x8b, 0x03, 0x2f, 0x06, 0x07, 0x80, 0x02, 0x00, 0x55, 0x88, 0x00 };
	static const uint8_t r[5] = { 5, 13, 40, 70, 99 };
	uint8_t w[64];
	struct ss_list path;
	size_t n;
	unsigned int i;

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);

	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("AUTHENTICATE with the constants of TS 35.206", auth) == 0x9862);

	for (i = 0; i < 5; i++)
		memset(consts + 16 * i, 0x10 + i, 16);
	memcpy(consts + 80, r, 5);
	ss_fs_init(&path);
	assert(ss_fs_select(&path, 0x3f00) == 0);
	assert(ss_fs_create(&path, fcp, sizeof(fcp)) == 0);
	assert(ss_fs_select(&path, 0xa014) == 0);
	assert(ss_storage_write_file(&path, consts, 0, sizeof(consts)) == 0);
	ss_path_reset(&path);

	assert(send("AUTHENTICATE with the constants of A014", auth) == 0x9000);
	n = ss_binary_from_hexstr(w, sizeof(w), want);
	assert(rsp_len >= n && memcmp(rsp, w, n) == 0);

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
