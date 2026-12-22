/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * AUTHENTICATE with Tuak: 3F00/A001 names the algorithm (byte 34), the
 * keys and lengths come from 3F00/A00B, which holds TS 35.232 test set 1
 * (128-bit K, TOPc, 32-bit RES). The 3G context must give the RES, CK and
 * IK of the test data, the GSM context c2/c3 of them; a replay gives AUTS,
 * a wrong MAC '9862'; TOP instead of TOPc and unusable lengths are checked.
 */

#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "milenage/ss_tuak.h"

extern uint32_t ss_log_mask;
static struct ss_context *ctx;
static uint8_t rsp[300];
static size_t rsp_len;

static uint8_t k[16], topc[32], rand_[16];
static const struct ss_tuak_params params = { 16, 8, 4, 16, 16, 1 };

static uint16_t send_bin(const char *name, const uint8_t *cmd, size_t len)
{
	uint8_t c[300];
	uint16_t sw;

	memcpy(c, cmd, len);
	rsp_len = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), c, &len);
	assert(rsp_len >= 2);
	rsp_len -= 2;
	sw = (uint16_t)(rsp[rsp_len] << 8 | rsp[rsp_len + 1]);
	printf("%s: %04x %s\n", name, sw, ss_hexdump(rsp, rsp_len));
	return sw;
}

static uint16_t send(const char *name, const char *hex)
{
	uint8_t c[300];

	return send_bin(name, c, ss_binary_from_hexstr(c, sizeof(c), hex));
}

static uint16_t auth_3g(const char *name, uint64_t seq, bool bad_mac)
{
	uint8_t cmd[5 + 34] = { 0x00, 0x88, 0x00, 0x81, 34, 16 };
	const uint8_t amf[2] = { 0x80, 0x00 };
	uint8_t sqn[6], ak[6], mac[8];
	uint64_t v = seq << 5;
	unsigned int i;

	for (i = 0; i < 6; i++)
		sqn[i] = (uint8_t)(v >> (8 * (5 - i)));
	assert(ss_tuak_f1(topc, k, &params, rand_, sqn, amf, mac, NULL) == 0);
	assert(ss_tuak_f2345(topc, k, &params, rand_, NULL, NULL, NULL, ak, NULL) == 0);
	if (bad_mac)
		mac[7] ^= 1;
	memcpy(cmd + 6, rand_, 16);
	cmd[22] = 16;
	for (i = 0; i < 6; i++)
		cmd[23 + i] = sqn[i] ^ ak[i];
	memcpy(cmd + 29, amf, 2);
	memcpy(cmd + 31, mac, 8);
	return send_bin(name, cmd, sizeof(cmd));
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_binary_from_hexstr(k, sizeof(k), "abababababababababababababababab");
	ss_binary_from_hexstr(topc, sizeof(topc), "bd04d9530e87513c5d837ac2ad954623a8e2330c115305a73eb45d1f40cccbff");
	ss_binary_from_hexstr(rand_, sizeof(rand_), "42424242424242424242424242424242");

	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	assert(send("VERIFY ADM", "0020000a0831323334ffffffff") == 0x9000);
	assert(send("SELECT A001", "00a4000402a001") == 0x9000);
	assert(send("UPDATE BINARY byte 34 = 01 (Tuak)", "00d6002101"
							 "01") == 0x9000);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);

	printf("== 3G context: RES, CK, IK of TS 35.232 test set 1\n");
	assert(auth_3g("AUTHENTICATE", 1, false) == 0x9000);
	assert(rsp_len == 1 + 5 + 17 + 17 + 9 && rsp[0] == 0xdb);
	assert(memcmp(rsp + 2, "\x65\x7a\xcd\x64", 4) == 0);
	assert(memcmp(rsp + 7, "\xd7\x1a\x1e\x5c\x6c\xaf\xfe\x98\x6a\x26\xf7\x83\xe5\xc7\x8b\xe1", 16) == 0);
	assert(memcmp(rsp + 24, "\xbe\x84\x9f\xa2\x56\x4f\x86\x9a\xec\xee\x6f\x62\xd4\x33\x7e\x72", 16) == 0);
	assert(auth_3g("replay", 1, false) == 0x9000 && rsp[0] == 0xdc && rsp_len == 16);
	assert(auth_3g("wrong MAC", 2, true) == 0x9862);

	printf("== GSM context: SRES = RES, Kc = c3(CK, IK)\n");
	assert(send("AUTHENTICATE GSM", "008800801110"
					"42424242424242424242424242424242") == 0x9000);
	assert(memcmp(rsp + 1, "\x65\x7a\xcd\x64", 4) == 0);

	printf("== TOP instead of TOPc\n");
	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	assert(send("SELECT A00B", "00a4000402a00b") == 0x9000);
	assert(send("UPDATE BINARY: flag 01, TOP 55..55",
		    "00d6000024"
		    "01100401"
		    "5555555555555555555555555555555555555555555555555555555555555555") == 0x9000);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(auth_3g("AUTHENTICATE", 2, false) == 0x9000 && rsp[0] == 0xdb);

	printf("== unusable lengths\n");
	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	assert(send("SELECT A00B", "00a4000402a00b") == 0x9000);
	assert(send("UPDATE BINARY: RES length 32", "00d600020120") == 0x9000);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(auth_3g("AUTHENTICATE", 3, false) == 0x6f00);

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
