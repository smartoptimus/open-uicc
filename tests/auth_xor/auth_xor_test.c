/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The test algorithm of 3GPP TS 34.108 8.1.2 ("XOR") and the laboratory
 * option that leaves the SQN unchecked:
 *
 * - the ISIM with K of its own in 3F00/A012, algorithm '02' (the test
 *   algorithm), RES of 8 bytes: RES, CK and IK; the same vector again (the
 *   test USIM does not check the SQN); AMF 'FFFF', which asks for a
 *   resynchronisation: AUTS with the received SQN; a wrong MAC;
 * - the USIM with the MILENAGE keys of the profile and option bit 1 in
 *   A001: a vector, the same vector again, and an SQN far beyond the
 *   delta are all accepted.
 *
 * The expected values come from other implementations of the algorithms
 * (the Python package 'cryptography' for AES), see the comments.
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

static void expect(const char *hex)
{
	uint8_t w[64];
	size_t n = ss_binary_from_hexstr(w, sizeof(w), hex);

	assert(rsp_len == n && memcmp(rsp, w, n) == 0);
}

/* A transparent internal EF of the MF with content (made anew) */
static void provision(uint16_t fid, uint8_t arr_rec, const uint8_t *data, size_t len)
{
	uint8_t fcp[] = {
		0x62, 0x16, 0x82, 0x02, 0x41, 0x21,    0x83, 0x02, (uint8_t)(fid >> 8), (uint8_t)fid, 0x8a, 0x01,
		0x05, 0x8b, 0x03, 0x2f, 0x06, arr_rec, 0x80, 0x02, (uint8_t)(len >> 8), (uint8_t)len, 0x88, 0x00
	};
	struct ss_list path;

	ss_fs_init(&path);
	assert(ss_fs_select(&path, 0x3f00) == 0);
	ss_fs_delete_child(&path, fid);
	assert(ss_fs_create(&path, fcp, sizeof(fcp)) == 0);
	assert(ss_fs_select(&path, fid) == 0);
	assert(ss_storage_write_file(&path, data, 0, len) == 0);
	ss_path_reset(&path);
}

int main(void)
{
	/* K 00112233..., no OPc, algorithm '02', no options, RES 8 bytes */
	static const uint8_t isim_keys[] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
					     0xcc, 0xdd, 0xee, 0xff, 0,	   0,	 0,    0,    0,	   0,	 0,    0,
					     0,	   0,	 0,    0,    0,	   0,	 0,    0,    0x00, 0x02, 0x00, 0x08 };
	/* the MILENAGE keys of the profile (K 0001..., OPc 1011...), the SQN
	 * not checked */
	uint8_t usim_keys[36];
	unsigned int i;

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	for (i = 0; i < 32; i++)
		usim_keys[i] = (uint8_t)i;
	usim_keys[32] = 0x00;
	usim_keys[33] = 0x00;
	usim_keys[34] = 0x01;
	usim_keys[35] = 0x00;
	provision(0xa012, 0x07, isim_keys, sizeof(isim_keys));
	provision(0xa001, 0x07, usim_keys, sizeof(usim_keys));

	printf("== the test algorithm (ISIM, RAND 0102...10, SQN 000000000021)\n");
	assert(send("SELECT ISIM", "00a4040c07a0000000871004") == 0x9000);
	/* XDOUT = K xor RAND; AUTN = SQN xor XDOUT[3..8] || AMF ||
	 * XDOUT[0..7] xor (SQN || AMF) */
	assert(send("AUTHENTICATE, AMF 8000",
		    "0088008122 10 0102030405060708090a0b0c0d0e0f10 10 374153617fa08000011321374172e17f") == 0x9000);
	expect("db08011321374153617f101321374153617f8193a1b7c1d3e1ef011021374153617f8193a1b7c1d3e1ef0113");
	assert(send("AUTHENTICATE with the same vector",
		    "0088008122 10 0102030405060708090a0b0c0d0e0f10 10 374153617fa08000011321374172e17f") == 0x9000);
	assert(rsp_len == 44 && rsp[0] == 0xdb);
	assert(send("AUTHENTICATE, AMF FFFF (resynchronisation)",
		    "0088008122 10 0102030405060708090a0b0c0d0e0f10 10 374153617fa0ffff0113213741729e80") == 0x9000);
	expect("dc0e374153617fa0011321374172617f");
	assert(send("AUTHENTICATE with a wrong MAC",
		    "0088008122 10 0102030405060708090a0b0c0d0e0f10 10 374153617fa08000011321374172e17e") == 0x9862);

	printf("== MILENAGE with the SQN unchecked (USIM, RAND AA...)\n");
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("AUTHENTICATE, SQN 000000000020",
		    "0088008122 10 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 10 c719a4d96d1380008653b7e149c00270") == 0x9000);
	assert(rsp_len >= 10 && rsp[0] == 0xdb && memcmp(rsp + 2, "\x66\x42\x11\x74\x9e\xe5\x25\xee", 8) == 0);
	assert(send("AUTHENTICATE with the same vector",
		    "0088008122 10 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 10 c719a4d96d1380008653b7e149c00270") == 0x9000);
	assert(rsp[0] == 0xdb);
	assert(send("AUTHENTICATE, SQN 100000000000 (beyond the delta)",
		    "0088008122 10 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 10 d719a4d96d338000399783f95522d3f1") == 0x9000);
	assert(rsp[0] == 0xdb);

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
