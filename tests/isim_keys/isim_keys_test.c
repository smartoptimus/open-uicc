/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * K and OPc of the ISIM apart from the USIM's: with 3F00/A012 (the layout
 * of A001) the ISIM authenticates with its own keys, with 3F00/A013 also
 * with its own SQN (SEQ_MS of each IND, then the delta). The vector is
 * test set 1 of 3GPP TS 35.207 (K 465B..., OPc CD63..., SQN FF9BB4D0B607,
 * AMF B9B9), checked against another MILENAGE implementation: the ISIM
 * gives its RES, CK and IK; the USIM, with the K of A001, finds the MAC
 * wrong; the same vector again is a synchronisation failure of the ISIM.
 * The files are provisioned here; the profile has none.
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

/* A transparent internal EF of the MF with content */
static void provision(uint16_t fid, uint8_t arr_rec, const uint8_t *data, size_t len)
{
	uint8_t fcp[] = {
		0x62, 0x16, 0x82, 0x02, 0x41, 0x21,    0x83, 0x02, (uint8_t)(fid >> 8), (uint8_t)fid, 0x8a, 0x01,
		0x05, 0x8b, 0x03, 0x2f, 0x06, arr_rec, 0x80, 0x02, (uint8_t)(len >> 8), (uint8_t)len, 0x88, 0x00
	};
	struct ss_list path;

	ss_fs_init(&path);
	assert(ss_fs_select(&path, 0x3f00) == 0);
	assert(ss_fs_create(&path, fcp, sizeof(fcp)) == 0);
	assert(ss_fs_select(&path, fid) == 0);
	assert(ss_storage_write_file(&path, data, 0, len) == 0);
	ss_path_reset(&path);
}

int main(void)
{
	/* K, OPc, OPc flag, MILENAGE */
	static const uint8_t keys[] = { 0x46, 0x5b, 0x5c, 0xe8, 0xb1, 0x99, 0xb4, 0x9f, 0xaa, 0x5f, 0x0a, 0x2e,
					0xe2, 0x38, 0xa6, 0xbc, 0xcd, 0x63, 0xcb, 0x71, 0x95, 0x4a, 0x9f, 0x4e,
					0x48, 0xa5, 0x99, 0x4e, 0x37, 0xa0, 0x2b, 0xaf, 0x00, 0x00 };
	static const char auth[] = "0088008122 10 23553cbe9637a89d218ae64dae47bf35 10 55f328b43577b9b94a9ffac354dfafb3";
	static const char want[] =
		"db08a54211d5e3ba50bf10b40ba9a3c58b2a05bbf0d987b21bf8cb10f769bcd751044604127672711c6d3441";
	uint8_t seq[33 * 8], w[64];

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	/* SEQ_MS 0 for every IND; delta as large as the SQN allows */
	memset(seq, 0, sizeof(seq));
	memset(seq + 32 * 8 + 2, 0xff, 6);
	provision(0xa012, 0x07, keys, sizeof(keys));
	provision(0xa013, 0x06, seq, sizeof(seq));

	assert(send("SELECT ISIM", "00a4040c07a0000000871004") == 0x9000);
	assert(send("AUTHENTICATE (IMS AKA, keys of A012)", auth) == 0x9000);
	assert(rsp_len == ss_binary_from_hexstr(w, sizeof(w), want) && memcmp(rsp, w, rsp_len) == 0);
	assert(send("AUTHENTICATE with the same vector (SQN of A013)", auth) == 0x9000);
	assert(rsp_len == 16 && rsp[0] == 0xdc && rsp[1] == 0x0e);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("AUTHENTICATE on the USIM (K of A001)", auth) == 0x9862);

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
