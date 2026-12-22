/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * REFRESH from the inside (the command flows are in tests/scripts/
 * refresh.apdu): changed files are put into the context's list directly, as
 * remote file management does.
 *
 * - The file list (fs_chg.c): '3Fxx' FIDs other than the MF inside a path,
 *   the same file twice, a path deeper than a packed path holds, a list with
 *   no terminator.
 * - A file change notification fits 255 bytes: up to 39 files of 6 byte
 *   paths under the ADF; with more the card asks for NAA initialization and
 *   full file change notification (mode '00', TS 102 223 6.4.7) instead.
 * - A random mix of changes, STATUS, FETCH, TERMINAL RESPONSEs of all kinds,
 *   polls and resets, from fixed seeds: after each round, answering what is
 *   announced must leave the card quiet, with nothing pending and the
 *   proactive channel free.
 */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/context.h"
#include "src/softsim/uicc/fs_chg.h"
#include "src/softsim/uicc/proactive.h"
#include "src/softsim/uicc/uicc_refresh.h"

extern uint32_t ss_log_mask;

static uint8_t rsp[300];
static size_t rsp_len;

static uint16_t apdu(struct ss_context *ctx, const char *hex)
{
	uint8_t cmd[300];
	size_t len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);

	rsp_len = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
	assert(rsp_len >= 2);
	rsp_len -= 2;
	return (uint16_t)(rsp[rsp_len] << 8 | rsp[rsp_len + 1]);
}

static struct ss_context *card(void)
{
	struct ss_context *ctx = ss_new_ctx();

	assert(ctx);
	ss_reset(ctx);
	ss_log_mask = 0;
	assert(apdu(ctx, "8010000014ffffffffffffffffffffffffffffffffffffffff") == 0x9000);
	return ctx;
}

/* n changed EFs 6F80.. under the ADF: 3F00 7FFF 6Fxx each */
static void changes(struct ss_context *ctx, unsigned int n, unsigned int first)
{
	uint8_t *l = ctx->fs_chg_filelist;
	unsigned int i;

	assert(n < 100);
	l[0] = (uint8_t)n;
	for (i = 0; i < n; i++) {
		uint8_t *p = l + 1 + 6 * i;

		p[0] = 0x3f;
		p[1] = 0x00;
		p[2] = 0x7f;
		p[3] = 0xff;
		p[4] = 0x6f;
		p[5] = (uint8_t)(first + i);
	}
	l[1 + 6 * n] = 0x3f;
	l[2 + 6 * n] = 0x00;
}

/* STATUS after a poll, as a terminal does when idle */
static uint16_t idle(struct ss_context *ctx)
{
	ss_poll(ctx);
	return apdu(ctx, "80f2000c00");
}

static uint16_t fetch(struct ss_context *ctx, uint16_t sw)
{
	char cmd[16];

	snprintf(cmd, sizeof(cmd), "80120000%02x", sw & 0xff);
	return apdu(ctx, cmd);
}

/* the command type of a fetched command, after 'D0' and its length */
static uint8_t fetched_type(void)
{
	size_t o = rsp[1] == 0x81 ? 3 : 2;

	assert(rsp_len > o + 4 && rsp[0] == 0xd0 && (rsp[o] & 0x7f) == 0x01);
	return rsp[o + 3];
}

static void answer_ok(struct ss_context *ctx)
{
	char tr[64];
	size_t o = rsp[1] == 0x81 ? 3 : 2;

	snprintf(tr, sizeof(tr), "801400000c810301%02x%02x82028281830100", rsp[o + 3], rsp[o + 4]);
	apdu(ctx, tr);
}

static int add_path(uint8_t *list, const uint32_t *fids, size_t n)
{
	struct ss_file files[16];
	struct ss_list path;
	size_t i;

	memset(files, 0, sizeof(files));
	ss_list_init(&path);
	for (i = 0; i < n; i++) {
		files[i].fid = fids[i];
		ss_list_put(&path, &files[i].list);
	}
	return ss_fs_chg_add(list, &path);
}

static void test_fs_chg(void)
{
	static const uint32_t in_3f20[] = { 0x3f00, 0x3f20, 0x6f07 };
	static const uint32_t iccid[] = { 0x3f00, 0x2fe2 };
	uint32_t deep[16];
	uint8_t *list = calloc(1, SS_FS_CHG_BUF_SIZE);
	size_t n;
	int len, i, rc;

	printf("== REFRESH file list\n");
	assert(list);
	/* '3F20' inside a path does not end it */
	assert(add_path(list, in_3f20, 3) == 0);
	assert(add_path(list, iccid, 2) == 0);
	len = ss_fs_chg_len(list);
	printf("2 files: ");
	for (i = 0; i < len; i++)
		printf("%02x", list[i]);
	printf("\n");
	assert(len == 1 + 6 + 4 && list[0] == 2);
	assert(!memcmp(list + 1, "\x3f\x00\x3f\x20\x6f\x07\x3f\x00\x2f\xe2", 10));
	/* the same file again: listed once */
	assert(add_path(list, iccid, 2) == 0 && ss_fs_chg_len(list) == len);

	/* paths one FID deeper each time: those that do not fit with their
	 * terminator are refused */
	for (n = 1; n < 16; n++) {
		memset(list, 0, SS_FS_CHG_BUF_SIZE);
		deep[0] = 0x3f00;
		for (i = 1; i < (int)n; i++)
			deep[i] = 0x7f00 + (uint32_t)i;
		rc = add_path(list, deep, n);
		assert((2 * n + 2 <= SS_FS_CHG_PATH_MAXLEN) ? rc == 0 : rc < 0);
	}
	printf("paths up to %d FIDs accepted\n", (SS_FS_CHG_PATH_MAXLEN - 2) / 2);

	/* a list whose path never ends: refused, not read past the end */
	memset(list, 0x6f, SS_FS_CHG_BUF_SIZE);
	list[0] = 1;
	list[1] = 0x3f;
	list[2] = 0x00;
	assert(ss_fs_chg_len(list) < 0);
	assert(add_path(list, iccid, 2) < 0);
	printf("a list with no terminator: refused\n");
	free(list);
}

static void long_lists(void)
{
	static const unsigned int counts[] = { 1, 38, 39, 40, 60, 99 };
	size_t i, o;

	printf("== long lists\n");
	for (i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
		struct ss_context *ctx = card();
		uint16_t sw;
		uint8_t mode;

		changes(ctx, counts[i], 0x80);
		sw = idle(ctx);
		assert((sw >> 8) == 0x91);
		assert(fetch(ctx, sw) == 0x9000 && fetched_type() == 0x01);
		o = rsp[1] == 0x81 ? 3 : 2;
		mode = rsp[o + 4];
		printf("%2u files: mode %02x, %zu bytes\n", counts[i], mode, rsp_len);
		/* 1 + 6 * n bytes of file list, 9 of command details and devices */
		if (counts[i] <= 39)
			assert(mode == 0x01 && rsp_len == o + 9 + 2 + 1 + 6 * counts[i] + (6 * counts[i] + 1 > 127));
		else
			assert(mode == 0x00 && rsp_len == 11);
		answer_ok(ctx);
		assert(idle(ctx) == 0x9000);
		ss_free_ctx(ctx);
	}
}

static uint32_t next(uint32_t *s)
{
	/* xorshift32 */
	*s ^= *s << 13;
	*s ^= *s >> 17;
	*s ^= *s << 5;
	return *s;
}

/* Answer everything announced until the card has been quiet long enough
 * for a fetched but unanswered command to time out and come back */
static void settle(struct ss_context *ctx)
{
	int quiet = 0, rounds = 0;

	while (quiet < 35) {
		uint16_t sw = idle(ctx);

		assert(++rounds < 500);
		if ((sw >> 8) != 0x91) {
			quiet++;
			continue;
		}
		quiet = 0;
		if (fetch(ctx, sw) == 0x9000 && rsp_len)
			answer_ok(ctx);
	}
	assert(ctx->proactive.refresh_state.state == SS_REFRESH_READY);
	assert(ctx->proactive.refresh_state.retry_counter == 0);
	assert(ctx->fs_chg_filelist[0] == 0);
	assert(ss_proactive_rts(ctx));
}

static void soak(uint32_t seed)
{
	static const char *const responses[] = {
		"801400000c810301010182028281830100", /* performed */
		"801400000c810301010182028281830103", /* additional EFs read */
		"801400000d81030101018202828183022001", /* busy */
		"801400000c810301010182028281830130", /* beyond capabilities */
		"8014000009810301010182028281", /* no result */
		"8014000003810301", /* cut short */
		"801400000c810301010482028281830100", /* other command details */
	};
	struct ss_context *ctx = card();
	uint32_t s = seed;
	int i, k;

	for (i = 1; i <= 2000; i++) {
		uint16_t sw;

		switch (next(&s) % 8) {
		case 0:
			/* a change, as RFM leaves it (no announcement yet) */
			if (ctx->fs_chg_filelist[0] == 0)
				changes(ctx, 1 + next(&s) % 3, 0x80 + next(&s) % 8);
			break;
		case 1:
			apdu(ctx, "80f2000c00");
			break;
		case 2:
			sw = apdu(ctx, "80f2000c00");
			if ((sw >> 8) == 0x91)
				fetch(ctx, sw);
			break;
		case 3:
		case 4:
			apdu(ctx, responses[next(&s) % (sizeof(responses) / sizeof(responses[0]))]);
			break;
		case 5:
		case 6:
			for (k = (int)(next(&s) % 40); k >= 0; k--)
				ss_poll(ctx);
			break;
		case 7:
			ss_reset(ctx);
			assert(apdu(ctx, "8010000014ffffffffffffffffffffffffffffffffffffffff") == 0x9000);
			break;
		}
		if (i % 100 == 0)
			settle(ctx);
	}
	printf("seed %u: 2000 steps, settled every 100\n", seed);
	ss_free_ctx(ctx);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	test_fs_chg();
	long_lists();
	printf("== soak\n");
	soak(1);
	soak(0x5eed);
	soak(2026);
	printf("done\n");
	return 0;
}
