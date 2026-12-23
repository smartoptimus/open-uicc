/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The ATR and the PPS exchange (ISO/IEC 7816-3 8, 9; TS 102 221 6.3, 6.4):
 *
 * - the default ATR, byte by byte as docs/configuration.md gives it,
 * - interface bytes from EF 3F00/A016: TA1 '96' (Fi 512, Di 32) with T=0
 *   and T=15, then T=0 alone (no TCK), then T=0, T=1 and T=15 with the
 *   first TB after T=15, 'FF' padding, an 'FF' that is an interface byte,
 *   and contents that are not valid (the default is used),
 * - PPS: (Fi, Di) of TA1, the (512, 8) and (512, 16) of TS 102 221, a Di
 *   above that of TA1 (PPS1 left out of the response), a protocol not
 *   offered, a wrong PCK, PPS2 with and without the TB of T=15, PPS3.
 *
 * The expected values are written out here by hand from the standards.
 */

#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/fs.h"

extern uint32_t ss_log_mask;

static struct ss_context *ctx;

/* EF A016 with the given content (created the first time) */
static void set_a016(const char *hex)
{
	uint8_t data[32];
	size_t n = ss_binary_from_hexstr(data, sizeof(data), hex);
	struct ss_list path;

	ss_fs_init(&path);
	if (ss_fs_select(&path, 0xa016) < 0) {
		static const uint8_t fcp[] = { 0x62, 0x16, 0x82, 0x02, 0x41, 0x21, 0x83, 0x02, 0xa0, 0x16, 0x8a, 0x01,
					       0x05, 0x8b, 0x03, 0x2f, 0x06, 0x06, 0x80, 0x02, 0x00, 0x08, 0x88, 0x00 };

		ss_path_reset(&path);
		ss_fs_init(&path);
		assert(ss_fs_create(&path, fcp, sizeof(fcp)) == 0);
		ss_path_reset(&path);
		ss_fs_init(&path);
		assert(ss_fs_select(&path, 0xa016) == 0);
	}
	memset(data + n, 0xff, 8 - n);
	assert(ss_storage_write_file(&path, data, 0, 8) == 0);
	ss_path_reset(&path);
}

static void atr(const char *name, const char *want_prefix)
{
	uint8_t a[40], want[40];
	size_t n = ss_atr(ctx, a, sizeof(a)), wn = ss_binary_from_hexstr(want, sizeof(want), want_prefix);

	/* the card capabilities after '73 FE 21' depend on the build (logical
	 * channels), so does the TCK: only the beginning is printed */
	printf("%s: %s... (%zu bytes)\n", name, want_prefix, n);
	if (n < wn || memcmp(a, want, wn)) {
		printf("  want %s...\n", want_prefix);
		assert(0);
	}
}

/* TCK: the ATR's bytes from T0 to TCK give 0 */
static void tck_ok(void)
{
	uint8_t a[40], x = 0;
	size_t n = ss_atr(ctx, a, sizeof(a)), i;

	for (i = 1; i < n; i++)
		x ^= a[i];
	assert(x == 0);
}

static void pps(const char *name, const char *req_hex, const char *want_hex, uint8_t want_fidi)
{
	uint8_t req[8], rsp[8], want[8], fidi;
	size_t rn = ss_binary_from_hexstr(req, sizeof(req), req_hex),
	       wn = ss_binary_from_hexstr(want, sizeof(want), want_hex);
	size_t n = ss_pps(ctx, req, rn, rsp, sizeof(rsp), &fidi);

	printf("PPS %s: %s -> %s, FiDi %02x\n", name, req_hex, n ? ss_hexdump(rsp, n) : "(no answer)", fidi);
	assert(n == wn && !memcmp(rsp, want, n) && fidi == want_fidi);
}

int main(void)
{
	uint8_t a[40];
	size_t n;

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);

	printf("== default\n");
	/* TS, T0 '9F' (TA1, TD1; 15 historical bytes), TA1 '01', TD1 '80',
	 * TD2 '1F', TA3 '87', then the historical bytes */
	atr("ATR", "3b9f01801f878031e073fe21");
	n = ss_atr(ctx, a, sizeof(a));
	assert(n == 22);
	tck_ok();
	pps("default speed, T=0", "ff00ff", "ff00ff", 0x11);
	pps("(372, 1) in PPS1", "ff1011fe", "ff1011fe", 0x11);
	pps("(512, 16) of TS 102 221", "ff10957a", "ff10957a", 0x95);
	pps("(512, 32) beyond TA1", "ff109679", "ff00ff", 0x11);
	pps("T=1 not offered", "ff01fe", "", 0x11);
	pps("wrong PCK", "ff109500", "", 0x11);
	pps("PPS2 without the TB of T=15", "ff2000df", "", 0x11);
	pps("not a PPS request", "fe00fe", "", 0x11);

	printf("== EF A016: TA1 '96', T=0 and T=15\n");
	set_a016("9096801f87");
	atr("ATR", "3b9f96801f878031e073fe21");
	tck_ok();
	pps("(512, 32) of TA1", "ff109679", "ff109679", 0x96);
	pps("(512, 8) of TS 102 221", "ff10947b", "ff10947b", 0x94);
	pps("(512, 64) beyond TA1", "ff109778", "ff00ff", 0x11);
	pps("PPS3 is not echoed", "ff50960039", "ff109679", 0x96);

	printf("== EF A016: T=0 alone, no TCK\n");
	set_a016("8000");
	atr("ATR", "3b8f008031e073fe21");
	n = ss_atr(ctx, a, sizeof(a));
	/* 2 + TD1 + 15 historical bytes, no TCK */
	assert(n == 18);
	pps("T=0", "ff00ff", "ff00ff", 0x11);

	printf("== EF A016: T=0, T=1, T=15 with TB3 '80' (low impedance drivers absent)\n");
	/* Y1 9: TA1 '13' (Fi 372, Di 4), TD1 '80': TD2 '81' T=1, TD3 '3F'
	 * T=15 with TA4 '87', TB4 '80' */
	set_a016("901380813f8780");
	atr("ATR", "3b9f1380813f8780");
	tck_ok();
	pps("T=1", "ff01fe", "ff01fe", 0x11);
	pps("PPS2 '80'", "ff20805f", "ff20805f", 0x11);
	pps("PPS2 '40' not in the TB", "ff20409f", "", 0x11);

	printf("== EF A016: an interface byte 'FF' before the padding\n");
	/* Y1 1: TA1 'FF' (RFU Fi, Di); the padding after it */
	set_a016("10ff");
	atr("ATR", "3b1fff8031e0");

	printf("== EF A016: not valid\n");
	/* TD1 announces TD2, which is missing */
	set_a016("9001ff");
	atr("ATR, indicators without their bytes", "3b9f01801f87");
	/* low nibble of byte 1 not 0 */
	set_a016("9196801f87");
	atr("ATR, byte 1 not a Y1", "3b9f01801f87");

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
