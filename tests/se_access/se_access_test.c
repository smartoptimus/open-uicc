/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Access rules referenced by SE ID (TS 102 221 9.2.7 table 9.0c, 9.3.1
 * tables 9.0d and 9.1): an FCP with '8B' = EF.ARR FID followed by pairs of
 * SE ID and record number. The rule follows the security environment of
 * the channel, also when PIN 1 is enabled or disabled while the file stays
 * selected:
 *
 * - an EF of ADF.USIM: SE00 record 1 (READ ALWAYS), SE01 record 4 (READ
 *   PIN 1); the application PIN of the active USIM decides the SE;
 * - an EF of the MF: SE00 record 3 (READ ALWAYS), SE01 record 6 (READ
 *   ADM); without an active application every application PIN counts;
 * - an EF with a rule for SE01 only: refused in SE00.
 *
 * The EFs are provisioned here; the profile has none.
 */

#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/context.h"
#include "src/softsim/uicc/fs.h"

extern uint32_t ss_log_mask;

static struct ss_context *ctx;

static uint16_t send(const char *name, const char *hex)
{
	uint8_t cmd[300], rsp[300];
	char compact[700];
	size_t len = 0, n;
	uint16_t sw;

	for (; *hex && len + 1 < sizeof(compact); hex++) {
		if (*hex != ' ')
			compact[len++] = *hex;
	}
	compact[len] = 0;
	len = ss_binary_from_hexstr(cmd, sizeof(cmd), compact);
	n = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
	assert(n >= 2);
	n -= 2;
	sw = (uint16_t)(rsp[n] << 8 | rsp[n + 1]);
	printf("%s: %04x %s\n", name, sw, ss_hexdump(rsp, n));
	return sw;
}

/* A transparent EF of 4 bytes with the given '8B' value */
static void provision(uint32_t df, uint16_t fid, const uint8_t *ref, size_t ref_len)
{
	uint8_t fcp[64];
	struct ss_list path;
	size_t n = 0;

	fcp[n++] = 0x62;
	n++;
	memcpy(fcp + n, "\x82\x02\x41\x21\x83\x02", 6);
	n += 6;
	fcp[n++] = (uint8_t)(fid >> 8);
	fcp[n++] = (uint8_t)fid;
	memcpy(fcp + n, "\x8a\x01\x05\x8b", 4);
	n += 4;
	fcp[n++] = (uint8_t)ref_len;
	memcpy(fcp + n, ref, ref_len);
	n += ref_len;
	memcpy(fcp + n, "\x80\x02\x00\x04\x88\x00", 6);
	n += 6;
	fcp[1] = (uint8_t)(n - 2);
	ss_fs_init(&path);
	assert(ss_fs_select(&path, 0x3f00) == 0);
	if (df != 0x3f00)
		assert(ss_fs_select(&path, df) == 0);
	assert(ss_fs_create(&path, fcp, n) == 0);
	ss_path_reset(&path);
}

int main(void)
{
	static const uint8_t usim_ref[] = { 0x6f, 0x06, 0x00, 0x01, 0x01, 0x04 };
	static const uint8_t se01_only[] = { 0x6f, 0x06, 0x01, 0x04 };
	static const uint8_t mf_ref[] = { 0x2f, 0x06, 0x00, 0x03, 0x01, 0x06 };

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	provision(0x7ff0, 0x6ffa, usim_ref, sizeof(usim_ref));
	provision(0x7ff0, 0x6ffb, se01_only, sizeof(se01_only));
	provision(0x3f00, 0x2ffa, mf_ref, sizeof(mf_ref));

	printf("== MF, no active application, PIN 1 disabled: SE00\n");
	assert(send("SELECT 2FFA", "00a4000c022ffa") == 0x9000);
	assert(send("READ BINARY (ALWAYS)", "00b0000004") == 0x9000);

	printf("== ADF.USIM, PIN 1 disabled: SE00\n");
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("SELECT 6FFA", "00a4000c026ffa") == 0x9000);
	assert(send("READ BINARY (ALWAYS)", "00b0000004") == 0x9000);
	printf("== PIN 1 enabled: SE01, the same file stays selected\n");
	assert(send("ENABLE PIN 1", "0028000108 31323334ffffffff") == 0x9000);
	assert(send("READ BINARY (PIN 1)", "00b0000004") == 0x6982);
	assert(send("VERIFY PIN 1", "0020000108 31323334ffffffff") == 0x9000);
	assert(send("READ BINARY", "00b0000004") == 0x9000);
	printf("== an EF with a rule for SE01 only\n");
	assert(send("SELECT 6FFB", "00a4000c026ffb") == 0x9000);
	assert(send("READ BINARY (PIN 1 verified)", "00b0000004") == 0x9000);

	printf("== MF with PIN 1 enabled: SE01 (READ ADM)\n");
	assert(send("SELECT MF", "00a4000c023f00") == 0x9000);
	ss_reset(ctx);
	assert(send("SELECT 2FFA", "00a4000c022ffa") == 0x9000);
	assert(send("READ BINARY (ADM)", "00b0000004") == 0x6982);

	printf("== PIN 1 disabled again: SE00\n");
	assert(send("VERIFY PIN 1", "0020000108 31323334ffffffff") == 0x9000);
	assert(send("DISABLE PIN 1", "0026000108 31323334ffffffff") == 0x9000);
	assert(send("READ BINARY 2FFA (ALWAYS)", "00b0000004") == 0x9000);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("SELECT 6FFB", "00a4000c026ffb") == 0x9000);
	assert(send("READ BINARY (no rule for SE00)", "00b0000004") == 0x6982);

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
