/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The Controlling Authority Security Domain and Scenario #2.B of
 * GlobalPlatform Card Specification v2.3 Amendment A v1.2 (TS 102 226 10.3;
 * gp_casd.c, gp_isd.c):
 *
 * - the CASD installed only with its own AIDs, once, before the card is
 *   SECURED; its own SCP03 key set from the ISD,
 * - SK.CASD.CT in the CRT format, a value over two STORE DATA commands,
 *   the certificate store, DGI '0070'; GET DATA '66' with the CASD
 *   Capability Information of the key, '7F21' (also with extended length),
 * - an Application Provider Security Domain with temporary keys: GET DATA
 *   'BF30' (Forwarded CASD Data), DGI '00A6' and '8010' in its own secure
 *   channel session with RSA-1024 (RSAES-PKCS1-v1_5) and RSA-2048
 *   (RSAES-OAEP), the new key set for the temporary one, SCP03 and SCP02
 *   key sets, the errors,
 * - the CASD deleted.
 *
 * The commands and the answers come from gen_vectors.py; the card's random
 * values from the ss_utils_random() below, which gen_vectors.py knows. The
 * step 'lc:<state>' writes the card life cycle state (EF A006) as a card
 * before issuance has it.
 */

#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/utils.h>
#include "uicc/applet.h"
#include "uicc/fs.h"
#include "vectors.h"

extern uint32_t ss_log_mask;

/* call n (from 1): the bytes n0 n1 n2 ... */
int ss_utils_random(uint8_t *buf, size_t len)
{
	static unsigned int calls;

	calls++;
	for (size_t i = 0; i < len; i++)
		buf[i] = (uint8_t)((calls << 4) | (i & 0x0f));
	return 0;
}

/* the card life cycle state in EF A006 */
static void lifecycle_set(uint8_t state)
{
	uint8_t rec[4] = { state, 0xFF, 0xFF, 0xFF };
	struct ss_list path;

	ss_fs_init(&path);
	assert(ss_fs_select(&path, SS_GP_CARD_FID) >= 0);
	assert(ss_fs_write_file_record(&path, 1, rec, sizeof(rec)) >= 0);
	ss_path_reset(&path);
	assert(ss_gp_card_lifecycle() == state);
}

int main(void)
{
	static uint8_t cmd[600], rsp[1200], want[1200];
	struct ss_context *ctx;

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
		const struct step *s = &steps[i];
		size_t len, n, want_len;

		if (strncmp(s->apdu, "lc:", 3) == 0) {
			uint8_t state;

			assert(ss_binary_from_hexstr(&state, 1, s->apdu + 3) == 1);
			lifecycle_set(state);
			printf("%s\n", s->name);
			continue;
		}
		len = ss_binary_from_hexstr(cmd, sizeof(cmd), s->apdu);
		n = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
		assert(n >= 2);
		printf("%s: %02x%02x\n", s->name, rsp[n - 2], rsp[n - 1]);
		want_len = ss_binary_from_hexstr(want, sizeof(want), s->rsp);
		if (n != want_len || memcmp(rsp, want, n) != 0) {
			printf("  want %s\n", s->rsp);
			printf("  got  %s\n", ss_hexdump(rsp, n));
			assert(0);
		}
	}
	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
