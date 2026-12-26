/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Access Rule Application of the test profile (GlobalPlatform Secure
 * Element Access Control v1.1, ara.c):
 *
 * - the device interface on logical channels: GET DATA [Config] only right
 *   after SELECT, [Refresh tag], [All] with [Next] in parts, [Specific],
 *   '6984' when the rules change during a retrieval, '6A88' without rules,
 * - the remote interface: INSTALL [for personalization] and STORE DATA in
 *   an SCP02 session of the ISD: Command-Store-REF-AR-DO (overwrite of
 *   table 5-3, an unknown data object left out with '6382', wrong codings),
 *   a REF-AR-DO over several STORE DATA commands and with Block-DO over two
 *   sessions, Command-Delete in its four forms, Command-Update-Refresh-Tag,
 *   Command-Get, Get-All and Get-Next with and without Block-DO,
 *   Get-Device-Config with two enforcers,
 * - ARA-Cs: STORE DATA refused until registered, Command-Register-Client-
 *   AIDs, Get-Client-AIDs, conflict of the same REF-DO in two ARAs ('6A89'),
 *   the consolidated rules of GET DATA [All], STORE DATA on the channel of
 *   an ARA-C installed with parameter '01', DELETE of an ARA-C,
 * - the rules and the refresh tag after a card reset,
 * - Access Rule Files in a PKCS#15 DF made with ADM: found by DF name and
 *   through EF.DIR, their rules combined with those of the ARAs, the
 *   attributes left out filled in (table G-2), the refresh tag of the ACMF,
 *   '6984' when an ACCF changes during a retrieval, '6F00' for a wrong
 *   coding or a PKCS#15 DF that EF.DIR names and is not there, an ARA-M
 *   installed with parameter '02' that does not read them.
 *
 * The commands and the answers come from gen_vectors.py; the card's random
 * values from the ss_utils_random() below, which gen_vectors.py knows.
 */

#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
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

int main(void)
{
	struct ss_context *ctx;
	uint8_t cmd[300], rsp[300], want[300];

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
		const struct step *s = &steps[i];
		size_t len, n, want_len;

		if (strcmp(s->apdu, "reset") == 0) {
			ss_reset(ctx);
			printf("card reset\n");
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
