/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Secure Channel Protocol '11' (GlobalPlatform Card Specification v2.3
 * Amendment F v1.4; gp_scp11.c, gp_isd.c) as an off-card entity sees it:
 *
 * - the "i" of SCP11 in the card recognition data, the keys (PUT KEY of
 *   PK.CA-KLOC.ECDSA and SK.SD.ECKA on P-256) in the key information
 *   template, the certificate store, CA identifiers and the allowlist
 *   (STORE DATA in the BER-TLV format, GET DATA 'BF21', 'FF33', 'FF34',
 *   '0083'),
 * - SCP11b (INTERNAL AUTHENTICATE) and SCP11a (PERFORM SECURITY OPERATION
 *   with one certificate or a chain, MUTUAL AUTHENTICATE): the ephemeral
 *   key of the card, the receipt, the session keys, secure messaging of
 *   SCP03 with the receipt as the first MAC chaining value, the Security
 *   Level AUTHENTICATED for the owner and ANY_AUTHENTICATED for another OCE,
 *   card content management only when AUTHENTICATED, PUT KEY under the
 *   S-DEK,
 * - the errors of the commands, the allowlist and the certificate checks,
 * - the SecureChannel of an application (processSecurity()) whose owner is
 *   the Application Provider Identifier of its INSTALL [for install],
 * - DELETE [key] and what is linked to a key going with it.
 *
 * The commands and the answers come from gen_vectors.py; the card's random
 * values from the ss_utils_random() below, which gen_vectors.py knows.
 */

#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "uicc/applet.h"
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

static size_t aid_of(const char *arg, uint8_t *aid, const char **rest)
{
	const char *colon = strchr(arg, ':');
	char hex[40];

	if (!colon)
		colon = arg + strlen(arg);
	assert((size_t)(colon - arg) < sizeof(hex));
	memcpy(hex, arg, (size_t)(colon - arg));
	hex[colon - arg] = '\0';
	*rest = *colon ? colon + 1 : colon;
	return ss_binary_from_hexstr(aid, 16, hex);
}

/* 'sc:<AID>:<command>': the SecureChannel of the application on channel 0 */
static size_t sc_command(const char *arg, uint8_t *rsp, size_t max)
{
	uint8_t aid[16], cmd[300];
	const char *rest;
	size_t aid_len, len, n = 0;
	uint16_t sw;

	aid_len = aid_of(arg, aid, &rest);
	len = ss_binary_from_hexstr(cmd, sizeof(cmd), rest);
	sw = ss_gp_sc_process(0, aid, aid_len, cmd, len, rsp, max - 2, &n);
	rsp[n++] = sw >> 8;
	rsp[n++] = sw & 0xFF;
	return n;
}

int main(void)
{
	struct ss_context *ctx;
	uint8_t cmd[300], rsp[1100], want[1100];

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
		if (strcmp(s->apdu, "sc-end") == 0) {
			ss_gp_sc_end(0);
			printf("%s\n", s->name);
			continue;
		}
		if (strncmp(s->apdu, "sc-level:", 9) == 0) {
			/* 'sc-level:<AID>': the Current Security Level of its
			 * session, then '9000' */
			uint8_t aid[16];
			const char *rest;
			size_t aid_len = aid_of(s->apdu + 9, aid, &rest);

			rsp[0] = ss_gp_sc_level(0, aid, aid_len);
			rsp[1] = 0x90;
			rsp[2] = 0x00;
			n = 3;
		} else if (strncmp(s->apdu, "sc:", 3) == 0) {
			n = sc_command(s->apdu + 3, rsp, sizeof(rsp));
		} else {
			len = ss_binary_from_hexstr(cmd, sizeof(cmd), s->apdu);
			n = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
			/* '61xx': the rest by GET RESPONSE, as a terminal does
			 * (ISO/IEC 7816-4; GP 11.1.5.2) */
			while (n >= 2 && rsp[n - 2] == 0x61) {
				uint8_t get[5] = { cmd[0] & 0x03, 0xC0, 0x00, 0x00, rsp[n - 1] };

				n -= 2;
				len = sizeof(get);
				n += ss_application_apdu_transact(ctx, rsp + n, sizeof(rsp) - n, get, &len);
			}
		}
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
