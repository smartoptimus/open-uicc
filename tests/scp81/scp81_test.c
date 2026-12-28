/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * An SCP81 administration session of the ISD (scp81.c, tls.c, bip.c,
 * uicc_remote_cmd.c, GlobalPlatform Card Specification Amendment B) as a
 * terminal and a remote administration server see it:
 *
 * - the administration session triggering parameters in an SMS-PP
 *   DOWNLOAD to TAR B20100 and the PoR, OPEN CHANNEL for TCP;
 * - TLS 1.2 with TLS_PSK_WITH_AES_128_CBC_SHA256 and the PSK TLS key set of
 *   KVN 40, HTTP POST, a remote APDU string and its response string, 204,
 *   close_notify, CLOSE CHANNEL;
 * - TLS_PSK_WITH_NULL_SHA256 with a PSK identity hint, a script in the
 *   chunked transfer coding for an unknown targeted application;
 * - a wrong server Finished: a fatal alert and the channel closed;
 * - a trigger without the security parameters: the PoR only;
 * - the ISD's administration session parameters by STORE DATA and GET DATA
 *   '0085' over SMS, a trigger with only the connection parameters;
 * - PUT KEY of the PSK TLS key set in a session, a session with the new PSK;
 * - retries: OPEN CHANNEL failing, opened again; the link dropped, TIMER
 *   MANAGEMENT with the retry waiting delay, at TIMER EXPIRATION a new
 *   channel and handshake, the last request with X-Admin-Resume;
 * - PSK TLS keys: PUT KEY over SMS (a new key set, a PSK alone), the ISD's
 *   parameters in two STORE DATA commands, PUT KEY under a Triple DES DEK
 *   and STORE DATA of a PSK in sessions, sessions with the new PSKs;
 * - TLS: the ServerHello's extensions checked, record lengths;
 * - targeted security domains: command sessions of each kind of target.
 *
 * live.py with scp81_live.c runs sessions against OpenSSL instead.
 *
 * The commands and answers come from gen_vectors.py; the card's random
 * values from the ss_utils_random() below, which gen_vectors.py knows.
 */

#undef NDEBUG
#include <assert.h>
#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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

/* got (hex) against want: '..' first matches any bytes before the rest,
 * '??' any byte */
static bool matches(const char *got, const char *want)
{
	size_t gl = strlen(got), wl;

	if (strncmp(want, "..", 2) == 0) {
		want += 2;
		wl = strlen(want);
		if (gl < wl)
			return false;
		got += gl - wl;
		gl = wl;
	}
	wl = strlen(want);
	if (gl != wl)
		return false;
	for (size_t i = 0; i < wl; i++) {
		if (want[i] != '?' && tolower((unsigned char)want[i]) != tolower((unsigned char)got[i]))
			return false;
	}
	return true;
}

int main(void)
{
	static char hex[2 * 600 + 1];
	struct ss_context *ctx;
	uint8_t cmd[300], rsp[600];
	uint8_t last_sw2 = 0;

	setvbuf(stdout, NULL, _IONBF, 0);
	/* SCP81_LOG in the environment: the card's log */
	ss_log_mask = getenv("SCP81_LOG") ? ~0u : 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
		const struct step *s = &steps[i];
		size_t len, n;

		if (strcmp(s->apdu, "reset") == 0) {
			ss_reset(ctx);
			printf("%s\n", s->name);
			continue;
		}
		if (strcmp(s->apdu, "fetch") == 0) {
			static const uint8_t fetch[] = { 0x80, 0x12, 0x00, 0x00 };

			memcpy(cmd, fetch, sizeof(fetch));
			cmd[4] = last_sw2;
			len = 5;
		} else {
			len = ss_binary_from_hexstr(cmd, sizeof(cmd), s->apdu);
		}
		n = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
		assert(n >= 2);
		last_sw2 = rsp[n - 1];
		printf("%s: %02x%02x\n", s->name, rsp[n - 2], rsp[n - 1]);
		for (size_t k = 0; k < n; k++)
			sprintf(hex + 2 * k, "%02x", rsp[k]);
		if (!matches(hex, s->rsp)) {
			printf("  want %s\n", s->rsp);
			printf("  got  %s\n", hex);
			assert(0);
		}
	}
	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
