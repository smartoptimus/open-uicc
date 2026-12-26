/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The card's own BIP channel for remote management (bip.c, cattp.c,
 * uicc_remote_cmd.c), as a terminal and an OTA server see it:
 *
 * - PUSH of ETSI TS 102 226 9 in an SMS-PP DOWNLOAD: OPEN CHANNEL for UDP,
 *   a CAT_TP link (TS 102 127: SYN with the identification, SYN/ACK, ACK),
 *   the script waiting for them, its response packet by SEND SHORT MESSAGE;
 * - a command packet on the link (TS 102 225 6) and its response packet in
 *   an ACK PDU, TIMER MANAGEMENT and the PDU again at TIMER EXPIRATION, the
 *   peer's ACK, a NUL PDU, a duplicate, a wrong checksum, RST and CLOSE
 *   CHANNEL;
 * - PUSH for a TCP connection and the identification packet with the PoR
 *   announced by '0B', a command packet over two RECEIVE DATA, two in one,
 *   the link dropped;
 * - PUSH refused at once, without a channel, OPEN CHANNEL failing with its
 *   Result TLV in the response packet, a card reset while a script waits.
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
	ss_log_mask = 0;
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
