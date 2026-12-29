/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The APDU secure channels of ETSI TS 102 484 (uicc_sc.c) as a terminal
 * sees them: Retrieve UICC Endpoints; Master SAs with a pre-agreed key of
 * a027 for the platform and for the USIM on its logical channel, without a
 * key, of another UICC_ID, the key gone after its Master SAs; Connection
 * SAs with AES and CMAC, Triple DES with three keys and the retail MAC,
 * with two keys and CRC32, their limit; Start Secure Channel with a wrong
 * SSCMAC; the commands refused outside the channel ('6989'); TRANSACT DATA
 * in containers both ways, logical channels inside, a wrong counter and
 * checksum ('9862'), the transactions of a Connection SA ('9863'); the
 * termination of Connection and Master SAs; a reset.
 *
 * The commands and the answers come from gen_vectors.py; the card's random
 * numbers from the stream of each step.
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

static uint8_t stream[256];
static size_t stream_len, stream_pos;

/* the card's random numbers: the stream of the step, then zeros */
int ss_utils_random(uint8_t *buf, size_t len)
{
	for (size_t i = 0; i < len; i++)
		buf[i] = stream_pos < stream_len ? stream[stream_pos++] : 0;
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
		stream_len = ss_binary_from_hexstr(stream, sizeof(stream), s->rnd);
		stream_pos = 0;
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
