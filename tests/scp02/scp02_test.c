/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Secure Channel Protocol '02' of the ISD (GlobalPlatform Card Specification
 * v2.3.1 annex E, option '15') with the DES key set of the test profile:
 * INITIALIZE UPDATE (card cryptogram, the sequence counter), EXTERNAL
 * AUTHENTICATE at security levels '03' and '01', commands with C-MAC and
 * C-DECRYPTION, PUT KEY of a new DES key set (keys under the DEK session
 * key, key check values) and a session with it; a wrong C-MAC or a plain
 * command closes the session, a wrong host cryptogram does not count the
 * session; R-MAC from EXTERNAL AUTHENTICATE and with BEGIN and END R-MAC
 * SESSION, also of errors in the chain only; the SecureChannel of an
 * application on SCP02 with R-MAC (processSecurity(), unwrap(), wrap(),
 * setSecurityLevel()).
 *
 * The commands and the responses the card must give come from
 * gen_vectors.py, a host with another DES implementation; the card challenge
 * comes from the ss_utils_random() below, which gen_vectors.py knows.
 */

#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/applet.h"
#ifdef SCP02_OTA
#include "vectors_ota.h"
#else
#include "vectors.h"
#endif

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
	ss_log_mask = 0;
	for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
		const struct step *s = &steps[i];
		size_t len = ss_binary_from_hexstr(cmd, sizeof(cmd), s->apdu);
		size_t n = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
		size_t want_len;

		assert(n >= 2);
		printf("%s: %02x%02x\n", s->name, rsp[n - 2], rsp[n - 1]);
		if (!s->rsp) {
			assert(rsp[n - 2] == 0x90 && rsp[n - 1] == 0x00);
			continue;
		}
		want_len = ss_binary_from_hexstr(want, sizeof(want), s->rsp);
		if (n != want_len || memcmp(rsp, want, n) != 0) {
			printf("  want %s\n", s->rsp);
			printf("  got  %s\n", ss_hexdump(rsp, n));
			assert(0);
		}
	}
#ifndef SCP02_OTA
	/* the SecureChannel of an application on channel 0 */
	for (size_t i = 0; i < sizeof(sc_steps) / sizeof(sc_steps[0]); i++) {
		static const uint8_t app[] = { 0xF0, 0x55, 0x49, 0x43, 0x43, 0x80, 0x01 };
		const struct sc_step *s = &sc_steps[i];
		size_t len = ss_binary_from_hexstr(cmd, sizeof(cmd), s->apdu), n = 0, want_len;
		uint16_t sw = 0x9000;
		int r;

		if (s->kind == 'P') {
			sw = ss_gp_sc_process(0, app, sizeof(app), cmd, len, rsp, sizeof(rsp) - 2, &n);
		} else if (s->kind == 'L') {
			r = ss_gp_sc_set_level(0, app, sizeof(app), cmd[0]);
			sw = r < 0 ? (uint16_t)-r : 0x9000;
		} else {
			r = ss_gp_sc_unwrap(0, app, sizeof(app), cmd, len);
			if (r < 0) {
				sw = (uint16_t)-r;
			} else {
				memcpy(rsp, cmd, (size_t)r);
				rsp[r] = 0x90;
				rsp[r + 1] = 0x00;
				r = ss_gp_sc_wrap(0, app, sizeof(app), rsp, (size_t)r + 2, sizeof(rsp) - 2);
				if (r < 0)
					sw = (uint16_t)-r;
				else
					n = (size_t)r;
			}
		}
		rsp[n] = (uint8_t)(sw >> 8);
		rsp[n + 1] = (uint8_t)sw;
		n += 2;
		printf("SecureChannel %s: %02x%02x\n", s->name, rsp[n - 2], rsp[n - 1]);
		want_len = ss_binary_from_hexstr(want, sizeof(want), s->rsp);
		if (n != want_len || memcmp(rsp, want, n) != 0) {
			printf("  want %s\n", s->rsp);
			printf("  got  %s\n", ss_hexdump(rsp, n));
			assert(0);
		}
	}
	ss_gp_sc_end(0);
#endif
	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
