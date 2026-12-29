/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * GBA_U of the USIM and the ISIM of the test profile (uicc_gba.c; 3GPP TS
 * 31.102 7.1.1.4, 7.1.1.5, TS 31.103 7.1.1.2, 7.1.1.3, TS 33.220):
 *
 * - Bootstrapping Mode: a wrong MAC*, a MAC* of SHA-1 on a card set up for
 *   SHA-256 ('9862'), RES with its last bit flipped, RAND in EF.GBABP; the
 *   SQN again (AUTS) keeps the key material; a new bootstrapping;
 * - NAF Derivation Mode: '6985' before a bootstrapping, Ks_ext_NAF, EF.GBANL
 *   with the NAF_ID and the B-TID the ME wrote into EF.GBABP, the record of
 *   the NAF_ID again, a free one, the one used least recently;
 * - the ISIM with its own Ks and the MAC modification with SHA-1;
 * - wrong lengths and tags, the contexts VGCS/VBS and HTTP Digest ('9864');
 * - Local Key Establishment (uicc_lke.c, TS 33.110) with the ODD
 *   AUTHENTICATE: Key Derivation with the Ks_int_NAF of the NAF Key Centre,
 *   a wrong request MAC ('9862'), Key Availability Check, the least
 *   recently used Ks_local replaced.
 *
 * The commands and the answers come from gen_vectors.py.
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
		/* '??' in the answer: any byte (a random number of the card) */
		if (strchr(s->rsp, '?')) {
			const char *got = ss_hexdump(rsp, n);
			size_t k, wl = strlen(s->rsp);

			assert(strlen(got) == wl);
			for (k = 0; k < wl; k++)
				assert(s->rsp[k] == '?' || s->rsp[k] == got[k]);
			continue;
		}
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
