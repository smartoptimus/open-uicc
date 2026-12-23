/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * EAP clients of the ISIM of the test profile (ETSI TS 102 310, uicc_eap.c):
 *
 * - EF.DIR names the DF_EAPs; AUTHENTICATE with an EAP packet works only in
 *   one of them ('6B00', '6985' elsewhere),
 * - EAP-AKA (RFC 4187): identity requests and AT_CHECKCODE, the challenge
 *   with AT_RESULT_IND and the encrypted pseudonym and fast
 *   re-authentication identity, a protected notification, EAP-Success with
 *   the keys in EF.EAPKEYS, EF.EAPSTATUS, EF.CurID, EF.Ps, EF.ReID; fast
 *   re-authentication, AT_COUNTER_TOO_SMALL, a wrong AT_MAC; a wrong MAC in
 *   AUTN, a synchronisation failure (AT_AUTS), AT_BIDDING; EAP-Failure
 *   ('9862'), packets silently ignored ('6200'),
 * - EAP-AKA' (RFC 9048): KDF negotiation, CK' and IK', HMAC-SHA-256, the AMF
 *   separation bit; the ODD AUTHENTICATE of TS 102 221 11.1.16 with blocks,
 *   retransmission and the '53' object,
 * - EAP-SIM (RFC 4186): SIM-Start with NONCE_MT, SIM-Challenge with three
 *   RANDs, the re-authentication identity without a nonce, fast
 *   re-authentication, also after a card reset with the keys of 3f00/a017.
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
