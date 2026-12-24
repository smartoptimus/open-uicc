/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The R-UIM of the test profile (3GPP2 C.S0023-D) on the GSM interface of
 * the card (class 'A0', TS 51.011 9, uicc_2g.c): SELECT by file ID with the
 * responses of an MF, a DF and an EF and GET RESPONSE after '9FXX', the
 * selection rules (children, parent, the DFs next to the current one, the
 * ADFs hidden), DF_CDMA '7F25' mapped on the CSIM's files, STATUS, READ and
 * UPDATE BINARY and RECORD, SEEK of both types, INCREASE, INVALIDATE and
 * REHABILITATE, the CHV commands with their status words, SLEEP; the
 * cdma2000 commands from DF_CDMA after CHV1: RUN CAVE with the vectors of
 * S.S0053, GENERATE KEY/VPM, an SSD update with a wrong AUTHBS ('9804'
 * where the CSIM answers '9862'), the SSPR and MMD configuration requests.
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
