/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Secured packets of ETSI TS 102 225 with the algorithms besides AES, for
 * the keys of the test profile (file a004): Triple DES with three and two
 * keys, DES and DES-ECB for ciphering and the CBC MAC, an algorithm nibble
 * '0' that takes the key's algorithm, redundancy checks with CRC 16 and CRC
 * 32 (TAR b00012, MSL 01). Refused: a wrong checksum or RC, a key version
 * whose algorithm is not the packet's, an RC with an AES KID, an RC for the
 * command with a CC for the PoR, an RC below an MSL that asks for a CC.
 *
 * The ENVELOPEs and the response packets the card must give come from
 * gen_vectors.py, which uses another DES implementation; the card's
 * response must equal them byte for byte.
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
	ss_log_mask = 0;
	/* the terminal does SMS-PP data download */
	{
		size_t len =
			ss_binary_from_hexstr(cmd, sizeof(cmd), "8010000014ffffffffffffffffffffffffffffffffffffffff");
		size_t n = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);

		assert(n >= 2 && rsp[n - 2] == 0x90);
	}
	for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
		const struct vector *v = &vectors[i];
		size_t len = ss_binary_from_hexstr(cmd, sizeof(cmd), v->env);
		size_t want_len = ss_binary_from_hexstr(want, sizeof(want), v->rsp);
		size_t n = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
		uint16_t sw;

		assert(n >= 2);
		n -= 2;
		sw = (uint16_t)(rsp[n] << 8 | rsp[n + 1]);
		printf("%s: %04x%s\n", v->name, sw, n ? ", response packet as expected" : "");
		if (sw != v->sw || n != want_len || memcmp(rsp, want, n) != 0) {
			printf("  want %04x %s\n", v->sw, v->rsp);
			printf("  got  %04x %s\n", sw, ss_hexdump(rsp, n));
			assert(0);
		}
	}
	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
